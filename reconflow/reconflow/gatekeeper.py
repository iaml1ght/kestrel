"""Gatekeeper: scope-enforcing local HTTP/CONNECT proxy with identity injection,
token-bucket rate limiting + 429 backoff, fingerprinted redaction at rest,
bounded exchange store with disk offset index, upstream keep-alive pool, and
HTTPS gateway forwarding mode.
"""
from __future__ import annotations

import gzip
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import threading
import time
import uuid
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .core import Config, Scope, ScopeError, normalize_host, utcnow
from .net import RateLimiter, _decode_body, _resolve_and_pin, get_ssl_context
from .waf import CircuitBreaker, CircuitDecision, WafConfig

SENSITIVE_HEADER_RE = re.compile(
    r"(?im)^(authorization|cookie|set-cookie|x-api-key|proxy-authorization)\s*:\s*.*$"
)
BEARER_RE = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{8,}")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")
API_KEY_RE = re.compile(r"\b(?:AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,})\b")


SENSITIVE_HEADER_NAMES = frozenset(
    {"authorization", "cookie", "set-cookie", "x-api-key", "proxy-authorization"}
)
LOOPBACK_API_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})


def redact_for_llm(text: str) -> str:
    """Mask tokens, cookies, and credentials before any content is sent to an LLM."""
    masked = SENSITIVE_HEADER_RE.sub(r"\1: [REDACTED]", text)
    masked = BEARER_RE.sub(r"\1[REDACTED]", masked)
    masked = JWT_RE.sub("[REDACTED_JWT]", masked)
    masked = API_KEY_RE.sub("[REDACTED_KEY]", masked)
    return masked


def redact_headers(headers: dict[str, Any]) -> dict[str, str]:
    """Redact Authorization, Cookie, and other sensitive header values."""
    out: dict[str, str] = {}
    for k, v in (headers or {}).items():
        key = str(k)
        if key.lower() in SENSITIVE_HEADER_NAMES:
            out[key] = "[REDACTED]"
        else:
            out[key] = redact_for_llm(str(v))
    return out


def redact_headers_at_rest(headers: dict[str, Any]) -> dict[str, str]:
    """Redact sensitive headers at rest while preserving a 12-hex SHA-256 fingerprint.

    Preserving a one-way fingerprint lets auditors prove that owner and attacker
    exchanges used distinct credentials without ever storing raw tokens on disk.
    """
    out: dict[str, str] = {}
    for k, v in (headers or {}).items():
        key = str(k)
        raw_val = str(v)
        if key.lower() in SENSITIVE_HEADER_NAMES:
            if "[REDACTED" in raw_val:
                out[key] = raw_val
                continue
            digest = hashlib.sha256(raw_val.encode("utf-8", errors="replace")).hexdigest()[:12]
            if key.lower() == "authorization" and " " in raw_val.strip():
                scheme = raw_val.strip().split(" ", 1)[0]
                if re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{1,20}", scheme):
                    out[key] = f"{scheme} [REDACTED:sha256={digest}]"
                    continue
            out[key] = f"[REDACTED:sha256={digest}]"
        else:
            out[key] = redact_for_llm(raw_val)
    return out


def _estimate_entry_bytes(entry: dict[str, Any]) -> int:
    body_len = len(str(entry.get("response_body") or "").encode("utf-8", errors="replace"))
    return body_len + 1024


def _process_rss_bytes() -> int:
    try:
        statm = Path("/proc/self/statm").read_text(encoding="ascii").split()
        if len(statm) >= 2:
            return int(statm[1]) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError):
        pass
    return 0


class ExchangeStore:
    """Thread-safe bounded in-memory ring buffer + 0600 JSONL store with O(1) disk offset index."""

    def __init__(
        self,
        log_path: Path | None = None,
        *,
        max_items: int = 5000,
        max_ram_bytes: int = 128 * 1024 * 1024,
        max_log_bytes: int = 0,
    ) -> None:
        self._lock = threading.Lock()
        self._items: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._item_sizes: dict[str, int] = {}
        self._ram_bytes = 0
        self._max_items = max(1, int(max_items))
        self._max_ram_bytes = max(4096, int(max_ram_bytes))
        self._max_log_bytes = max(0, int(max_log_bytes))
        self._disk_index: dict[str, tuple[Path, int, int]] = {}
        self._total_recorded = 0
        self._evicted = 0
        self._rotations = 0
        self._log_path = log_path
        if log_path is not None:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            self._index_existing_log(log_path)

    def _index_existing_log(self, path: Path) -> None:
        if not path.is_file():
            return
        try:
            with path.open("rb") as fh:
                while True:
                    offset = fh.tell()
                    raw = fh.readline()
                    if not raw:
                        break
                    stripped = raw.strip()
                    if not stripped:
                        continue
                    try:
                        row = json.loads(stripped.decode("utf-8", errors="replace"))
                    except json.JSONDecodeError:
                        continue
                    ex_id = row.get("id")
                    if ex_id:
                        self._disk_index[str(ex_id)] = (path, offset, len(raw))
        except OSError:
            return

    def _maybe_rotate_locked(self) -> None:
        if self._log_path is None or self._max_log_bytes <= 0:
            return
        try:
            if not self._log_path.is_file():
                return
            if self._log_path.stat().st_size < self._max_log_bytes:
                return
        except OSError:
            return
        self._rotations += 1
        stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
        rotated = self._log_path.with_name(
            f"{self._log_path.stem}.{stamp}.{self._rotations}{self._log_path.suffix}"
        )
        try:
            os.replace(self._log_path, rotated)
            os.chmod(rotated, 0o600)
        except OSError:
            return
        # Remap any existing disk index pointers from active path to rotated path
        old_path = self._log_path
        for ex_id, (p, off, ln) in list(self._disk_index.items()):
            if p == old_path:
                self._disk_index[ex_id] = (rotated, off, ln)

    def _evict_if_needed_locked(self) -> None:
        while self._items and (
            len(self._items) > self._max_items or self._ram_bytes > self._max_ram_bytes
        ):
            old_id, _ = self._items.popitem(last=False)
            self._ram_bytes -= self._item_sizes.pop(old_id, 0)
            self._evicted += 1

    def record(
        self,
        *,
        method: str,
        url: str,
        host: str,
        req_headers: dict[str, str],
        status: int,
        resp_headers: dict[str, str],
        body: bytes,
    ) -> dict[str, Any]:
        exchange_id = f"ex-{uuid.uuid4().hex[:12]}"
        body_text = body.decode("utf-8", errors="replace")
        entry = {
            "id": exchange_id,
            "timestamp": utcnow(),
            "method": method,
            "url": url,
            "host": host,
            "status": status,
            "request_headers": redact_headers_at_rest(req_headers),
            "response_headers": redact_headers_at_rest(resp_headers),
            "response_body": body_text,
            "response_sha256": hashlib.sha256(body).hexdigest(),
            "response_len": len(body),
        }
        est_size = _estimate_entry_bytes(entry)
        encoded_line = (json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8")
        with self._lock:
            self._total_recorded += 1
            self._items[exchange_id] = entry
            self._item_sizes[exchange_id] = est_size
            self._ram_bytes += est_size
            self._evict_if_needed_locked()
            if self._log_path is not None:
                self._maybe_rotate_locked()
                fd = os.open(
                    self._log_path,
                    os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                    0o600,
                )
                try:
                    offset = os.lseek(fd, 0, os.SEEK_END)
                    os.write(fd, encoded_line)
                    try:
                        os.fchmod(fd, 0o600)
                    except OSError:
                        pass
                finally:
                    os.close(fd)
                self._disk_index[exchange_id] = (self._log_path, offset, len(encoded_line))
        return entry

    def get(self, exchange_id: str) -> dict[str, Any] | None:
        with self._lock:
            hit = self._items.get(exchange_id)
            if hit is not None:
                return hit
            loc = self._disk_index.get(exchange_id)
        if loc is None:
            return None
        path, offset, length = loc
        try:
            with path.open("rb") as fh:
                fh.seek(offset)
                raw = fh.read(length)
            return json.loads(raw.decode("utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            return None

    def count(self) -> int:
        with self._lock:
            return len(self._items)

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "ram_items": len(self._items),
                "ram_bytes": self._ram_bytes,
                "max_items": self._max_items,
                "max_ram_bytes": self._max_ram_bytes,
                "total_recorded": self._total_recorded,
                "evicted": self._evicted,
                "disk_indexed": len(self._disk_index),
                "rotations": self._rotations,
            }

    def query(self, httpql: str = "") -> list[dict[str, Any]]:
        """Minimal HTTPQL subset: req.host.eq:"...", resp.code.eq:200, req.path.cont:"..."."""
        with self._lock:
            rows = list(self._items.values())
        q = (httpql or "").strip()
        if not q:
            return rows
        for token in re.findall(r'[\w.]+:"[^"]*"|[\w.]+:\S+', q):
            key, val = token.split(":", 1)
            val = val.strip('"')
            if key == "req.host.eq":
                rows = [r for r in rows if r["host"] == normalize_host(val)]
            elif key == "req.host.cont":
                rows = [r for r in rows if val.lower() in r["host"].lower()]
            elif key in ("resp.code.eq", "status"):
                rows = [r for r in rows if str(r["status"]) == val]
            elif key == "req.method.eq":
                rows = [r for r in rows if str(r.get("method", "")).upper() == val.upper()]
            elif key == "req.path.cont":
                rows = [r for r in rows if val in urlsplit(r["url"]).path]
        return rows


class _UpstreamPool:
    """Thread-safe keep-alive connection pool keyed by (scheme, host, port, pinned_ip, verify_tls)."""

    def __init__(self, *, max_per_key: int = 4, idle_ttl: float = 30.0, max_keys: int = 128) -> None:
        self._lock = threading.Lock()
        self._pools: OrderedDict[
            tuple[str, str, int, str, bool], list[tuple[float, http.client.HTTPConnection]]
        ] = OrderedDict()
        self._max_per_key = max(1, int(max_per_key))
        self._idle_ttl = max(1.0, float(idle_ttl))
        self._max_keys = max(4, int(max_keys))
        self.hits = 0
        self.misses = 0

    def acquire(
        self,
        scheme: str,
        host: str,
        port: int,
        pinned_ip: str,
        *,
        timeout: float,
        verify_tls: bool,
    ) -> tuple[http.client.HTTPConnection, bool]:
        """Return (connection, from_pool)."""
        key = (scheme, host.lower(), int(port), pinned_ip, bool(verify_tls))
        now = time.monotonic()
        stale: list[http.client.HTTPConnection] = []
        chosen: http.client.HTTPConnection | None = None
        with self._lock:
            bucket = self._pools.get(key)
            if bucket:
                self._pools.move_to_end(key)
                while bucket:
                    exp, conn = bucket.pop()
                    if exp > now and conn.sock is not None:
                        chosen = conn
                        self.hits += 1
                        break
                    stale.append(conn)
                if not bucket:
                    self._pools.pop(key, None)
            if chosen is None:
                self.misses += 1
        for conn in stale:
            try:
                conn.close()
            except Exception:
                pass
        if chosen is not None:
            try:
                chosen.sock.settimeout(timeout)
            except OSError:
                pass
            return chosen, True
        return self._dial(scheme, host, port, pinned_ip, timeout=timeout, verify_tls=verify_tls), False

    @staticmethod
    def _dial(
        scheme: str,
        host: str,
        port: int,
        pinned_ip: str,
        *,
        timeout: float,
        verify_tls: bool,
    ) -> http.client.HTTPConnection:
        if scheme == "https":
            ctx = get_ssl_context(verify_tls)
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                host, port, timeout=timeout, context=ctx
            )
            raw_sock = socket.create_connection((pinned_ip, port), timeout)
            try:
                conn.sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            except Exception:
                raw_sock.close()
                raise
            return conn
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.sock = socket.create_connection((pinned_ip, port), timeout)
        return conn

    def release(
        self,
        scheme: str,
        host: str,
        port: int,
        pinned_ip: str,
        verify_tls: bool,
        conn: http.client.HTTPConnection,
    ) -> None:
        if conn.sock is None:
            return
        key = (scheme, host.lower(), int(port), pinned_ip, bool(verify_tls))
        evicted: list[http.client.HTTPConnection] = []
        with self._lock:
            bucket = self._pools.setdefault(key, [])
            self._pools.move_to_end(key)
            if len(bucket) >= self._max_per_key:
                evicted.append(conn)
            else:
                bucket.append((time.monotonic() + self._idle_ttl, conn))
            while len(self._pools) > self._max_keys:
                _, old_bucket = self._pools.popitem(last=False)
                evicted.extend(c for _, c in old_bucket)
        for c in evicted:
            try:
                c.close()
            except Exception:
                pass

    def close_all(self) -> None:
        with self._lock:
            all_conns = [c for bucket in self._pools.values() for _, c in bucket]
            self._pools.clear()
        for conn in all_conns:
            try:
                conn.close()
            except Exception:
                pass

    def stats(self) -> dict[str, int]:
        with self._lock:
            idle = sum(len(b) for b in self._pools.values())
            return {"hits": self.hits, "misses": self.misses, "idle": idle, "hosts": len(self._pools)}


class GatekeeperServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        config: Config,
        *,
        exchange_log: Path | None = None,
        max_429_retries: int = 2,
        backoff_base: float = 0.25,
        waf_config: WafConfig | None = None,
        waf_log: Path | None = None,
        max_store_items: int = 5000,
        max_store_ram_bytes: int = 128 * 1024 * 1024,
        max_log_bytes: int = 0,
        max_concurrent_requests: int = 64,
        client_timeout: float = 30.0,
    ) -> None:
        self.config = config
        self.scope: Scope = config.scope
        self.limiter = RateLimiter(
            config.rate_limit.requests_per_second,
            burst=config.rate_limit.burst,
        )
        self.store = ExchangeStore(
            exchange_log,
            max_items=max_store_items,
            max_ram_bytes=max_store_ram_bytes,
            max_log_bytes=max_log_bytes,
        )
        self.pool = _UpstreamPool()
        self.max_429_retries = max_429_retries
        self.backoff_base = backoff_base
        self.client_timeout = max(1.0, float(client_timeout))
        self._concurrency = threading.BoundedSemaphore(max(1, int(max_concurrent_requests)))
        self._stats_lock = threading.Lock()
        self.active_requests = 0
        self.blocked_count = 0
        self.waf_blocked_count = 0
        self.forwarded_count = 0
        self.waf_log = waf_log
        if self.waf_log is None and exchange_log is not None:
            self.waf_log = exchange_log.parent / "waf-events.jsonl"
        self.breaker_events: list[dict[str, Any]] = []
        self._waf_lock = threading.Lock()
        self.breaker = CircuitBreaker(
            waf_config or config.waf,
            event_sink=self.record_waf_event,
        )
        super().__init__(server_address, GatekeeperHandler)

    def inc_stat(self, name: str, delta: int = 1) -> None:
        with self._stats_lock:
            setattr(self, name, getattr(self, name) + delta)

    def record_waf_event(self, kind: str, data: dict[str, Any]) -> None:
        """Append one breaker transition to memory (+ 0600 ``waf-events.jsonl`` if set)."""
        entry = {"ts": utcnow(), "kind": kind, **data}
        with self._waf_lock:
            self.breaker_events.append(entry)
            del self.breaker_events[:-500]
            if self.waf_log is not None:
                self.waf_log.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(self.waf_log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                try:
                    os.write(fd, (json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8"))
                    try:
                        os.fchmod(fd, 0o600)
                    except OSError:
                        pass
                finally:
                    os.close(fd)

    def server_close(self) -> None:
        try:
            self.pool.close_all()
        finally:
            super().server_close()


class GatekeeperHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: GatekeeperServer

    def setup(self) -> None:
        super().setup()
        try:
            self.connection.settimeout(self.server.client_timeout)
        except OSError:
            pass

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_451(self, reason: str) -> None:
        self.server.inc_stat("blocked_count")
        payload = json.dumps({"error": "out_of_scope", "detail": reason}).encode("utf-8")
        self.send_response(451, "Unavailable For Legal Reasons")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)

    def _send_breaker_open(self, decision: CircuitDecision) -> None:
        """Refuse locally while the WAF circuit is open; the target sees no traffic."""
        self.server.inc_stat("waf_blocked_count")
        retry = int(round(decision.retry_after)) if decision.retry_after > 0 else 1
        payload = json.dumps(
            {
                "error": "waf_circuit_open",
                "detail": f"circuit open for {decision.host} after repeated WAF blocks; "
                f"cooldown {retry}s remains",
                "host": decision.host,
                "state": decision.state,
                "retry_after": retry,
                "vendor": decision.vendor,
            }
        ).encode("utf-8")
        self.send_response(503, "Service Unavailable")
        self.send_header("Content-Type", "application/json")
        self.send_header("Retry-After", str(retry))
        self.send_header("X-Circuit-Breaker", decision.state)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)

    def _send_json_api(self, data: dict[str, Any], code: int = 200) -> None:
        payload = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def _is_loopback_api_host(self) -> bool:
        raw_host = (self.headers.get("Host") or "").strip()
        if not raw_host:
            return True
        if raw_host.startswith("["):
            host_only = raw_host.split("]", 1)[0] + "]"
        else:
            host_only = raw_host.split(":", 1)[0]
        return host_only.lower() in LOOPBACK_API_HOSTS

    def _handle_api(self) -> bool:
        if not self.path.startswith("/_gatekeeper/"):
            return False
        parsed = urlsplit(self.path)
        if parsed.path == "/_gatekeeper/forward":
            return False
        if not self._is_loopback_api_host():
            self._send_json_api({"error": "forbidden_host", "detail": "gatekeeper API accepts loopback Host only"}, 403)
            return True
        if parsed.path == "/_gatekeeper/status":
            self._send_json_api(
                {
                    "ok": True,
                    "program": self.server.scope.program,
                    "authorized": self.server.scope.authorized,
                    "forwarded_count": self.server.forwarded_count,
                    "blocked_count": self.server.blocked_count,
                    "waf_blocked_count": self.server.waf_blocked_count,
                    "exchange_count": self.server.store.count(),
                    "waf": self.server.breaker.snapshot(),
                    "waf_events": self.server.breaker_events[-50:],
                }
            )
            return True
        if parsed.path == "/_gatekeeper/metrics":
            self._send_json_api(
                {
                    "ok": True,
                    "rss_bytes": _process_rss_bytes(),
                    "active_requests": self.server.active_requests,
                    "forwarded_count": self.server.forwarded_count,
                    "blocked_count": self.server.blocked_count,
                    "waf_blocked_count": self.server.waf_blocked_count,
                    "store": self.server.store.stats(),
                    "pool": self.server.pool.stats(),
                    "waf": self.server.breaker.snapshot(),
                }
            )
            return True
        if parsed.path == "/_gatekeeper/breaker":
            qs = parse_qs(parsed.query)
            if self.command == "POST":
                host = qs.get("host", [""])[0].strip() or None
                reset = self.server.breaker.reset(host)
                self._send_json_api({"ok": True, "reset": reset, "waf": self.server.breaker.snapshot()})
            else:
                self._send_json_api({"ok": True, "waf": self.server.breaker.snapshot()})
            return True
        if parsed.path == "/_gatekeeper/history":
            qs = parse_qs(parsed.query)
            q = qs.get("q", [""])[0]
            items = self.server.store.query(q)
            total = len(items)
            limit_raw = qs.get("limit", [""])[0]
            offset_raw = qs.get("offset", ["0"])[0]
            try:
                offset = max(0, int(offset_raw))
            except ValueError:
                offset = 0
            if limit_raw:
                try:
                    limit = max(1, min(500, int(limit_raw)))
                except ValueError:
                    limit = total or 50
                items = items[offset : offset + limit]
            elif offset:
                items = items[offset:]
            # Always redact on the HTTP API (no ?redact=0 bypass).
            items = [
                {
                    **item,
                    "request_headers": redact_headers(item.get("request_headers") or {}),
                    "response_headers": redact_headers(item.get("response_headers") or {}),
                    "response_body": redact_for_llm(item["response_body"]),
                }
                for item in items
            ]
            self._send_json_api(
                {
                    "count": total,
                    "items": items,
                    "forwarded_count": self.server.forwarded_count,
                    "blocked_count": self.server.blocked_count,
                }
            )
            return True
        return False

    def _self_target(self, url: str) -> bool:
        """True when the request points at the gatekeeper itself."""
        parts = urlsplit(url)
        if parts.hostname not in ("127.0.0.1", "localhost", "::1"):
            return False
        return (parts.port or 80) == self.server.server_address[1]

    def _send_index(self) -> None:
        scope = self.server.scope
        include = ", ".join(p.raw for p in scope.include) or "(none)"
        excluded = ", ".join(p.raw for p in scope.exclude) or "(none)"
        payload = (
            "<!doctype html><meta charset=utf-8><title>gatekeeper</title>"
            "<style>body{font:14px/1.6 ui-monospace,monospace;background:#0c0f14;color:#e6edf6;"
            "padding:28px;max-width:640px}b{color:#7c5cff}code{color:#6ea8fe}"
            "h1{font-size:17px}</style>"
            f"<h1>gatekeeper · program <b>{scope.program}</b></h1>"
            f"<p>include <code>{include}</code><br>exclude <code>{excluded}</code></p>"
            f"<p>forwarded {self.server.forwarded_count} · blocked {self.server.blocked_count}</p>"
            "<p>Point your browser or client at this address as an <b>HTTP proxy</b>, "
            "not as a website. Accepted: "
            "<code>/_gatekeeper/history?q=status:200</code></p>"
            "<p>Out-of-scope hosts get <code>451</code>. Every response carries "
            "<code>X-Gatekeeper-Exchange-Id</code>.</p>"
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def _resolve_target_url(self) -> str:
        forward_hdr = (self.headers.get("X-Gatekeeper-Forward") or "").strip()
        if forward_hdr:
            return forward_hdr
        if self.path.startswith("/_gatekeeper/forward"):
            qs = parse_qs(urlsplit(self.path).query)
            q_url = (qs.get("url") or [""])[0].strip()
            if q_url:
                return q_url
        url = self.path
        if not url.startswith(("http://", "https://")):
            host_hdr = self.headers.get("Host", "")
            url = f"http://{host_hdr}{url}"
        return url

    def _read_request_body(self) -> tuple[bytes | None, int, str]:
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            return None, 501, "chunked Transfer-Encoding is not supported; send Content-Length"
        raw_cl = self.headers.get("Content-Length")
        if raw_cl is None or raw_cl == "":
            return b"", 0, ""
        try:
            content_len = int(raw_cl.strip())
        except ValueError:
            return None, 400, "invalid Content-Length header"
        if content_len < 0:
            return None, 400, "negative Content-Length header"
        max_req = self.server.config.run.max_request_bytes
        if content_len > max_req:
            return None, 413, f"request body exceeds limit ({content_len} > {max_req} bytes)"
        return (self.rfile.read(content_len) if content_len > 0 else b""), 0, ""

    def _proxy_http(self, method: str) -> None:
        if not self.server._concurrency.acquire(blocking=False):
            self._send_json_api({"error": "overloaded", "detail": "gatekeeper concurrency limit reached"}, 503)
            return
        self.server.inc_stat("active_requests", 1)
        try:
            self._proxy_http_inner(method)
        finally:
            self.server.inc_stat("active_requests", -1)
            self.server._concurrency.release()

    def _proxy_http_inner(self, method: str) -> None:
        if self._handle_api():
            return
        url = self._resolve_target_url()
        if self._self_target(url) and not url.rstrip("/").endswith("_gatekeeper/history"):
            self._send_index()
            return
        try:
            self.server.scope.check_url(url)
            parts = urlsplit(url)
            host = parts.hostname or ""
            port = parts.port or (443 if parts.scheme == "https" else 80)
            pinned_ip = _resolve_and_pin(host, port, self.server.scope)
        except ScopeError as exc:
            self._send_451(str(exc))
            return

        decision = self.server.breaker.allow(host)
        if not decision.allowed:
            self._send_breaker_open(decision)
            return

        req_body, err_code, err_detail = self._read_request_body()
        if err_code:
            self._send_json_api({"error": "invalid_request", "detail": err_detail}, err_code)
            return
        assert req_body is not None

        fwd_headers: dict[str, str] = {}
        for k, v in self.headers.items():
            if k.lower() in (
                "proxy-connection",
                "connection",
                "keep-alive",
                "transfer-encoding",
                "x-gatekeeper-forward",
                "host",
            ):
                continue
            fwd_headers[k] = v
        for k, v in self.server.config.identity.header_dict(self.server.config.run.user_agent).items():
            fwd_headers[k] = v
        default_port = 443 if parts.scheme == "https" else 80
        fwd_headers["Host"] = host if port == default_port else f"{host}:{port}"
        fwd_headers["Connection"] = "keep-alive"

        path_and_query = parts.path or "/"
        if parts.query:
            path_and_query += "?" + parts.query

        max_body = self.server.config.run.max_body_bytes
        verify_tls = self.server.config.run.verify_tls
        timeout = self.server.config.run.timeout
        status = 502
        resp_headers: dict[str, str] = {}
        resp_body = b""
        decoded_body = b""
        truncated = False

        for attempt in range(self.server.max_429_retries + 1):
            self.server.limiter.acquire(host)
            # Retry once internally if a pooled keep-alive socket was closed by upstream
            for sock_try in range(2):
                conn: http.client.HTTPConnection | None = None
                from_pool = False
                reusable = False
                try:
                    conn, from_pool = self.server.pool.acquire(
                        parts.scheme,
                        host,
                        port,
                        pinned_ip,
                        timeout=timeout,
                        verify_tls=verify_tls,
                    )
                    conn.request(method, path_and_query, body=req_body, headers=fwd_headers)
                    resp = conn.getresponse()
                    status = resp.status
                    resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                    raw_chunk = resp.read(max_body + 1)
                    truncated = len(raw_chunk) > max_body
                    resp_body = raw_chunk[:max_body]
                    reusable = not truncated and not resp.will_close and conn.sock is not None
                    if reusable:
                        self.server.pool.release(parts.scheme, host, port, pinned_ip, verify_tls, conn)
                        conn = None
                    break
                except (http.client.HTTPException, OSError) as exc:
                    if conn is not None:
                        try:
                            conn.close()
                        except Exception:
                            pass
                        conn = None
                    if from_pool and sock_try == 0:
                        continue
                    status = 502
                    resp_body = f"upstream error: {exc}".encode("utf-8")
                    resp_headers = {"content-type": "text/plain"}
                    truncated = False
                    break
                finally:
                    if conn is not None:
                        try:
                            conn.close()
                        except Exception:
                            pass

            # Decode once (bounded against decompression bombs) for both WAF & ledger
            decoded_body = _decode_body(resp_body, resp_headers, max_bytes=max_body)

            # Feed the breaker before the 429 retry decision: once the third
            # WAF block lands, retrying is exactly what gets the IP banned.
            self.server.breaker.record(host, status, resp_headers, decoded_body)
            if status == 429 and attempt < self.server.max_429_retries:
                if not self.server.breaker.allow(host).allowed:
                    break
                retry_after = resp_headers.get("retry-after")
                try:
                    delay = float(retry_after) if retry_after else self.server.backoff_base * (2 ** attempt)
                except ValueError:
                    delay = self.server.backoff_base * (2 ** attempt)
                time.sleep(min(delay, 5.0))
                continue
            break

        self.server.inc_stat("forwarded_count")
        # Store the decoded body, not the wire bytes: an excerpt a human copies
        # from the screen must match what the ledger recorded, and redaction cannot
        # see a token inside a gzip stream.
        entry = self.server.store.record(
            method=method,
            url=url,
            host=normalize_host(host),
            req_headers=fwd_headers,
            status=status,
            resp_headers=resp_headers,
            body=decoded_body,
        )
        # If an encoded stream was truncated at max_body_bytes, send the safely
        # decoded bytes and drop Content-Encoding so clients do not crash on a
        # corrupt gzip trailer; otherwise preserve exact wire bytes.
        is_encoded = any(enc in resp_headers.get("content-encoding", "").lower() for enc in ("gzip", "deflate"))
        send_decoded = truncated and is_encoded
        wire_payload = decoded_body if send_decoded else resp_body

        self.send_response(status)
        for k, v in resp_headers.items():
            kl = k.lower()
            if kl in ("transfer-encoding", "connection", "content-length"):
                continue
            if send_decoded and kl == "content-encoding":
                continue
            self.send_header(k, v)
        self.send_header("X-Gatekeeper-Exchange-Id", entry["id"])
        self.send_header("Content-Length", str(len(wire_payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        if method != "HEAD":
            self.wfile.write(wire_payload)

    def do_GET(self) -> None:
        self._proxy_http("GET")

    def do_POST(self) -> None:
        self._proxy_http("POST")

    def do_PUT(self) -> None:
        self._proxy_http("PUT")

    def do_PATCH(self) -> None:
        self._proxy_http("PATCH")

    def do_DELETE(self) -> None:
        self._proxy_http("DELETE")

    def do_HEAD(self) -> None:
        self._proxy_http("HEAD")

    def do_OPTIONS(self) -> None:
        self._proxy_http("OPTIONS")

    def do_CONNECT(self) -> None:
        host_port = self.path
        if ":" in host_port:
            host, port_s = host_port.rsplit(":", 1)
            try:
                port = int(port_s)
            except ValueError:
                self.send_error(400, "invalid CONNECT port")
                return
        else:
            host, port = host_port, 443
        try:
            self.server.scope.check_host(host)
            pinned_ip = _resolve_and_pin(host, port, self.server.scope)
        except ScopeError as exc:
            self._send_451(str(exc))
            return
        decision = self.server.breaker.allow(normalize_host(host))
        if not decision.allowed:
            self._send_breaker_open(decision)
            return
        self.server.limiter.acquire(normalize_host(host))
        try:
            upstream = socket.create_connection((pinned_ip, port), self.server.config.run.timeout)
        except OSError as exc:
            self.send_error(502, f"connect failed: {exc}")
            return
        self.server.inc_stat("forwarded_count")
        self.send_response(200, "Connection Established")
        self.end_headers()
        self._tunnel(self.connection, upstream)

    @staticmethod
    def _tunnel(client: socket.socket, upstream: socket.socket) -> None:
        def pipe(src: socket.socket, dst: socket.socket) -> None:
            try:
                while True:
                    chunk = src.recv(16384)
                    if not chunk:
                        break
                    dst.sendall(chunk)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t1 = threading.Thread(target=pipe, args=(client, upstream), daemon=True)
        t2 = threading.Thread(target=pipe, args=(upstream, client), daemon=True)
        t1.start()
        t2.start()
        t1.join(timeout=30)
        t2.join(timeout=30)
        upstream.close()


def serve_gatekeeper(
    config: Config,
    host: str = "127.0.0.1",
    port: int = 8081,
    exchange_log: Path | None = None,
) -> GatekeeperServer:
    return GatekeeperServer((host, port), config, exchange_log=exchange_log)
