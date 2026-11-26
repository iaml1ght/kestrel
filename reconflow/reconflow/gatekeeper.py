"""Gatekeeper: scope-enforcing local HTTP/CONNECT proxy with identity injection,
token-bucket rate limiting + 429 backoff, token redaction, and HTTP exchange log.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import re
import socket
import ssl
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .core import Config, Scope, ScopeError, normalize_host, utcnow
from .net import RateLimiter, _decode_body, _resolve_and_pin

SENSITIVE_HEADER_RE = re.compile(
    r"(?im)^(authorization|cookie|set-cookie|x-api-key|proxy-authorization)\s*:\s*.*$"
)
BEARER_RE = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{8,}")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")
API_KEY_RE = re.compile(r"\b(?:AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,})\b")


SENSITIVE_HEADER_NAMES = frozenset(
    {"authorization", "cookie", "set-cookie", "x-api-key", "proxy-authorization"}
)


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


class ExchangeStore:
    """Thread-safe in-memory + optional JSONL exchange store with HTTPQL-like filter."""

    def __init__(self, log_path: Path | None = None) -> None:
        self._lock = threading.Lock()
        self._items: dict[str, dict[str, Any]] = {}
        self._order: list[str] = []
        self._log_path = log_path
        if log_path is not None:
            log_path.parent.mkdir(parents=True, exist_ok=True)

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
            "request_headers": req_headers,
            "response_headers": resp_headers,
            "response_body": body_text,
            "response_sha256": hashlib.sha256(body).hexdigest(),
            "response_len": len(body),
        }
        with self._lock:
            self._items[exchange_id] = entry
            self._order.append(exchange_id)
            if self._log_path is not None:
                with self._log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return entry

    def get(self, exchange_id: str) -> dict[str, Any] | None:
        with self._lock:
            return self._items.get(exchange_id)

    def query(self, httpql: str = "") -> list[dict[str, Any]]:
        """Minimal HTTPQL subset: req.host.eq:"...", resp.code.eq:200, req.path.cont:"..."."""
        with self._lock:
            rows = [self._items[i] for i in self._order]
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


class GatekeeperServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        config: Config,
        *,
        exchange_log: Path | None = None,
        max_429_retries: int = 2,
        backoff_base: float = 0.25,
    ) -> None:
        self.config = config
        self.scope: Scope = config.scope
        self.limiter = RateLimiter(
            config.rate_limit.requests_per_second,
            burst=config.rate_limit.burst,
        )
        self.store = ExchangeStore(exchange_log)
        self.max_429_retries = max_429_retries
        self.backoff_base = backoff_base
        self.blocked_count = 0
        self.forwarded_count = 0
        super().__init__(server_address, GatekeeperHandler)


class GatekeeperHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: GatekeeperServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_451(self, reason: str) -> None:
        self.server.blocked_count += 1
        payload = json.dumps({"error": "out_of_scope", "detail": reason}).encode("utf-8")
        self.send_response(451, "Unavailable For Legal Reasons")
        self.send_header("Content-Type", "application/json")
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
        self.wfile.write(payload)

    def _handle_api(self) -> bool:
        if not self.path.startswith("/_gatekeeper/"):
            return False
        parsed = urlsplit(self.path)
        if parsed.path == "/_gatekeeper/status":
            self._send_json_api(
                {
                    "ok": True,
                    "program": self.server.scope.program,
                    "authorized": self.server.scope.authorized,
                    "forwarded_count": self.server.forwarded_count,
                    "blocked_count": self.server.blocked_count,
                    "exchange_count": len(self.server.store.query("")),
                }
            )
            return True
        if parsed.path == "/_gatekeeper/history":
            qs = parse_qs(parsed.query)
            q = qs.get("q", [""])[0]
            redact_flag = qs.get("redact", ["1"])[0] != "0"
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
            if redact_flag:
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
        """True when the request points at the gatekeeper itself.

        A browser opened on http://host:port sends an origin-form request whose
        Host is the proxy. Forwarding that to the proxy loops until the timeout
        and fills the exchange log with 502s, so serve a status page instead.
        """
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
        self.wfile.write(payload)

    def _proxy_http(self, method: str) -> None:
        if self._handle_api():
            return
        url = self.path
        if not url.startswith(("http://", "https://")):
            host_hdr = self.headers.get("Host", "")
            url = f"http://{host_hdr}{url}"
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

        content_len = int(self.headers.get("Content-Length", "0") or "0")
        req_body = self.rfile.read(content_len) if content_len > 0 else b""

        fwd_headers: dict[str, str] = {}
        for k, v in self.headers.items():
            if k.lower() in ("proxy-connection", "connection", "keep-alive", "transfer-encoding"):
                continue
            fwd_headers[k] = v
        for k, v in self.server.config.identity.header_dict(self.server.config.run.user_agent).items():
            fwd_headers[k] = v
        fwd_headers["Connection"] = "close"

        path_and_query = parts.path or "/"
        if parts.query:
            path_and_query += "?" + parts.query

        status = 502
        resp_headers: dict[str, str] = {}
        resp_body = b""
        for attempt in range(self.server.max_429_retries + 1):
            self.server.limiter.acquire(host)
            conn: http.client.HTTPConnection | None = None
            try:
                if parts.scheme == "https":
                    ctx = ssl.create_default_context()
                    if not self.server.config.run.verify_tls:
                        ctx.check_hostname = False
                        ctx.verify_mode = ssl.CERT_NONE
                    conn = http.client.HTTPSConnection(
                        host, port, timeout=self.server.config.run.timeout, context=ctx
                    )
                    raw_sock = socket.create_connection((pinned_ip, port), self.server.config.run.timeout)
                    conn.sock = ctx.wrap_socket(raw_sock, server_hostname=host)
                else:
                    conn = http.client.HTTPConnection(
                        host, port, timeout=self.server.config.run.timeout
                    )
                    conn.sock = socket.create_connection((pinned_ip, port), self.server.config.run.timeout)
                conn.request(method, path_and_query, body=req_body, headers=fwd_headers)
                resp = conn.getresponse()
                status = resp.status
                resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                resp_body = resp.read(self.server.config.run.max_body_bytes)
            except OSError as exc:
                status = 502
                resp_body = f"upstream error: {exc}".encode("utf-8")
                resp_headers = {"content-type": "text/plain"}
                break
            finally:
                if conn is not None:
                    conn.close()

            if status == 429 and attempt < self.server.max_429_retries:
                retry_after = resp_headers.get("retry-after")
                try:
                    delay = float(retry_after) if retry_after else self.server.backoff_base * (2 ** attempt)
                except ValueError:
                    delay = self.server.backoff_base * (2 ** attempt)
                time.sleep(min(delay, 5.0))
                continue
            break

        self.server.forwarded_count += 1
        # Store the decoded body, not the wire bytes: an excerpt a human copies
        # from the screen must match what the ledger recorded, and redaction cannot
        # see a token inside a gzip stream. The client still receives the raw bytes.
        entry = self.server.store.record(
            method=method,
            url=url,
            host=normalize_host(host),
            req_headers=fwd_headers,
            status=status,
            resp_headers=resp_headers,
            body=_decode_body(resp_body, resp_headers),
        )
        self.send_response(status)
        for k, v in resp_headers.items():
            if k.lower() in ("transfer-encoding", "connection", "content-length"):
                continue
            self.send_header(k, v)
        self.send_header("X-Gatekeeper-Exchange-Id", entry["id"])
        self.send_header("Content-Length", str(len(resp_body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(resp_body)

    def do_GET(self) -> None:
        self._proxy_http("GET")

    def do_POST(self) -> None:
        self._proxy_http("POST")

    def do_PUT(self) -> None:
        self._proxy_http("PUT")

    def do_DELETE(self) -> None:
        self._proxy_http("DELETE")

    def do_HEAD(self) -> None:
        self._proxy_http("HEAD")

    def do_CONNECT(self) -> None:
        host_port = self.path
        if ":" in host_port:
            host, port_s = host_port.rsplit(":", 1)
            port = int(port_s)
        else:
            host, port = host_port, 443
        try:
            self.server.scope.check_host(host)
            pinned_ip = _resolve_and_pin(host, port, self.server.scope)
        except ScopeError as exc:
            self._send_451(str(exc))
            return
        self.server.limiter.acquire(normalize_host(host))
        try:
            upstream = socket.create_connection((pinned_ip, port), self.server.config.run.timeout)
        except OSError as exc:
            self.send_error(502, f"connect failed: {exc}")
            return
        self.server.forwarded_count += 1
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
