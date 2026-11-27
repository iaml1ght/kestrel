"""Unified local dashboard for sessions, hive approvals and the Morning Report.

The dashboard is a localhost-only control surface. It never fetches target
traffic itself: sessions stay in their directory, and every hive action goes
through the documented HTTP API. State-changing endpoints require a custom
header plus an Origin check, the auth cookie is HttpOnly/SameSite=Strict, and
session names are jailed to the sessions root.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import threading
import time
from email.parser import BytesParser
from email.policy import default as email_policy
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import parse_qs, urlsplit

from .core import ConfigError, load_config, utcnow
from .dashboard_page import render_dashboard, render_login
from .digest import SEVERITY_ORDER, build_morning_digest
from .mcp_server import HiveClient, _safe_session_name
from .scope_import import approve_scope_file, import_csv_to_session

COOKIE_NAME = "reconflow_dashboard"
CSRF_HEADER = "X-Requested-With"
CSRF_VALUE = "reconflow-dashboard"
MAX_BODY = 2 * 1024 * 1024
MAX_CSV = 1024 * 1024
SESSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
ACTOR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,63}$")
BOT_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
APPROVAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


def _rss_bytes() -> int:
    try:
        parts = Path("/proc/self/statm").read_text(encoding="ascii").split()
        if len(parts) >= 2:
            return int(parts[1]) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError):
        pass
    return 0


class DashboardError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def _safe_session(name: str) -> str:
    try:
        return _safe_session_name(name)
    except ValueError as exc:
        raise DashboardError(400, f"invalid session name: {name!r}") from exc


def _safe_approval_id(raw: str) -> str:
    value = (raw or "").strip()
    if not APPROVAL_RE.fullmatch(value):
        raise DashboardError(400, "invalid approval id")
    return value


def _safe_actor(raw: str) -> str:
    actor = (raw or "").strip() or "dashboard"
    if not ACTOR_RE.fullmatch(actor):
        return "dashboard"
    return actor


def _json_bytes(payload: Any) -> bytes:
    return json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        *,
        sessions_root: str | Path,
        token: str = "",
        hive_url: str = "http://127.0.0.1:8787",
        hive_token: str = "",
        kestrel_bin: str | Path | None = None,
        actor: str = "dashboard",
        max_concurrent_requests: int = 32,
        request_timeout: float = 15.0,
        digest_cache_ttl: float = 10.0,
    ) -> None:
        super().__init__(address, DashboardHandler)
        self.sessions_root = Path(sessions_root).expanduser().resolve()
        self.sessions_root.mkdir(parents=True, exist_ok=True)
        self.token = token
        self.hive_url = hive_url.rstrip("/")
        self.hive_token = hive_token
        self.kestrel_bin = str(kestrel_bin) if kestrel_bin else None
        self.actor = _safe_actor(actor)
        self.started_at = utcnow()
        self.max_concurrent_requests = max(1, int(max_concurrent_requests))
        self.request_timeout = max(1.0, float(request_timeout))
        self.digest_cache_ttl = max(0.0, float(digest_cache_ttl))
        self._concurrency = threading.BoundedSemaphore(self.max_concurrent_requests)
        self._metrics_lock = threading.Lock()
        self.active_requests = 0
        self.rejected_503 = 0
        self.sessions_cache_hits = 0
        self.sessions_cache_misses = 0
        self.digest_count = 0
        self.digest_last_ms = 0.0
        self.digest_max_ms = 0.0
        self._sessions_cache_lock = threading.Lock()
        self._sessions_cache_key: tuple[Any, ...] | None = None
        self._sessions_cache_val: list[dict[str, Any]] = []

    def invalidate_sessions_cache(self) -> None:
        with self._sessions_cache_lock:
            self._sessions_cache_key = None

    def metrics_snapshot(self) -> dict[str, Any]:
        with self._metrics_lock:
            return {
                "rss_bytes": _rss_bytes(),
                "active_requests": self.active_requests,
                "max_concurrent_requests": self.max_concurrent_requests,
                "rejected_503": self.rejected_503,
                "sessions_cache_hits": self.sessions_cache_hits,
                "sessions_cache_misses": self.sessions_cache_misses,
                "digest_count": self.digest_count,
                "digest_last_ms": round(self.digest_last_ms, 3),
                "digest_max_ms": round(self.digest_max_ms, 3),
            }

    def session_dir(self, name: str) -> Path:
        safe = _safe_session(name)
        candidate = (self.sessions_root / safe).resolve()
        if candidate.parent != self.sessions_root:
            raise DashboardError(400, "session escapes the sessions root")
        if not candidate.is_dir():
            raise DashboardError(404, f"session not found: {safe}")
        return candidate

    def hive(self) -> HiveClient:
        return HiveClient(self.hive_url, token=self.hive_token, timeout=8.0)

    def audit(self, action: str, *, session: str = "", actor: str = "", detail: str = "") -> None:
        entry = {
            "at": utcnow(),
            "action": action,
            "session": session,
            "actor": actor or self.actor,
            "detail": detail[:300],
        }
        path = self.sessions_root / "dashboard-audit.jsonl"
        try:
            with path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
            os.chmod(path, 0o600)
        except OSError:
            pass


class DashboardHandler(BaseHTTPRequestHandler):
    server: DashboardServer

    server_version = "reconflow-dashboard/1.0"
    sys_version = ""

    def setup(self) -> None:
        super().setup()
        try:
            self.connection.settimeout(self.server.request_timeout)
        except OSError:
            pass

    # ---------------------------------------------------------------- plumbing
    def log_message(self, *args: object) -> None:
        return

    def _send(self, status: int, body: bytes, content_type: str, *, extra: Mapping[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload: Any) -> None:
        self._send(status, _json_bytes(payload), "application/json; charset=utf-8")

    def _html(self, status: int, html: str) -> None:
        self._send(status, html.encode("utf-8"), "text/html; charset=utf-8", extra={"Content-Security-Policy": _csp()})

    def _redirect(self, location: str, *, cookie: str = "") -> None:
        extra = {"Location": location}
        if cookie:
            extra["Set-Cookie"] = cookie
        self._send(303, b"", "text/plain", extra=extra)

    def _error(self, status: int, message: str) -> None:
        self._json(status, {"ok": False, "error": message})

    def _read_body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError as exc:
            raise DashboardError(400, "invalid Content-Length") from exc
        if length < 0 or length > MAX_BODY:
            raise DashboardError(413, "request body too large")
        return self.rfile.read(length) if length else b""

    def _json_body(self) -> dict[str, Any]:
        raw = self._read_body()
        if not raw:
            return {}
        try:
            payload = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise DashboardError(400, "invalid JSON body") from exc
        if not isinstance(payload, dict):
            raise DashboardError(400, "JSON body must be an object")
        return payload

    def _cookie_token(self) -> str:
        raw = self.headers.get("Cookie", "")
        cookie = SimpleCookie()
        try:
            cookie.load(raw)
        except Exception:
            return ""
        morsel = cookie.get(COOKIE_NAME)
        return morsel.value if morsel else ""

    def _authorized(self) -> bool:
        if not self.server.token:
            return True
        supplied = self._cookie_token() or self.headers.get("X-Dashboard-Token", "")
        return bool(supplied) and hmac.compare_digest(supplied, self.server.token)

    def _guard(self, *, api: bool = True, csrf: bool = True) -> None:
        if not self._authorized():
            raise DashboardError(401, "authentication required")
        origin = self.headers.get("Origin", "")
        if origin:
            target = urlsplit(origin)
            host = self.headers.get("Host", "")
            if target.netloc != host or target.scheme not in ("http", "https"):
                raise DashboardError(403, "cross-origin request rejected")
        if csrf and self.headers.get(CSRF_HEADER, "") != CSRF_VALUE:
            raise DashboardError(403, "missing dashboard request header")
        if api and self.command == "POST":
            ctype = self.headers.get("Content-Type", "")
            if not (ctype.startswith("application/json") or ctype.startswith("multipart/form-data") or ctype.startswith("application/x-www-form-urlencoded")):
                raise DashboardError(415, "unsupported content type")

    def _run_bounded(self, fn: Any) -> None:
        if not self.server._concurrency.acquire(blocking=False):
            with self.server._metrics_lock:
                self.server.rejected_503 += 1
            self._error(503, "server overloaded; retry shortly")
            return
        with self.server._metrics_lock:
            self.server.active_requests += 1
        try:
            fn()
        finally:
            with self.server._metrics_lock:
                self.server.active_requests -= 1
            self.server._concurrency.release()

    # ---------------------------------------------------------------- GET routes
    def do_GET(self) -> None:
        self._run_bounded(self._handle_get)

    def _handle_get(self) -> None:
        path = urlsplit(self.path).path
        try:
            if path == "/healthz":
                self._json(200, {"ok": True, "started_at": self.server.started_at})
                return
            if path == "/login":
                self._html(200, render_login(""))
                return
            if not self._authorized():
                if path.startswith("/api/"):
                    self._error(401, "authentication required")
                else:
                    self._html(200, render_login(""))
                return
            if path == "/":
                self._html(200, render_dashboard(token_required=bool(self.server.token), actor=self.server.actor))
                return
            if path == "/api/metrics":
                self._json(200, {"ok": True, "metrics": self.server.metrics_snapshot()})
                return
            if path == "/api/sessions":
                self._json(200, {"ok": True, "sessions": self._sessions()})
                return
            if path == "/api/hive/status":
                self._json(200, {"ok": True, "hive": self._hive_status()})
                return
            if path == "/api/hive/approvals":
                self._json(200, {"ok": True, "approvals": self._approvals()})
                return
            match = re.fullmatch(r"/api/sessions/([^/]+)/morning", path)
            if match:
                query = parse_qs(urlsplit(self.path).query)
                severity = (query.get("severity") or [""])[0].upper()
                payload = self._morning(match.group(1), severity)
                raw = _json_bytes(payload)
                etag = f'"{hashlib.sha256(raw).hexdigest()[:16]}"'
                if self.headers.get("If-None-Match", "").strip() == etag:
                    self._send(304, b"", "application/json; charset=utf-8", extra={"ETag": etag})
                    return
                self._send(200, raw, "application/json; charset=utf-8", extra={"ETag": etag})
                return
            self._error(404, "not found")
        except DashboardError as exc:
            self._error(exc.status, exc.message)
        except Exception:
            self._error(500, "internal error")

    # --------------------------------------------------------------- POST routes
    def do_POST(self) -> None:
        self._run_bounded(self._handle_post)

    def _handle_post(self) -> None:
        path = urlsplit(self.path).path
        try:
            if path == "/login":
                self._login()
                return
            if path == "/logout":
                self._redirect("/login", cookie=f"{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
                return
            self._guard()
            if path == "/api/sessions/upload":
                self._json(201, self._upload())
                return
            match = re.fullmatch(r"/api/sessions/([^/]+)/approve", path)
            if match:
                self._json(200, self._approve(match.group(1)))
                return
            if path == "/api/hive/prompt":
                self._json(200, self._prompt())
                return
            match = re.fullmatch(r"/api/hive/approvals/([^/]+)", path)
            if match:
                self._json(200, self._decide(match.group(1)))
                return
            self._error(404, "not found")
        except DashboardError as exc:
            self._error(exc.status, exc.message)
        except Exception:
            self._error(500, "internal error")

    # --------------------------------------------------------------- handlers
    def _login(self) -> None:
        if not self.server.token:
            self._redirect("/")
            return
        body = self._read_body()
        ctype = self.headers.get("Content-Type", "")
        supplied = ""
        if ctype.startswith("application/x-www-form-urlencoded"):
            form = parse_qs(body.decode("utf-8", errors="replace"))
            supplied = (form.get("token") or [""])[0]
        else:
            try:
                supplied = str(json.loads(body or b"{}").get("token") or "")
            except (json.JSONDecodeError, AttributeError):
                supplied = ""
        if not supplied or not hmac.compare_digest(supplied, self.server.token):
            self._html(403, render_login("Invalid dashboard token."))
            return
        cookie = f"{COOKIE_NAME}={supplied}; Path=/; HttpOnly; SameSite=Strict"
        self._redirect("/", cookie=cookie)

    def _sessions_fingerprint(self) -> tuple[Any, ...]:
        try:
            root_mt = self.server.sessions_root.stat().st_mtime_ns
            entries = sorted(self.server.sessions_root.iterdir(), key=lambda p: p.name)
        except OSError:
            return ()
        sig: list[Any] = [root_mt]
        for entry in entries:
            if not entry.is_dir() or entry.name.startswith(".") or not SESSION_RE.fullmatch(entry.name):
                continue
            scope_path = entry / "scope.toml"
            packets_dir = entry / "packets"
            latest_json = entry / "recon-out" / "latest.json"
            def _mt(p: Path) -> int:
                try:
                    return p.stat().st_mtime_ns
                except OSError:
                    return 0
            sig.append((entry.name, _mt(entry), _mt(scope_path), _mt(packets_dir), _mt(latest_json)))
        return tuple(sig)

    def _sessions(self) -> list[dict[str, Any]]:
        fp = self._sessions_fingerprint()
        with self.server._sessions_cache_lock:
            if self.server._sessions_cache_key == fp and fp:
                with self.server._metrics_lock:
                    self.server.sessions_cache_hits += 1
                return [dict(row) for row in self.server._sessions_cache_val]

        sessions: list[dict[str, Any]] = []
        try:
            entries = sorted(self.server.sessions_root.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True)
        except OSError:
            return sessions
        for entry in entries:
            if not entry.is_dir() or entry.name.startswith("."):
                continue
            if not SESSION_RE.fullmatch(entry.name):
                continue
            scope_path = entry / "scope.toml"
            if not scope_path.is_file():
                continue
            row: dict[str, Any] = {
                "name": entry.name,
                "path": str(entry),
                "modified_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(entry.stat().st_mtime)),
                "authorized": False,
                "program": entry.name,
                "packets": 0,
                "confirmed": 0,
                "error": "",
            }
            try:
                cfg = load_config(scope_path)
                row.update({
                    "authorized": cfg.scope.authorized,
                    "program": cfg.scope.program,
                    "scope_hash": cfg.scope.fingerprint(),
                    "include": [p.raw for p in cfg.scope.include],
                })
            except ConfigError as exc:
                row["error"] = str(exc)
            packets = entry / "packets"
            if packets.is_dir():
                row["packets"] = len(list(packets.glob("*.json")))
            latest = entry / "recon-out" / "latest.json"
            if latest.is_file():
                try:
                    data = json.loads(latest.read_text(encoding="utf-8"))
                    row["confirmed"] = int(data.get("confirmed") or 0)
                except (OSError, ValueError, TypeError):
                    pass
            sessions.append(row)

        with self.server._sessions_cache_lock:
            self.server._sessions_cache_key = fp
            self.server._sessions_cache_val = [dict(r) for r in sessions]
        with self.server._metrics_lock:
            self.server.sessions_cache_misses += 1
        return sessions

    def _morning(self, name: str, severity: str) -> dict[str, Any]:
        session = self.server.session_dir(name)
        if severity and severity not in SEVERITY_ORDER:
            raise DashboardError(400, f"unknown severity {severity!r}")
        t0 = time.perf_counter()
        digest = build_morning_digest(
            session,
            kestrel_bin=self.server.kestrel_bin,
            hive_url=self.server.hive_url,
            hive_token=self.server.hive_token,
            use_cache=self.server.digest_cache_ttl > 0,
            cache_ttl=self.server.digest_cache_ttl,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        with self.server._metrics_lock:
            self.server.digest_count += 1
            self.server.digest_last_ms = elapsed_ms
            if elapsed_ms > self.server.digest_max_ms:
                self.server.digest_max_ms = elapsed_ms
        if severity:
            digest["confirmed"] = [row for row in digest.get("confirmed", []) if row.get("severity") == severity]
            digest["filter"] = severity
        else:
            digest["filter"] = "ALL"
        return {"ok": True, "digest": digest}

    def _upload(self) -> dict[str, Any]:
        ctype = self.headers.get("Content-Type", "")
        if ctype.startswith("multipart/form-data"):
            fields, files = _parse_multipart(self._read_body(), ctype)
            raw = files.get("file") or files.get("csv")
            if raw is None:
                raise DashboardError(400, "multipart upload needs a file field")
            if len(raw) > MAX_CSV:
                raise DashboardError(413, "CSV is larger than 1 MiB")
            name = (fields.get("name") or "").strip()
            program = (fields.get("program") or name).strip()
            try:
                csv_text = raw.decode("utf-8-sig")
            except UnicodeDecodeError as exc:
                raise DashboardError(400, "CSV must be UTF-8") from exc
        else:
            payload = self._json_body()
            name = str(payload.get("name") or "").strip()
            program = str(payload.get("program") or name).strip()
            csv_text = str(payload.get("csv") or "")
            if not csv_text:
                raise DashboardError(400, "JSON upload needs a csv string")
            if len(csv_text.encode("utf-8")) > MAX_CSV:
                raise DashboardError(413, "CSV is larger than 1 MiB")
        safe = _safe_session(name)
        if not program or len(program) > 120:
            raise DashboardError(400, "program must be 1..120 characters")
        target = self.server.sessions_root / safe
        try:
            target.mkdir(parents=False, exist_ok=False)
        except FileExistsError as exc:
            raise DashboardError(409, f"session already exists: {safe}") from exc
        except OSError as exc:
            raise DashboardError(400, f"cannot create session: {exc}") from exc
        created = True
        try:
            summary = import_csv_to_session(
                csv_text,
                program=program,
                out_dir=target,
                is_raw_csv=True,
                force=False,
            )
        except ConfigError as exc:
            if created and target.is_dir():
                shutil.rmtree(target, ignore_errors=True)
            raise DashboardError(400, f"CSV rejected: {exc}") from exc
        self.server.invalidate_sessions_cache()
        self.server.audit("import", session=safe, detail=program)
        return {"ok": True, "session": summary}

    def _approve(self, name: str) -> dict[str, Any]:
        session = self.server.session_dir(name)
        payload = self._json_body()
        actor = _safe_actor(str(payload.get("actor") or self.server.actor))
        scope_path = session / "scope.toml"
        try:
            result = approve_scope_file(scope_path, authorized_by=actor, sync=True)
        except ConfigError as exc:
            raise DashboardError(400, f"approval failed: {exc}") from exc
        self.server.invalidate_sessions_cache()
        self.server.audit("approve", session=session.name, actor=actor, detail="scope authorized")
        return {"ok": True, "session": session.name, "approval": result}

    def _prompt(self) -> dict[str, Any]:
        payload = self._json_body()
        prompt = str(payload.get("prompt") or "").strip()
        bot = str(payload.get("bot") or "hunter").strip().lower()
        if not prompt or len(prompt) > 8000:
            raise DashboardError(400, "prompt must be 1..8000 characters")
        if not BOT_RE.fullmatch(bot):
            raise DashboardError(400, "invalid bot name")
        try:
            task = self.server.hive().create_task(prompt, bot=bot)
        except RuntimeError as exc:
            raise DashboardError(502, f"hive unavailable: {exc}") from exc
        self.server.audit("prompt", detail=f"{bot}: {prompt[:80]}")
        return {"ok": True, "task": task}

    def _approvals(self) -> list[dict[str, Any]]:
        try:
            approvals = self.server.hive().approvals()
        except RuntimeError as exc:
            raise DashboardError(502, f"hive unavailable: {exc}") from exc
        if not isinstance(approvals, list):
            return []
        return [row for row in approvals if isinstance(row, dict)]

    def _decide(self, approval_id: str) -> dict[str, Any]:
        safe = _safe_approval_id(approval_id)
        payload = self._json_body()
        if not isinstance(payload.get("ok"), bool):
            raise DashboardError(400, "ok must be a JSON boolean")
        ok = payload["ok"]
        note = str(payload.get("note") or "")[:500]
        try:
            result = self.server.hive().decide_approval(safe, ok, note=note)
        except RuntimeError as exc:
            raise DashboardError(502, f"hive unavailable: {exc}") from exc
        self.server.audit("approval", detail=f"{safe}: {'approve' if ok else 'reject'}")
        return {"ok": True, "approval": result}

    def _hive_status(self) -> dict[str, Any]:
        try:
            overview = self.server.hive().overview()
        except RuntimeError as exc:
            return {"reachable": False, "url": self.server.hive_url, "error": str(exc)}
        return {"reachable": True, "url": self.server.hive_url, "overview": overview}


def _csp() -> str:
    return (
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; "
        "base-uri 'none'; form-action 'self'"
    )


def _parse_multipart(body: bytes, content_type: str) -> tuple[dict[str, str], dict[str, bytes]]:
    header = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8")
    try:
        message = BytesParser(policy=email_policy).parsebytes(header + body)
    except Exception as exc:
        raise DashboardError(400, f"invalid multipart body: {exc}") from exc
    if not message.is_multipart():
        raise DashboardError(400, "invalid multipart body")
    fields: dict[str, str] = {}
    files: dict[str, bytes] = {}
    for part in message.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if not name:
            continue
        data = part.get_payload(decode=True) or b""
        filename = part.get_filename()
        if filename:
            if not filename.lower().endswith(".csv"):
                raise DashboardError(400, "uploaded file must be a .csv")
            files[str(name)] = data
        else:
            fields[str(name)] = data.decode("utf-8", errors="replace")
    return fields, files


def serve_dashboard(
    *,
    host: str = "127.0.0.1",
    port: int = 8095,
    sessions_root: str | Path = "targets",
    token: str = "",
    hive_url: str = "http://127.0.0.1:8787",
    hive_token: str = "",
    kestrel_bin: str | Path | None = None,
    actor: str = "dashboard",
    max_concurrent_requests: int = 32,
    request_timeout: float = 15.0,
    digest_cache_ttl: float = 10.0,
) -> DashboardServer:
    if host not in LOOPBACK_HOSTS:
        raise ValueError("dashboard must bind to a loopback host (127.0.0.1, ::1 or localhost)")
    return DashboardServer(
        (host, int(port)),
        sessions_root=sessions_root,
        token=token,
        hive_url=hive_url,
        hive_token=hive_token,
        kestrel_bin=kestrel_bin,
        actor=actor,
        max_concurrent_requests=max_concurrent_requests,
        request_timeout=request_timeout,
        digest_cache_ttl=digest_cache_ttl,
    )


def run_dashboard(**kwargs: Any) -> None:
    server = serve_dashboard(**kwargs)
    print(f"dashboard listening on http://{server.server_address[0]}:{server.server_address[1]}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


__all__ = ["DashboardError", "DashboardHandler", "DashboardServer", "run_dashboard", "serve_dashboard"]
