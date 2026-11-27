"""Out-of-band interaction plumbing (Interactsh + local listener).

Blind SSRF, blind RCE and blind SQLi only become findings when the target
talks back. This module owns that channel: it registers with an Interactsh
server, mints per-injection hostnames, polls and decrypts the callbacks, and
can run a loopback HTTP listener for labs where the target can reach us.

The OOB control plane is infrastructure, not target traffic: it goes direct to
the OOB server (TLS verified), never through the target-scope gatekeeper.
"""
from __future__ import annotations

import base64
import json
import os
import re
import secrets
import ssl
import string
import tempfile
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterable
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .core import utcnow
from .net import get_ssl_context

ZBASE32 = "ybndrfg8ejkmcpqxot1uwisza345h769"
TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9-]{3,40}$")
DEFAULT_SERVERS = ("https://oast.pro", "https://oast.live", "https://oast.site")


class OobError(Exception):
    """Registration, polling or decryption failed."""


def zbase32_encode(data: bytes) -> str:
    bits = "".join(f"{byte:08b}" for byte in data)
    bits += "0" * ((5 - len(bits) % 5) % 5)
    return "".join(ZBASE32[int(bits[index:index + 5], 2)] for index in range(0, len(bits), 5))


def zbase32_decode(text: str) -> bytes:
    bits = "".join(f"{ZBASE32.index(ch):05b}" for ch in text if ch in ZBASE32)
    return bytes(int(bits[index:index + 8], 2) for index in range(0, len(bits) - 7, 8))


def new_token(prefix: str = "kestrel") -> str:
    return f"{prefix}{secrets.token_hex(6)}"


def _http(
    method: str,
    url: str,
    *,
    payload: dict[str, Any] | None = None,
    timeout: float = 15.0,
    verify_tls: bool = True,
    max_bytes: int = 1048576,
) -> tuple[int, bytes]:
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    request = Request(url, data=data, headers=headers, method=method)
    context = get_ssl_context(verify_tls)
    try:
        with urlopen(request, timeout=timeout, context=context) as handle:
            return int(handle.status), handle.read(max_bytes)
    except HTTPError as exc:
        return int(exc.code), exc.read(max_bytes)
    except (URLError, TimeoutError, OSError) as exc:
        raise OobError(f"{method} {urlsplit(url).path} failed: {exc}") from exc


class InteractshClient:
    """Minimal Interactsh client: register, poll, decrypt, deregister."""

    def __init__(
        self,
        server: str = DEFAULT_SERVERS[0],
        *,
        timeout: float = 15.0,
        verify_tls: bool = True,
        poll_interval: float = 5.0,
        private_key: rsa.RSAPrivateKey | None = None,
        secret: str = "",
        correlation_id: str = "",
        domain: str = "",
        nonce: bytes | None = None,
    ) -> None:
        parts = urlsplit(server)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise OobError(f"invalid Interactsh server URL: {server!r}")
        if parts.scheme == "http" and parts.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise OobError("refusing plaintext Interactsh registration to a non-local server")
        self.server = server.rstrip("/")
        self.server_host = parts.netloc
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.poll_interval = poll_interval
        self.private_key = private_key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.secret = secret or base64.b64encode(secrets.token_bytes(32)).decode()
        self.correlation_id = correlation_id or "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(20))
        self.nonce = nonce if nonce is not None else secrets.token_bytes(8)
        self.domain = domain or f"{self.correlation_id}{zbase32_encode(self.nonce)}.{parts.hostname}"
        if not self.domain.endswith("." + (parts.hostname or "")):
            raise OobError("OOB domain does not belong to the configured server")
        self.registered = False

    def _public_key_pem(self) -> bytes:
        der = self.private_key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        encoded = base64.b64encode(der)
        return b"-----BEGIN RSA PUBLIC KEY-----\n" + encoded + b"\n-----END RSA PUBLIC KEY-----\n"

    def _registration(self) -> dict[str, str]:
        return {
            "public-key": base64.b64encode(self._public_key_pem()).decode(),
            "secret-key": self.secret,
            "correlation-id": self.correlation_id,
        }

    def register(self) -> "InteractshClient":
        status, body = _http(
            "POST",
            self.server + "/register",
            payload=self._registration(),
            timeout=self.timeout,
            verify_tls=self.verify_tls,
        )
        if not 200 <= status < 300:
            raise OobError(f"Interactsh register returned HTTP {status}: {body[:200]!r}")
        self.registered = True
        return self

    def poll(self) -> list[dict[str, Any]]:
        if not self.registered:
            self.register()
        query = urlencode({"id": self.correlation_id, "secret": self.secret})
        status, body = _http("GET", self.server + "/poll?" + query, timeout=self.timeout, verify_tls=self.verify_tls)
        if not 200 <= status < 300:
            raise OobError(f"Interactsh poll returned HTTP {status}")
        if not body.strip():
            return []
        try:
            envelope = json.loads(body)
        except json.JSONDecodeError as exc:
            raise OobError(f"Interactsh poll returned invalid JSON: {exc}") from exc
        data = envelope.get("data") or []
        if not data:
            return []
        key_b64 = str(envelope.get("aes_key") or "")
        if not key_b64:
            raise OobError("Interactsh poll response has no aes_key")
        try:
            key = self.private_key.decrypt(
                base64.b64decode(key_b64),
                padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
            )
        except Exception as exc:
            raise OobError(f"could not unwrap Interactsh AES key: {exc}") from exc
        events: list[dict[str, Any]] = []
        for item in data:
            try:
                raw = base64.b64decode(item)
                plaintext = Cipher(algorithms.AES(key), modes.CTR(raw[:16])).decryptor().update(raw[16:])
                event = json.loads(plaintext)
            except (ValueError, TypeError, json.JSONDecodeError):
                continue
            if isinstance(event, dict):
                event.setdefault("source", "interactsh")
                event.setdefault("received_at", utcnow())
                events.append(event)
        return events

    def close(self, *, deregister: bool = True) -> None:
        if not self.registered:
            return
        if deregister:
            try:
                _http(
                    "POST",
                    self.server + "/deregister",
                    payload=self._registration(),
                    timeout=min(5.0, self.timeout),
                    verify_tls=self.verify_tls,
                )
            except OobError:
                pass
        self.registered = False

    def payload(self, token: str, *, scheme: str = "http", path: str = "/") -> str:
        if not TOKEN_RE.fullmatch(token):
            raise OobError(f"invalid OOB token {token!r}")
        suffix = path if path.startswith("/") else "/" + path
        return f"{scheme}://{token}.{self.domain}{suffix}"

    # ----------------------------------------------------------- persisted state
    def to_state(self) -> dict[str, Any]:
        """Serialize registration material for a later oob poll process."""
        key_pem = self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("ascii")
        return {
            "server": self.server,
            "private_key": key_pem,
            "secret": self.secret,
            "correlation_id": self.correlation_id,
            "domain": self.domain,
            "timeout": self.timeout,
            "verify_tls": self.verify_tls,
        }

    @classmethod
    def from_state(cls, state: dict[str, Any]) -> "InteractshClient":
        if not isinstance(state, dict):
            raise OobError("OOB state must be a JSON object")
        if int(state.get("version") or 1) != 1:
            raise OobError("unsupported OOB state version")
        try:
            loaded = serialization.load_pem_private_key(
                str(state["private_key"]).encode("ascii"), password=None
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise OobError(f"invalid OOB private key in state: {exc}") from exc
        if not isinstance(loaded, rsa.RSAPrivateKey):
            raise OobError("OOB state key is not an RSA private key")
        client = cls(
            str(state.get("server") or DEFAULT_SERVERS[0]),
            timeout=float(state.get("timeout") or 15.0),
            verify_tls=bool(state.get("verify_tls", True)),
            private_key=loaded,
            secret=str(state.get("secret") or ""),
            correlation_id=str(state.get("correlation_id") or ""),
            domain=str(state.get("domain") or ""),
        )
        if not client.secret or not client.correlation_id:
            raise OobError("OOB state is missing secret or correlation id")
        client.registered = True
        return client

    def save_state(self, path: str | Path, *, token: str = "") -> Path:
        """Atomically write a 0600 state file; the key never appears in logs."""
        target = Path(path).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = {"version": 1, "client": self.to_state(), "token": token}
        fd, tmp_name = tempfile.mkstemp(prefix=".oob-state-", dir=str(target.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                fd = -1
                json.dump(payload, handle, ensure_ascii=False)
                handle.write("\n")
            os.replace(tmp_name, target)
        finally:
            if fd >= 0:
                os.close(fd)
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        return target

    @classmethod
    def load_state(cls, path: str | Path) -> tuple["InteractshClient", str]:
        target = Path(path).expanduser()
        try:
            mode = target.stat().st_mode & 0o777
        except OSError as exc:
            raise OobError(f"cannot read OOB state {target}: {exc}") from exc
        if mode & 0o077:
            raise OobError(f"OOB state {target} is group/world readable; chmod 600 it")
        try:
            payload = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise OobError(f"invalid OOB state {target}: {exc}") from exc
        if not isinstance(payload, dict):
            raise OobError("OOB state must be a JSON object")
        client = cls.from_state(payload.get("client") or {})
        return client, str(payload.get("token") or "")


class LocalOobListener:
    """Loopback HTTP listener that records every callback for a lab target."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        log_path: str | Path | None = None,
        max_body: int = 65536,
    ) -> None:
        self.host = host
        self.port = int(port)
        self.log_path = Path(log_path).expanduser() if log_path else None
        self.max_body = max_body
        self.max_events = 10000
        self._events: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        if self._httpd is None:
            raise OobError("listener is not running")
        bound_host = "127.0.0.1" if self.host in ("0.0.0.0", "::") else self.host
        return f"http://{bound_host}:{self._httpd.server_address[1]}"

    def start(self) -> "LocalOobListener":
        listener = self

        class Handler(BaseHTTPRequestHandler):
            def _record(self) -> None:
                try:
                    length = max(0, int(self.headers.get("Content-Length", "0") or "0"))
                except ValueError:
                    length = 0
                body = self.rfile.read(min(length, listener.max_body)) if length else b""
                listener._record(self.command, self.path, dict(self.headers), body, self.client_address[0])
                payload = b"ok"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)

            do_GET = _record
            do_POST = _record
            do_PUT = _record
            do_PATCH = _record
            do_DELETE = _record
            do_HEAD = _record

            def log_message(self, *args: object) -> None:
                return

        class _Server(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        self._httpd = _Server((self.host, self.port), Handler)
        self._httpd.server_version = "reconflow-oob/1.0"
        self._httpd.sys_version = ""
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    @staticmethod
    def _safe_headers(headers: dict[str, str]) -> dict[str, str]:
        safe: dict[str, str] = {}
        for key, value in headers.items():
            lowered = key.lower()
            if lowered in ("authorization", "cookie", "proxy-authorization", "x-api-key"):
                safe[key] = "[REDACTED]"
            else:
                safe[key] = str(value)[:512]
        return safe

    def _record(self, method: str, path: str, headers: dict[str, str], body: bytes, remote: str) -> None:
        parts = urlsplit(path)
        event = {
            "source": "local",
            "method": method,
            "path": parts.path[:2048],
            "query": parts.query[:2048],
            "headers": self._safe_headers(headers),
            "body": body[:self.max_body].decode("utf-8", errors="replace"),
            "remote": remote,
            "received_at": utcnow(),
        }
        with self._cond:
            self._events.append(event)
            if len(self._events) > self.max_events:
                del self._events[: len(self._events) - self.max_events]
            if self.log_path is not None:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(event, ensure_ascii=False) + "\n")
                try:
                    os.chmod(self.log_path, 0o600)
                except OSError:
                    pass
            self._cond.notify_all()

    def poll(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._events)

    def wait_for(self, token: str, *, timeout: float = 30.0, interval: float = 0.5) -> dict[str, Any] | None:
        deadline = time.monotonic() + max(0.0, timeout)
        with self._cond:
            while True:
                for event in self._events:
                    if token in json.dumps(event, ensure_ascii=False):
                        return event
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self._cond.wait(timeout=min(remaining, max(0.05, interval)))

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> "LocalOobListener":
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()


@dataclass(slots=True)
class OobHit:
    token: str
    source: str
    event: dict[str, Any]
    received_at: str = field(default_factory=utcnow)

    def as_dict(self) -> dict[str, Any]:
        return {"token": self.token, "source": self.source, "event": self.event, "received_at": self.received_at}


_CANDIDATE_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9-]{3,40}")


class OobCorrelator:
    """Mint tokens, poll every source, and attribute callbacks to injections.

    Uses O(1) candidate-token hash intersection and bounded LRU/TTL maps so
    long-running sessions do not degrade to O(tokens * events) or leak RAM.
    """

    def __init__(
        self,
        sources: Iterable[Any],
        *,
        tokens: Iterable[str] = (),
        max_seen: int = 10000,
        seen_ttl: float = 3600.0,
        max_tokens: int = 5000,
        max_hits_per_token: int = 500,
    ) -> None:
        self.sources = list(sources)
        if not self.sources:
            raise OobError("OobCorrelator needs at least one source")
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._max_seen = max(16, int(max_seen))
        self._seen_ttl = max(1.0, float(seen_ttl))
        self._max_tokens = max(16, int(max_tokens))
        self._max_hits_per_token = max(1, int(max_hits_per_token))
        self._tokens: OrderedDict[str, None] = OrderedDict((t, None) for t in tokens)
        self._fallback_tokens: set[str] = {t for t in self._tokens if not TOKEN_RE.fullmatch(t)}
        self._hits: OrderedDict[str, list[OobHit]] = OrderedDict()
        self._seen: OrderedDict[str, float] = OrderedDict()
        self.errors: list[str] = []

    def register_token(self, token: str | None = None) -> str:
        value = token or new_token()
        if not TOKEN_RE.fullmatch(value):
            raise OobError(f"invalid OOB token {value!r}")
        with self._lock:
            self._tokens[value] = None
            self._tokens.move_to_end(value)
            while len(self._tokens) > self._max_tokens:
                evicted, _ = self._tokens.popitem(last=False)
                self._hits.pop(evicted, None)
                self._fallback_tokens.discard(evicted)
        return value

    def payload(self, token: str, *, scheme: str = "http", path: str = "/") -> str:
        for source in self.sources:
            if hasattr(source, "payload"):
                return source.payload(token, scheme=scheme, path=path)  # type: ignore[no-any-return]
        listener = self.sources[0]
        if not hasattr(listener, "url"):
            raise OobError("no source can generate an OOB payload URL")
        return f"{listener.url}/{token}"  # type: ignore[attr-defined]

    def _evict_seen_locked(self, now: float) -> None:
        while self._seen:
            oldest_key, exp = next(iter(self._seen.items()))
            if exp <= now or len(self._seen) > self._max_seen:
                self._seen.popitem(last=False)
            else:
                break

    def poll_once(self) -> list[OobHit]:
        fresh: list[OobHit] = []
        now = time.monotonic()
        with self._lock:
            if not self._tokens:
                return fresh
            token_set = set(self._tokens.keys())
            fallback = set(self._fallback_tokens)
        for source in self.sources:
            try:
                events = source.poll()
            except Exception as exc:
                with self._lock:
                    self.errors.append(f"{type(source).__name__}: {exc}")
                    del self.errors[:-200]
                continue
            src_id = id(source)
            for event in events:
                blob = json.dumps(event, ensure_ascii=False, default=str)
                matched = token_set.intersection(_CANDIDATE_TOKEN_RE.findall(blob))
                if fallback:
                    for tok in fallback:
                        if tok in blob:
                            matched.add(tok)
                if not matched:
                    continue
                blob_hash = hashlib_sha(blob)
                with self._cond:
                    self._evict_seen_locked(now)
                    for token in matched:
                        if token not in self._tokens:
                            continue
                        key = f"{src_id}:{token}:{blob_hash}"
                        if key in self._seen:
                            continue
                        self._seen[key] = now + self._seen_ttl
                        self._seen.move_to_end(key)
                        while len(self._seen) > self._max_seen:
                            self._seen.popitem(last=False)
                        hit = OobHit(token=token, source=str(event.get("source", "oob")), event=dict(event))
                        bucket = self._hits.setdefault(token, [])
                        bucket.append(hit)
                        if len(bucket) > self._max_hits_per_token:
                            del bucket[: len(bucket) - self._max_hits_per_token]
                        self._hits.move_to_end(token)
                        fresh.append(hit)
                    if fresh:
                        self._cond.notify_all()
        return fresh

    def wait_for(self, token: str, *, timeout: float = 60.0, interval: float = 2.0) -> list[OobHit]:
        deadline = time.monotonic() + max(0.0, timeout)
        local_sources = [s for s in self.sources if isinstance(s, LocalOobListener)]
        while True:
            self.poll_once()
            hits = self.hits_for(token)
            if hits:
                return hits
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return []
            wait_s = min(remaining, max(0.05, interval))
            if len(local_sources) == 1 and len(self.sources) == 1:
                with local_sources[0]._cond:
                    local_sources[0]._cond.wait(timeout=wait_s)
            else:
                with self._cond:
                    self._cond.wait(timeout=wait_s)

    def hits_for(self, token: str) -> list[OobHit]:
        with self._lock:
            return list(self._hits.get(token, []))


def hashlib_sha(text: str) -> str:
    import hashlib

    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


__all__ = [
    "DEFAULT_SERVERS",
    "InteractshClient",
    "LocalOobListener",
    "OobCorrelator",
    "OobError",
    "OobHit",
    "new_token",
    "zbase32_decode",
    "zbase32_encode",
]
