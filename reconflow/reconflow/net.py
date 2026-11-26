"""Rate limiting, scoped HTTP fetching and DNS resolution."""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPHandler, HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .core import Scope, ScopeError, normalize_host

REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})


class _NoRedirect(HTTPRedirectHandler):
    """Disable automatic redirects so every hop can be re-checked against scope."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _resolve_and_pin(host: str, port: int, scope: Scope) -> str:
    """Resolve host once, validate every IP against scope, and return the pinned IP."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ScopeError(f"DNS resolution failed for {host!r}: {exc}") from exc
    if not infos:
        raise ScopeError(f"DNS resolution returned no addresses for {host!r}")
    seen: list[str] = []
    for info in infos:
        addr = str(info[4][0])
        if addr not in seen:
            seen.append(addr)
            scope.check_ip(addr)
    return seen[0]


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that dials a pre-validated IP while preserving Host header."""

    def __init__(self, host, port=None, timeout=socket._GLOBAL_DEFAULT_TIMEOUT,
                 source_address=None, blocksize=8192, *, pinned_ip: str):
        super().__init__(host, port=port, timeout=timeout,
                         source_address=source_address, blocksize=blocksize)
        self._pinned_ip = pinned_ip

    def connect(self):
        self.sock = socket.create_connection(
            (self._pinned_ip, self.port), self.timeout, self.source_address
        )
        if self._tunnel_host:
            self._tunnel()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials a pre-validated IP while preserving Host and SNI."""

    def __init__(self, host, port=None, *, timeout=socket._GLOBAL_DEFAULT_TIMEOUT,
                 source_address=None, context=None, blocksize=8192, pinned_ip: str):
        super().__init__(host, port=port, timeout=timeout,
                         source_address=source_address, context=context,
                         blocksize=blocksize)
        self._pinned_ip = pinned_ip

    def connect(self):
        raw_sock = socket.create_connection(
            (self._pinned_ip, self.port), self.timeout, self.source_address
        )
        if self._tunnel_host:
            self.sock = raw_sock
            self._tunnel()
            server_hostname = self._tunnel_host
        else:
            server_hostname = self.host
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=server_hostname)


class _PinnedHTTPHandler(HTTPHandler):
    def __init__(self, pinned_ip: str) -> None:
        super().__init__()
        self._pinned_ip = pinned_ip

    def http_open(self, req):
        return self.do_open(
            lambda host, **kw: _PinnedHTTPConnection(host, pinned_ip=self._pinned_ip, **kw),
            req,
        )


class _PinnedHTTPSHandler(HTTPSHandler):
    def __init__(self, pinned_ip: str, context: ssl.SSLContext | None = None) -> None:
        super().__init__(context=context)
        self._pinned_ip = pinned_ip

    def https_open(self, req):
        return self.do_open(
            lambda host, **kw: _PinnedHTTPSConnection(
                host, pinned_ip=self._pinned_ip, context=self._context, **kw
            ),
            req,
        )


@dataclass(slots=True)
class Response:
    url: str
    status: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    elapsed: float = 0.0
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and 200 <= self.status < 400

    @property
    def text(self) -> str:
        encoding = "utf-8"
        content_type = self.headers.get("content-type", "").lower()
        if "charset=" in content_type:
            encoding = content_type.split("charset=", 1)[1].split(";")[0].strip() or "utf-8"
        try:
            return self.body.decode(encoding, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")


class RateLimiter:
    """Per-key token bucket. Blocks the caller until a token is available."""

    def __init__(self, per_second: float, burst: float | None = None) -> None:
        self._rate = max(0.05, float(per_second))
        self._burst = float(burst) if burst is not None else max(1.0, float(per_second))
        self._lock = threading.Lock()
        self._state: dict[str, tuple[float, float]] = {}

    def acquire(self, key: str) -> None:
        key = key or "-"
        with self._lock:
            tokens, updated = self._state.get(key, (self._burst, time.monotonic()))
            now = time.monotonic()
            tokens = min(self._burst, tokens + (now - updated) * self._rate)
            if tokens >= 1.0:
                self._state[key] = (tokens - 1.0, now)
                return
            wait_for = (1.0 - tokens) / self._rate
            self._state[key] = (0.0, now + wait_for)
        time.sleep(wait_for)


def _decode_body(raw: bytes, headers: dict[str, str]) -> bytes:
    encoding = headers.get("content-encoding", "").lower()
    if not encoding:
        return raw
    try:
        if "gzip" in encoding:
            return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw)
        if "deflate" in encoding:
            try:
                return zlib.decompressobj().decompress(raw)
            except zlib.error:
                return zlib.decompressobj(-zlib.MAX_WBITS).decompress(raw)
    except zlib.error:
        return raw
    return raw


def fetch(
    url: str,
    scope: Scope,
    *,
    limiter: RateLimiter,
    timeout: float = 12.0,
    max_bytes: int = 262144,
    user_agent: str = "reconflow/1.0",
    verify_tls: bool = True,
    max_redirects: int = 5,
    headers: dict[str, str] | None = None,
    proxy: str | None = None,
) -> Response:
    """GET a URL, re-validating scope on every redirect hop."""
    context = ssl.create_default_context()
    if not verify_tls:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    headers_out = {
        "User-Agent": user_agent,
        "Accept": "text/html,application/xhtml+xml,application/json,*/*",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "close",
    }
    if headers:
        for name, value in headers.items():
            headers_out[str(name)] = str(value)
    current = url
    started = time.perf_counter()

    for _ in range(max_redirects + 1):
        try:
            scope.check_url(current)
            parts = urlsplit(current)
            host = parts.hostname or ""
            port = parts.port or (443 if parts.scheme == "https" else 80)
            pinned_ip = "" if proxy else _resolve_and_pin(host, port, scope)
        except ScopeError as exc:
            return Response(url=current, error=f"scope: {exc}")
        limiter.acquire(host or "-")
        if proxy:
            opener = build_opener(
                _NoRedirect(),
                ProxyHandler({"http": proxy, "https": proxy}),
                HTTPSHandler(context=context),
            )
        else:
            opener = build_opener(
                _NoRedirect(),
                _PinnedHTTPHandler(pinned_ip),
                _PinnedHTTPSHandler(pinned_ip, context=context),
            )
        request = Request(current, headers=headers_out, method="GET")
        try:
            with opener.open(request, timeout=timeout) as handle:
                status = int(handle.status)
                headers = {k.lower(): v for k, v in handle.headers.items()}
                raw = handle.read(max_bytes)
                return Response(
                    url=current,
                    status=status,
                    headers=headers,
                    body=_decode_body(raw, headers),
                    elapsed=time.perf_counter() - started,
                )
        except HTTPError as exc:
            status = int(exc.code)
            headers = {k.lower(): v for k, v in (exc.headers or {}).items()}
            try:
                raw = exc.read(max_bytes)
            except OSError:
                raw = b""
            finally:
                exc.close()
            location = headers.get("location")
            if status in REDIRECT_CODES and location:
                current = urljoin(current, location)
                continue
            return Response(
                url=current,
                status=status,
                headers=headers,
                body=_decode_body(raw, headers),
                elapsed=time.perf_counter() - started,
            )
        except (URLError, socket.timeout, TimeoutError, ssl.SSLError, ConnectionError,
                http.client.HTTPException, OSError) as exc:
            return Response(
                url=current,
                error=f"{type(exc).__name__}: {exc}",
                elapsed=time.perf_counter() - started,
            )

    return Response(url=current, error="too many redirects")


def _resolve_one(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return []
    addresses: list[str] = []
    for info in infos:
        address = str(info[4][0])
        if address not in addresses:
            addresses.append(address)
    return addresses


def resolve_many(hosts, workers: int = 32, timeout: float = 8.0) -> dict[str, list[str]]:
    """Resolve hosts concurrently with a hard wall-clock cap."""
    unique = sorted({normalize_host(host) for host in hosts if normalize_host(host)})
    results: dict[str, list[str]] = {host: [] for host in unique}
    if not unique:
        return results
    pool = ThreadPoolExecutor(max_workers=min(workers, len(unique)))
    futures = {pool.submit(_resolve_one, host): host for host in unique}
    done, pending = wait(futures, timeout=timeout)
    for future in done:
        host = futures[future]
        try:
            results[host] = future.result()
        except Exception:
            results[host] = []
    for future in pending:
        future.cancel()
    pool.shutdown(wait=False, cancel_futures=True)
    return results


def is_public(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False
