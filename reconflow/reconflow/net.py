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
DNS_CACHE_TTL = 30.0
DNS_CACHE_MAX = 4096
_ORIG_GETADDRINFO = socket.getaddrinfo
_DNS_CACHE_LOCK = threading.Lock()
_DNS_CACHE: dict[tuple[str, int], tuple[float, tuple[str, ...]]] = {}

_SSL_CTX_LOCK = threading.Lock()
_SSL_CTX_VERIFIED: ssl.SSLContext | None = None
_SSL_CTX_UNVERIFIED: ssl.SSLContext | None = None


def get_ssl_context(verify_tls: bool = True) -> ssl.SSLContext:
    """Return a cached, thread-safe SSLContext (avoids per-request CA store reload)."""
    global _SSL_CTX_VERIFIED, _SSL_CTX_UNVERIFIED
    if verify_tls:
        ctx = _SSL_CTX_VERIFIED
        if ctx is not None:
            return ctx
        with _SSL_CTX_LOCK:
            if _SSL_CTX_VERIFIED is None:
                _SSL_CTX_VERIFIED = ssl.create_default_context()
            return _SSL_CTX_VERIFIED
    ctx = _SSL_CTX_UNVERIFIED
    if ctx is not None:
        return ctx
    with _SSL_CTX_LOCK:
        if _SSL_CTX_UNVERIFIED is None:
            unverified = ssl.create_default_context()
            unverified.check_hostname = False
            unverified.verify_mode = ssl.CERT_NONE
            _SSL_CTX_UNVERIFIED = unverified
        return _SSL_CTX_UNVERIFIED


def clear_dns_cache() -> None:
    """Clear cached DNS resolutions (useful for tests or immediate scope reloads)."""
    with _DNS_CACHE_LOCK:
        _DNS_CACHE.clear()


class _NoRedirect(HTTPRedirectHandler):
    """Disable automatic redirects so every hop can be re-checked against scope."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _resolve_and_pin(host: str, port: int, scope: Scope, *, ttl: float = DNS_CACHE_TTL) -> str:
    """Resolve host (with short TTL cache), validate every IP against scope, and return the pinned IP."""
    use_cache = ttl > 0 and socket.getaddrinfo is _ORIG_GETADDRINFO
    key = (host.lower(), int(port))
    cached_addrs: tuple[str, ...] | None = None
    now = time.monotonic()
    if use_cache:
        with _DNS_CACHE_LOCK:
            entry = _DNS_CACHE.get(key)
            if entry is not None and entry[0] > now:
                cached_addrs = entry[1]

    if cached_addrs is not None:
        for addr in cached_addrs:
            scope.check_ip(addr)
        return cached_addrs[0]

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
    if use_cache:
        with _DNS_CACHE_LOCK:
            if len(_DNS_CACHE) >= DNS_CACHE_MAX:
                expired = [k for k, (exp, _) in _DNS_CACHE.items() if exp <= now]
                for k in expired:
                    _DNS_CACHE.pop(k, None)
                if len(_DNS_CACHE) >= DNS_CACHE_MAX:
                    _DNS_CACHE.pop(next(iter(_DNS_CACHE)), None)
            _DNS_CACHE[key] = (now + ttl, tuple(seen))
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


def _decode_body(raw: bytes, headers: dict[str, str], *, max_bytes: int = 262144) -> bytes:
    encoding = headers.get("content-encoding", "").lower()
    if not encoding:
        return raw[:max_bytes] if max_bytes > 0 and len(raw) > max_bytes else raw
    cap = max(1, int(max_bytes)) if max_bytes > 0 else 0
    try:
        if "gzip" in encoding:
            return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw, cap)
        if "deflate" in encoding:
            try:
                return zlib.decompressobj().decompress(raw, cap)
            except zlib.error:
                return zlib.decompressobj(-zlib.MAX_WBITS).decompress(raw, cap)
    except zlib.error:
        return raw[:cap] if cap else raw
    return raw[:cap] if cap else raw


def _safe_headers(headers: dict[str, str] | None, base: dict[str, str]) -> dict[str, str]:
    """Merge caller headers, rejecting CR/LF injection in names and values."""
    out = dict(base)
    for name, value in (headers or {}).items():
        key = str(name)
        val = str(value)
        if not key or any(ch in key for ch in "\r\n:") or any(ch in val for ch in "\r\n"):
            raise ValueError(f"invalid HTTP header {name!r}")
        out[key] = val
    return out


def http_request(
    url: str,
    scope: Scope,
    *,
    limiter: RateLimiter,
    method: str = "GET",
    body: bytes | str | None = None,
    content_type: str = "application/x-www-form-urlencoded",
    timeout: float = 12.0,
    max_bytes: int = 262144,
    user_agent: str = "reconflow/1.0",
    verify_tls: bool = True,
    follow_redirects: bool = False,
    max_redirects: int = 5,
    headers: dict[str, str] | None = None,
    proxy: str | None = None,
    gateway_forward: bool = False,
) -> Response:
    """Send one scoped HTTP request (any method) and return the recorded response.

    Redirects are only followed when ``follow_redirects`` is true, and a 303
    (or any redirect after a non-GET) is replayed as a GET, matching browser
    semantics. Scope is re-checked on every hop. The body is never logged.

    When ``proxy`` points at a local gatekeeper and ``gateway_forward`` is true,
    ``https://`` requests are sent to the gatekeeper over local HTTP with
    ``X-Gatekeeper-Forward`` so the gatekeeper terminates upstream TLS, pins the
    IP, records ``exchanges.jsonl``, injects identity headers, and runs the WAF
    circuit breaker (avoiding opaque ``CONNECT`` tunnels).
    """
    verb = (method or "GET").upper()
    if verb not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}:
        return Response(url=url, error=f"unsupported method {method!r}")
    if isinstance(body, str):
        payload: bytes | None = body.encode("utf-8")
    else:
        payload = body
    context = get_ssl_context(verify_tls)
    base_headers = {
        "User-Agent": user_agent,
        "Accept": "text/html,application/xhtml+xml,application/json,*/*",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "close",
    }
    if payload is not None and verb not in {"GET", "HEAD"}:
        base_headers["Content-Type"] = content_type
        base_headers["Content-Length"] = str(len(payload))
    try:
        headers_out = _safe_headers(headers, base_headers)
    except ValueError as exc:
        return Response(url=url, error=f"headers: {exc}")
    current = url
    current_method = verb
    current_body = payload if verb not in {"GET", "HEAD"} else None
    started = time.perf_counter()

    for _ in range((max_redirects + 1) if follow_redirects else 1):
        try:
            scope.check_url(current)
            parts = urlsplit(current)
            host = parts.hostname or ""
            port = parts.port or (443 if parts.scheme == "https" else 80)
            pinned_ip = "" if proxy else _resolve_and_pin(host, port, scope)
        except ScopeError as exc:
            return Response(url=current, error=f"scope: {exc}")
        limiter.acquire(host or "-")
        hop_headers = dict(headers_out)
        if proxy and gateway_forward and parts.scheme == "https":
            proxy_base = proxy.rstrip("/")
            if not proxy_base.startswith(("http://", "https://")):
                proxy_base = "http://" + proxy_base
            hop_headers["X-Gatekeeper-Forward"] = current
            opener = build_opener(_NoRedirect(), ProxyHandler({}))
            request = Request(
                f"{proxy_base}/_gatekeeper/forward",
                data=current_body,
                headers=hop_headers,
                method=current_method,
            )
        elif proxy:
            opener = build_opener(
                _NoRedirect(),
                ProxyHandler({"http": proxy, "https": proxy}),
                HTTPSHandler(context=context),
            )
            request = Request(current, data=current_body, headers=hop_headers, method=current_method)
        else:
            opener = build_opener(
                _NoRedirect(),
                _PinnedHTTPHandler(pinned_ip),
                _PinnedHTTPSHandler(pinned_ip, context=context),
            )
            request = Request(current, data=current_body, headers=hop_headers, method=current_method)
        try:
            with opener.open(request, timeout=timeout) as handle:
                status = int(handle.status)
                resp_headers = {k.lower(): v for k, v in handle.headers.items()}
                raw = handle.read(max_bytes)
                return Response(
                    url=current,
                    status=status,
                    headers=resp_headers,
                    body=_decode_body(raw, resp_headers, max_bytes=max_bytes),
                    elapsed=time.perf_counter() - started,
                )
        except HTTPError as exc:
            status = int(exc.code)
            resp_headers = {k.lower(): v for k, v in (exc.headers or {}).items()}
            try:
                raw = exc.read(max_bytes)
            except OSError:
                raw = b""
            finally:
                exc.close()
            location = resp_headers.get("location")
            if follow_redirects and status in REDIRECT_CODES and location:
                current = urljoin(current, location)
                if status == 303 or current_method not in {"GET", "HEAD"}:
                    current_method = "GET"
                    current_body = None
                    headers_out.pop("Content-Type", None)
                    headers_out.pop("Content-Length", None)
                continue
            return Response(
                url=current,
                status=status,
                headers=resp_headers,
                body=_decode_body(raw, resp_headers, max_bytes=max_bytes),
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
    gateway_forward: bool = False,
) -> Response:
    """GET a URL, re-validating scope on every redirect hop."""
    return http_request(
        url,
        scope,
        limiter=limiter,
        method="GET",
        timeout=timeout,
        max_bytes=max_bytes,
        user_agent=user_agent,
        verify_tls=verify_tls,
        follow_redirects=True,
        max_redirects=max_redirects,
        headers=headers,
        proxy=proxy,
        gateway_forward=gateway_forward,
    )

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
