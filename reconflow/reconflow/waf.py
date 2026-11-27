"""WAF circuit breaker for the egress gatekeeper.

Overnight runs die when a WAF starts answering 403/429/503: every further probe
burns the rate-limit budget, extends the ban, and can get the source IP blocked
for days. This module keeps a deterministic, per-host state machine that stops
forwarding traffic to a host the moment the WAF signature repeats, waits out a
cooldown, then sends exactly one half-open probe to decide whether to resume.

Rules are evidence based, never model based:

* a response is a WAF signal only when a known header or body signature matches
  (or the status is 429 and ``trip_on_429`` is set); a plain application 403 does
  not trip the breaker;
* three signals inside the window open the circuit for ``cooldown_seconds``;
* while open, requests are refused locally with ``503`` and ``Retry-After`` so the
  target sees no traffic at all;
* after the cooldown exactly ``half_open_max`` probes are allowed; a clean answer
  closes the circuit, a signal opens it again with a fresh cooldown.
"""
from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

CLOSED = "closed"
OPEN = "open"
HALF_OPEN = "half_open"


@dataclass(frozen=True, slots=True)
class WafConfig:
    """Tunables for :class:`CircuitBreaker` (parsed from ``[waf]`` in scope.toml)."""

    enabled: bool = True
    failure_threshold: int = 3
    window_seconds: float = 120.0
    cooldown_seconds: float = 60.0
    half_open_max: int = 1
    trip_on_429: bool = True
    max_hosts: int = 512

    def validate(self) -> "WafConfig":
        if self.failure_threshold < 1:
            raise ValueError("waf.failure_threshold must be >= 1")
        if self.window_seconds <= 0:
            raise ValueError("waf.window_seconds must be > 0")
        if self.cooldown_seconds < 0:
            raise ValueError("waf.cooldown_seconds must be >= 0")
        if self.half_open_max < 1:
            raise ValueError("waf.half_open_max must be >= 1")
        if self.max_hosts < 1:
            raise ValueError("waf.max_hosts must be >= 1")
        return self


@dataclass(frozen=True, slots=True)
class WafSignal:
    """One response that proves a WAF/edge layer rejected the request."""

    vendor: str
    status: int
    reason: str


@dataclass(frozen=True, slots=True)
class CircuitDecision:
    """Answer to "may this request leave the gatekeeper?"."""

    allowed: bool
    host: str
    state: str
    retry_after: float = 0.0
    failures: int = 0
    vendor: str = ""


@dataclass(slots=True)
class _HostState:
    state: str = CLOSED
    failures: deque = field(default_factory=deque)
    opened_at: float = 0.0
    half_open_inflight: int = 0
    trips: int = 0
    last_status: int | None = None
    last_vendor: str = ""
    last_change: float = 0.0


# Header names that only appear when an edge/WAF layer answered. The mapping is
# deliberately narrow: a Cloudflare-fronted site sets ``server: cloudflare`` on
# every response, so that alone is not evidence. It must come with a block status.
_BLOCK_STATUSES = frozenset({403, 406, 418, 429, 501, 503, 520, 521, 522, 523, 524, 525, 526, 527})

_HEADER_VENDORS = {
    "cf-mitigated": "cloudflare",
    "cf-ray": "cloudflare",
    "x-sucuri-id": "sucuri",
    "x-sucuri-block": "sucuri",
    "x-amzn-waf-action": "aws-waf",
    "x-amz-cf-id": "cloudfront",
    "x-iinfo": "imperva",
    "x-cdn": "edge",
    "x-waf": "waf",
    "x-waf-event-info": "waf",
    "x-modsecurity": "modsecurity",
    "x-f5-request-id": "f5",
    "x-akamai-transformed": "akamai",
}

# (case-insensitive body signature, vendor). Ordered from most specific to least.
_BODY_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("attention required! | cloudflare", "cloudflare"),
    ("just a moment...", "cloudflare"),
    ("cf-error-details", "cloudflare"),
    ("the requested url was rejected", "f5"),
    ("request rejected", "f5"),
    ("modsecurity", "modsecurity"),
    ("not acceptable!", "modsecurity"),
    ("web application firewall", "waf"),
    ("your request has been blocked", "waf"),
    ("request unsuccessful. incapsula", "imperva"),
    ("incapsula incident id", "imperva"),
    ("access denied", "akamai"),
    ("reference #", "akamai"),
    ("aws waf", "aws-waf"),
    ("request blocked", "waf"),
    ("blocked by web application firewall", "waf"),
)

_BODY_LIMIT = 64 * 1024


def _header_map(headers: Mapping[str, str] | Iterable[tuple[str, str]] | None) -> dict[str, str]:
    if headers is None:
        return {}
    items = headers.items() if isinstance(headers, Mapping) else headers
    return {str(k).lower(): str(v) for k, v in items}


def classify_waf(
    status: int | None,
    headers: Mapping[str, str] | Iterable[tuple[str, str]] | None,
    body: str | bytes = "",
    *,
    trip_on_429: bool = True,
) -> WafSignal | None:
    """Return a :class:`WafSignal` when ``status``/``headers``/``body`` prove a WAF block.

    A normal 401/403 from the application never matches: the status must be a
    block status *and* carry an edge signature, or be a 429 rate-limit page.
    """
    if status is None:
        return None
    if status == 429 and trip_on_429:
        return WafSignal("rate-limit", status, "HTTP 429 rate limited")
    if status not in _BLOCK_STATUSES:
        return None

    hdrs = _header_map(headers)
    server = hdrs.get("server", "").lower()
    for name, vendor in _HEADER_VENDORS.items():
        if name in hdrs:
            # cf-ray / x-amz-cf-id / x-iinfo also ride on *successful* responses;
            # only a block status makes them evidence (checked above).
            if name in {"cf-ray", "x-amz-cf-id", "x-iinfo", "x-cdn"} and status not in _BLOCK_STATUSES:
                continue
            if name == "cf-ray" and "cloudflare" not in server and hdrs.get("cf-mitigated", "") == "":
                continue
            return WafSignal(vendor, status, f"header {name} on HTTP {status}")

    lowered = body.decode("utf-8", errors="replace") if isinstance(body, (bytes, bytearray)) else str(body)
    lowered = lowered[:_BODY_LIMIT].lower()
    for needle, vendor in _BODY_SIGNATURES:
        if needle in lowered:
            # "Access Denied" alone is too common; Akamai always pairs it with a
            # Reference # block id, so require the pair.
            if needle == "access denied" and "reference #" not in lowered:
                continue
            return WafSignal(vendor, status, f"body signature {needle!r} on HTTP {status}")

    if "cloudflare" in server and status in {403, 503}:
        return WafSignal("cloudflare", status, f"cloudflare edge on HTTP {status}")
    return None


class CircuitBreaker:
    """Thread-safe per-host circuit breaker.

    ``clock`` is injectable so tests can jump through the cooldown without
    sleeping; ``event_sink(kind, data)`` receives ``trip``/``open``/``half_open``/
    ``close``/``blocked`` records for the audit log.
    """

    def __init__(
        self,
        config: WafConfig | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        event_sink: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        self.config = (config or WafConfig()).validate()
        self._clock = clock
        self._sink = event_sink
        self._lock = threading.RLock()
        self._hosts: dict[str, _HostState] = {}
        self._order: deque[str] = deque()
        self._blocked = 0
        self._trips = 0

    # ---------------------------------------------------------------- helpers
    def _emit(self, kind: str, data: dict[str, Any]) -> None:
        if self._sink is not None:
            try:
                self._sink(kind, data)
            except Exception:
                # Observability must never break the gate.
                pass

    def _state_for(self, host: str) -> _HostState:
        st = self._hosts.get(host)
        if st is not None:
            return st
        if len(self._hosts) >= self.config.max_hosts:
            # Evict the oldest host; a closed circuit is disposable.
            while self._order:
                old = self._order.popleft()
                victim = self._hosts.get(old)
                if victim is not None and victim.state == CLOSED:
                    del self._hosts[old]
                    break
            else:
                self._hosts.clear()
        st = _HostState()
        self._hosts[host] = st
        self._order.append(host)
        return st

    def _expire_window(self, st: _HostState, now: float) -> None:
        cutoff = now - self.config.window_seconds
        while st.failures and st.failures[0] < cutoff:
            st.failures.popleft()

    # ------------------------------------------------------------------ gate
    def allow(self, host: str) -> CircuitDecision:
        """Decide whether one request to ``host`` may leave the gatekeeper."""
        host = (host or "").lower().strip()
        if not host or not self.config.enabled:
            return CircuitDecision(True, host, CLOSED)
        now = self._clock()
        with self._lock:
            st = self._state_for(host)
            if st.state == OPEN:
                elapsed = now - st.opened_at
                if elapsed >= self.config.cooldown_seconds:
                    st.state = HALF_OPEN
                    st.half_open_inflight = 0
                    st.last_change = now
                    self._emit("half_open", {"host": host, "elapsed": round(elapsed, 2)})
                else:
                    self._blocked += 1
                    retry = max(0.0, self.config.cooldown_seconds - elapsed)
                    self._emit("blocked", {"host": host, "retry_after": round(retry, 2), "vendor": st.last_vendor})
                    return CircuitDecision(False, host, OPEN, round(retry, 2), len(st.failures), st.last_vendor)
            if st.state == HALF_OPEN:
                if st.half_open_inflight >= self.config.half_open_max:
                    self._blocked += 1
                    self._emit("blocked", {"host": host, "retry_after": 0.0, "vendor": st.last_vendor, "reason": "half-open probe in flight"})
                    return CircuitDecision(False, host, HALF_OPEN, 0.0, len(st.failures), st.last_vendor)
                st.half_open_inflight += 1
            return CircuitDecision(True, host, st.state, 0.0, len(st.failures), st.last_vendor)

    def record(
        self,
        host: str,
        status: int | None,
        headers: Mapping[str, str] | Iterable[tuple[str, str]] | None = None,
        body: str | bytes = "",
    ) -> WafSignal | None:
        """Feed one upstream response back into the breaker."""
        host = (host or "").lower().strip()
        if not host or not self.config.enabled:
            return None
        now = self._clock()
        signal = classify_waf(status, headers, body, trip_on_429=self.config.trip_on_429)
        with self._lock:
            st = self._state_for(host)
            st.last_status = status
            if st.state == HALF_OPEN:
                st.half_open_inflight = max(0, st.half_open_inflight - 1)
                if signal is not None:
                    self._open(host, st, now, signal)
                else:
                    prev = st.state
                    st.state = CLOSED
                    st.failures.clear()
                    st.last_vendor = ""
                    st.opened_at = 0.0
                    st.last_change = now
                    if prev != CLOSED:
                        self._emit("close", {"host": host, "status": status})
                return signal
            if st.state == OPEN:
                # A straggler from before the trip; ignore but remember evidence.
                if signal is not None:
                    st.last_vendor = signal.vendor
                return signal
            # closed
            self._expire_window(st, now)
            if signal is None:
                return None
            st.last_vendor = signal.vendor
            st.failures.append(now)
            st.last_change = now
            if len(st.failures) >= self.config.failure_threshold:
                self._open(host, st, now, signal)
            return signal

    def _open(self, host: str, st: _HostState, now: float, signal: WafSignal) -> None:
        st.state = OPEN
        st.opened_at = now
        st.half_open_inflight = 0
        st.trips += 1
        st.last_vendor = signal.vendor
        st.last_status = signal.status
        st.last_change = now
        self._trips += 1
        self._emit(
            "trip",
            {
                "host": host,
                "vendor": signal.vendor,
                "status": signal.status,
                "reason": signal.reason,
                "failures": len(st.failures),
                "cooldown": self.config.cooldown_seconds,
            },
        )

    # ------------------------------------------------------------- operator
    def reset(self, host: str | None = None) -> int:
        """Force-close one host (or all). Returns the number of circuits reset."""
        with self._lock:
            if host is None:
                changed = sum(1 for st in self._hosts.values() if st.state != CLOSED)
                self._hosts.clear()
                self._order.clear()
                return changed
            key = host.lower().strip()
            st = self._hosts.get(key)
            if st is None or st.state == CLOSED:
                return 0
            st.state = CLOSED
            st.failures.clear()
            st.opened_at = 0.0
            st.half_open_inflight = 0
            st.last_vendor = ""
            st.last_change = self._clock()
            self._emit("close", {"host": key, "status": None, "forced": True})
            return 1

    def snapshot(self) -> dict[str, Any]:
        """JSON-safe view for ``/_gatekeeper/status`` and the dashboard."""
        now = self._clock()
        with self._lock:
            hosts = {}
            for host, st in sorted(self._hosts.items()):
                if st.state == CLOSED and not st.failures:
                    continue
                retry = 0.0
                if st.state == OPEN:
                    retry = max(0.0, self.config.cooldown_seconds - (now - st.opened_at))
                hosts[host] = {
                    "state": st.state,
                    "failures": len(st.failures),
                    "retry_after": round(retry, 2),
                    "trips": st.trips,
                    "last_status": st.last_status,
                    "last_vendor": st.last_vendor,
                    "last_change": round(st.last_change, 3),
                }
            return {
                "enabled": self.config.enabled,
                "trips": self._trips,
                "blocked": self._blocked,
                "threshold": self.config.failure_threshold,
                "cooldown_seconds": self.config.cooldown_seconds,
                "window_seconds": self.config.window_seconds,
                "hosts": hosts,
            }

    def status_line(self) -> str:
        snap = self.snapshot()
        return f"waf-breaker trips={snap['trips']} blocked={snap['blocked']} open_hosts={len(snap['hosts'])}"


__all__ = [
    "CLOSED",
    "HALF_OPEN",
    "OPEN",
    "CircuitBreaker",
    "CircuitDecision",
    "WafConfig",
    "WafSignal",
    "classify_waf",
]
