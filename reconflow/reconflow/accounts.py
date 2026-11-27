"""Account vault and overnight auth canary.

The canary answers one question every few minutes: is the session that the
overnight run depends on still valid? It replays a cheap authenticated GET
through the gatekeeper and classifies the answer deterministically:

* ``2xx`` with an authenticated payload -> ``ALIVE``
* ``401``, or ``302`` to a login/auth path -> ``EXPIRED`` (triggers re-login)
* ``403`` -> ``DENIED`` (MFA/WAF/permission; never blindly retry)
* timeouts, ``429``, ``5xx`` -> ``AMBIGUOUS`` (instrument problem, not auth)

Secrets live in a ``0600`` JSON vault, are never written to the event log, and
are redacted by every public view.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator
from urllib.parse import urlsplit

from .core import Scope, utcnow
from .net import RateLimiter, Response, http_request

SLOT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
LOGIN_HINTS = re.compile(
    r"(?:^|/)(?:login|log-in|signin|sign-in|auth|sso|session|authenticate|oauth)(?:[/?#]|$)",
    re.I,
)
CHALLENGE_HINTS = re.compile(r"(?:captcha|challenge|mfa|two[- ]factor|verify your identity)", re.I)
LOGIN_FORM_HINTS = re.compile(
    r"name=[\"\x27]?password|<form[^>]+login|<title>[^<]*log ?in",
    re.I,
)

ALIVE = "ALIVE"
EXPIRED = "EXPIRED"
DENIED = "DENIED"
AMBIGUOUS = "AMBIGUOUS"
ERROR = "ERROR"

SECRET_FIELDS = ("password", "token", "refresh_token", "secret", "otp", "cookie")


def _redact(value: Any) -> str:
    return "[REDACTED]" if value else ""


def _redact_url(raw: str) -> str:
    """Strip query/fragment/userinfo before a URL reaches an event log."""
    if not raw:
        return ""
    try:
        parts = urlsplit(raw)
        host = parts.hostname or ""
        port = f":{parts.port}" if parts.port else ""
        return f"{parts.scheme}://{host}{port}{parts.path}" if parts.scheme else parts.path
    except ValueError:
        return "[invalid-url]"


@dataclass(slots=True)
class Account:
    """One registration the overnight run can log into."""

    slot: str
    email: str
    password: str = ""
    token: str = ""
    refresh_token: str = ""
    identifier: str = ""
    cookies: dict[str, str] = field(default_factory=dict)
    auth_header: str = "Authorization"
    auth_scheme: str = "Bearer"
    # TOTP login (RFC 6238) and OAuth token refresh metadata. All optional so
    # older vaults load unchanged; all redacted from public views.
    otp_secret: str = ""
    token_url: str = ""
    client_id: str = ""
    client_secret: str = ""
    token_auth: str = "body"
    token_scope: str = ""
    token_expires_at: str = ""
    status: str = "unknown"
    last_login: str = ""
    last_canary: str = ""
    last_verdict: str = ""
    notes: str = ""

    def __post_init__(self) -> None:
        if not SLOT_RE.fullmatch(self.slot or ""):
            raise ValueError(f"invalid account slot {self.slot!r}")
        if "@" not in (self.email or ""):
            raise ValueError(f"invalid account email {self.email!r}")
        if self.token_auth not in ("body", "basic"):
            raise ValueError(f"invalid token_auth {self.token_auth!r} (body|basic)")

    def totp_code(self, at: float | None = None) -> str:
        """Current one-time code, or raise when no OTP secret is stored."""
        if not self.otp_secret:
            raise ValueError(f"account {self.slot!r} has no otp_secret")
        from .totp import totp

        return totp(self.otp_secret, at)

    def token_expired(self, *, skew: int = 60, now: datetime | None = None) -> bool:
        """True when the stored access token is at (or near) its expiry.

        An account with no recorded expiry returns False: the canary verdict is
        the only evidence then. A malformed timestamp returns True because an
        unreadable expiry cannot be trusted.
        """
        if not self.token_expires_at:
            return False
        try:
            expires = datetime.fromisoformat(self.token_expires_at)
        except ValueError:
            return True
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        moment = now or datetime.now(timezone.utc)
        return moment >= expires - timedelta(seconds=max(0, int(skew)))

    def set_tokens(
        self,
        *,
        access_token: str = "",
        refresh_token: str | None = None,
        expires_in: int | float | None = None,
        token_type: str = "",
    ) -> None:
        """Apply a token response atomically (no partial update on bad input)."""
        if access_token:
            self.token = access_token
        if refresh_token:
            self.refresh_token = refresh_token
        if token_type:
            self.auth_scheme = token_type.strip().title()
        if expires_in is not None:
            seconds = int(expires_in)
            if seconds > 0:
                stamp = datetime.now(timezone.utc) + timedelta(seconds=seconds)
                self.token_expires_at = stamp.isoformat(timespec="seconds")
            else:
                self.token_expires_at = ""

    def auth_headers(self) -> dict[str, str]:
        headers: dict[str, str] = {"Accept": "application/json, text/html;q=0.9, */*;q=0.8"}
        if self.token:
            value = self.token
            if self.auth_scheme and not value.lower().startswith(self.auth_scheme.lower() + " "):
                value = f"{self.auth_scheme} {value}"
            headers[self.auth_header or "Authorization"] = value
        if self.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items() if k)
        return headers

    def public(self) -> dict[str, Any]:
        """JSON-safe view: secrets are replaced, never truncated-and-leaked."""
        return {
            "slot": self.slot,
            "email": self.email,
            "identifier": self.identifier,
            "status": self.status,
            "last_login": self.last_login,
            "last_canary": self.last_canary,
            "last_verdict": self.last_verdict,
            "notes": self.notes,
            "has_password": bool(self.password),
            "has_token": bool(self.token),
            "has_cookies": bool(self.cookies),
            "has_otp": bool(self.otp_secret),
            "has_refresh_token": bool(self.refresh_token),
            "has_token_url": bool(self.token_url),
            "token_expires_at": self.token_expires_at,
            "token_expired": self.token_expired(),
            "password": _redact(self.password),
            "token": _redact(self.token),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "slot": self.slot,
            "email": self.email,
            "password": self.password,
            "token": self.token,
            "refresh_token": self.refresh_token,
            "identifier": self.identifier,
            "cookies": dict(self.cookies),
            "auth_header": self.auth_header,
            "auth_scheme": self.auth_scheme,
            "otp_secret": self.otp_secret,
            "token_url": self.token_url,
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "token_auth": self.token_auth,
            "token_scope": self.token_scope,
            "token_expires_at": self.token_expires_at,
            "status": self.status,
            "last_login": self.last_login,
            "last_canary": self.last_canary,
            "last_verdict": self.last_verdict,
            "notes": self.notes,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Account":
        allowed = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        payload = {k: v for k, v in (data or {}).items() if k in allowed}
        cookies = payload.get("cookies") or {}
        payload["cookies"] = {str(k): str(v) for k, v in cookies.items()} if isinstance(cookies, dict) else {}
        return cls(**payload)


class AccountStore:
    """Atomic, ``0600`` JSON vault for registration accounts (~/.kestrel/accounts.json)."""

    def __init__(self, path: str | Path = "~/.kestrel/accounts.json") -> None:
        self.path = Path(path).expanduser()
        self._lock = threading.RLock()

    @contextmanager
    def _file_lock(self, *, exclusive: bool = True) -> Iterator[None]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        lock_path = self.path.with_suffix(self.path.suffix + ".lock")
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def load(self) -> dict[str, Account]:
        with self._lock, self._file_lock(exclusive=False):
            return self._read()

    def _read(self) -> dict[str, Account]:
        if not self.path.is_file():
            return {}
        try:
            mode = self.path.stat().st_mode & 0o777
        except OSError as exc:
            raise ValueError(f"account vault {self.path} is unreadable: {exc}") from exc
        if mode & 0o077:
            raise ValueError(f"account vault {self.path} is group/world readable; chmod 600 it")
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"account vault {self.path} is unreadable: {exc}") from exc
        rows = raw.get("accounts", raw) if isinstance(raw, dict) else {}
        if not isinstance(rows, dict):
            raise ValueError(f"account vault {self.path} must map slots to accounts")
        out: dict[str, Account] = {}
        for slot, item in rows.items():
            if not isinstance(item, dict):
                continue
            item.setdefault("slot", slot)
            out[str(slot)] = Account.from_dict(item)
        return out

    def _write(self, accounts: dict[str, Account]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        payload = {"version": 1, "accounts": {slot: acct.to_dict() for slot, acct in accounts.items()}}
        fd, tmp_name = tempfile.mkstemp(prefix=".accounts-", suffix=".json", dir=self.path.parent)
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2, ensure_ascii=False)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        finally:
            tmp.unlink(missing_ok=True)

    def save(self, accounts: dict[str, Account]) -> None:
        with self._lock, self._file_lock(exclusive=True):
            self._write(accounts)

    def upsert(self, account: Account) -> Account:
        with self._lock, self._file_lock(exclusive=True):
            accounts = self._read()
            accounts[account.slot] = account
            self._write(accounts)
            return account

    def get(self, slot: str) -> Account | None:
        with self._lock, self._file_lock(exclusive=False):
            return self._read().get(slot)

    def remove(self, slot: str) -> bool:
        with self._lock, self._file_lock(exclusive=True):
            accounts = self._read()
            if slot not in accounts:
                return False
            del accounts[slot]
            self._write(accounts)
            return True

    def list(self, *, public: bool = True) -> list[dict[str, Any]] | list[Account]:
        with self._lock, self._file_lock(exclusive=False):
            rows = sorted(self._read().values(), key=lambda a: a.slot)
            return [row.public() for row in rows] if public else rows

    def update_verdict(self, slot: str, verdict: str, *, when: str | None = None) -> Account | None:
        with self._lock, self._file_lock(exclusive=True):
            accounts = self._read()
            account = accounts.get(slot)
            if account is None:
                return None
            stamp = when or utcnow()
            account.status = verdict.lower()
            account.last_verdict = verdict
            account.last_canary = stamp
            self._write(accounts)
            return account


@dataclass(slots=True)
class CanaryResult:
    slot: str
    verdict: str
    status: int | None
    reason: str
    url: str = ""
    checked_at: str = ""
    elapsed: float = 0.0

    @property
    def alive(self) -> bool:
        return self.verdict == ALIVE

    def as_dict(self) -> dict[str, Any]:
        return {
            "slot": self.slot,
            "verdict": self.verdict,
            "status": self.status,
            "reason": self.reason,
            "url": _redact_url(self.url),
            "checked_at": self.checked_at,
            "elapsed": round(self.elapsed, 3),
        }


class AuthCanary:
    """Replay one authenticated GET and decide whether the session survived."""

    def __init__(
        self,
        scope: Scope,
        *,
        proxy: str | None = None,
        limiter: RateLimiter | None = None,
        timeout: float = 12.0,
        user_agent: str = "reconflow-canary/1.0",
        alive_marker: str = "",
        expired_marker: str = "",
        login_paths: Iterable[str] = (),
    ) -> None:
        self.scope = scope
        self.proxy = proxy
        self.limiter = limiter or RateLimiter(2.0)
        self.timeout = timeout
        self.user_agent = user_agent
        self.alive_marker = alive_marker
        self.expired_marker = expired_marker
        self.login_paths = tuple(login_paths) or (
            "/login",
            "/signin",
            "/sign-in",
            "/auth/login",
            "/sso/login",
            "/session/new",
        )

    def check(self, account: Account, url: str) -> CanaryResult:
        started = time.perf_counter()
        resp = http_request(
            url,
            self.scope,
            limiter=self.limiter,
            method="GET",
            timeout=self.timeout,
            user_agent=self.user_agent,
            headers=account.auth_headers(),
            proxy=self.proxy,
            follow_redirects=False,
        )
        return self.classify(account, resp, url=url, elapsed=time.perf_counter() - started)

    def classify(
        self,
        account: Account,
        resp: Response,
        *,
        url: str = "",
        elapsed: float = 0.0,
    ) -> CanaryResult:
        stamp = utcnow()
        if resp.error:
            return CanaryResult(account.slot, ERROR, None, resp.error, url, stamp, elapsed)
        status = resp.status
        body = resp.text[:65536]
        reason = f"HTTP {status}"

        if self.expired_marker and self.expired_marker in body:
            return CanaryResult(account.slot, EXPIRED, status, f"{reason}: expired marker present", url, stamp, elapsed)
        if self.alive_marker and self.alive_marker in body:
            return CanaryResult(account.slot, ALIVE, status, f"{reason}: alive marker present", url, stamp, elapsed)
        if status in (401, 419, 440):
            return CanaryResult(account.slot, EXPIRED, status, f"{reason}: credential rejected", url, stamp, elapsed)
        if status == 403:
            detail = "challenge" if CHALLENGE_HINTS.search(body) else "forbidden"
            return CanaryResult(account.slot, DENIED, status, f"{reason}: {detail}", url, stamp, elapsed)
        if 300 <= status < 400:
            location = resp.headers.get("location", "")
            if not location:
                return CanaryResult(account.slot, AMBIGUOUS, status, f"{reason}: redirect without Location", url, stamp, elapsed)
            if self._is_login_location(location):
                return CanaryResult(account.slot, EXPIRED, status, f"{reason} -> login {_redact_url(location)}", url, stamp, elapsed)
            return CanaryResult(account.slot, AMBIGUOUS, status, f"{reason} -> {location}", url, stamp, elapsed)
        if 200 <= status < 300:
            if LOGIN_FORM_HINTS.search(body) and not (account.email and account.email in body):
                return CanaryResult(account.slot, EXPIRED, status, f"{reason}: login form served instead of session", url, stamp, elapsed)
            return CanaryResult(account.slot, ALIVE, status, f"{reason}: authenticated", url, stamp, elapsed)
        return CanaryResult(account.slot, AMBIGUOUS, status, f"{reason}: cannot classify", url, stamp, elapsed)

    def _is_login_location(self, location: str) -> bool:
        parts = urlsplit(location)
        candidate = (parts.path or "/") + ("?" + parts.query if parts.query else "")
        for path in self.login_paths:
            if path and path in candidate:
                return True
        return bool(LOGIN_HINTS.search(candidate))


class CanaryService:
    """Run :class:`AuthCanary` across the vault and persist a secret-free event log."""

    def __init__(
        self,
        store: AccountStore,
        canary: AuthCanary,
        urls: dict[str, str],
        *,
        event_log: str | Path | None = None,
        on_verdict: Callable[[CanaryResult], None] | None = None,
        sleeper: Callable[[float], None] = time.sleep,
        max_workers: int = 8,
        refresher: Any = None,
        refresh_on_expired: bool = False,
    ) -> None:
        self.store = store
        self.canary = canary
        self.urls = dict(urls)
        self.event_log = Path(event_log).expanduser() if event_log else None
        self.on_verdict = on_verdict
        # A refresher is duck-typed (``.refresh(slot) -> result`` with ``ok``,
        # ``account``): authflow.oauth is imported by the CLI, not by the vault.
        self.refresher = refresher
        self.refresh_on_expired = bool(refresh_on_expired)
        self._sleep = sleeper
        self.max_workers = max(1, min(16, int(max_workers)))
        self._lock = threading.Lock()

    def _url_for(self, slot: str) -> str:
        if slot in self.urls:
            return self.urls[slot]
        if "*" in self.urls:
            return self.urls["*"]
        raise ValueError(f"no canary URL configured for slot {slot!r}")

    def _check_slot(self, slot: str) -> CanaryResult:
        account = self.store.get(slot)
        if account is None:
            return CanaryResult(slot, ERROR, None, "account not found", "", utcnow(), 0.0)
        try:
            result = self.canary.check(account, self._url_for(slot))
        except Exception as exc:  # one slot must not kill the watch
            result = CanaryResult(slot, ERROR, None, f"{type(exc).__name__}: {exc}", "", utcnow(), 0.0)
        if result.verdict == EXPIRED and self.refresh_on_expired and self.refresher is not None:
            refreshed = self._refresh(slot, account)
            if refreshed is not None:
                try:
                    retry = self.canary.check(refreshed, self._url_for(slot))
                except Exception:
                    retry = None
                if retry is not None:
                    retry.reason = f"{retry.reason} (after token refresh)"
                    result = retry
        self.store.update_verdict(slot, result.verdict)
        self._append(result)
        if self.on_verdict is not None:
            try:
                self.on_verdict(result)
            except Exception:
                pass
        return result

    def _refresh(self, slot: str, account: Account) -> Account | None:
        """Redeem a refresh token after an EXPIRED verdict; never raise."""
        try:
            outcome = self.refresher.refresh(slot)
        except Exception:
            return None
        fresh = getattr(outcome, "account", None)
        if bool(getattr(outcome, "ok", False)) and fresh is not None:
            return fresh
        return None

    def run_once(self, slots: Iterable[str] | None = None) -> list[CanaryResult]:
        wanted = list(slots) if slots else [a.slot for a in self.store.list(public=False)]  # type: ignore[arg-type]
        if not wanted:
            return []
        if len(wanted) == 1 or self.max_workers == 1:
            return [self._check_slot(slot) for slot in wanted]
        workers = min(self.max_workers, len(wanted))
        ordered: dict[int, CanaryResult] = {}
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(self._check_slot, slot): idx for idx, slot in enumerate(wanted)}
            for fut in as_completed(futures):
                idx = futures[fut]
                slot = wanted[idx]
                try:
                    ordered[idx] = fut.result()
                except Exception as exc:
                    ordered[idx] = CanaryResult(slot, ERROR, None, f"{type(exc).__name__}: {exc}", "", utcnow(), 0.0)
        return [ordered[i] for i in range(len(wanted))]

    def watch(
        self,
        *,
        interval: float = 300.0,
        iterations: int | None = None,
        stop_event: threading.Event | None = None,
    ) -> list[CanaryResult]:
        """Blocking watch loop; ``iterations=None`` means until stop_event is set."""
        interval = max(5.0, float(interval))
        all_results: list[CanaryResult] = []
        count = 0
        while True:
            all_results.extend(self.run_once())
            count += 1
            if iterations is not None and count >= iterations:
                return all_results
            if stop_event is not None:
                if stop_event.wait(interval):
                    return all_results
            else:
                self._sleep(interval)

    def _append(self, result: CanaryResult) -> None:
        if self.event_log is None:
            return
        entry = result.as_dict()
        with self._lock:
            self.event_log.parent.mkdir(parents=True, exist_ok=True)
            with self.event_log.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
            try:
                os.chmod(self.event_log, 0o600)
            except OSError:
                pass


__all__ = [
    "ALIVE",
    "AMBIGUOUS",
    "DENIED",
    "ERROR",
    "EXPIRED",
    "Account",
    "AccountStore",
    "AuthCanary",
    "CanaryResult",
    "CanaryService",
]
