"""OAuth 2.0 refresh-token renewal for engagement accounts.

Long overnight runs outlive short access tokens. Instead of re-typing the
password (which trips lockout counters and MFA), the runner redeems the stored
refresh token at the token endpoint the operator declared, then persists the
rotated pair. Every hop goes through :func:`reconflow.net.http_request`, so the
gatekeeper and the scope allow list still apply. Tokens are never logged and
never placed in an error message; a failed refresh reports the OAuth error code
and the HTTP status only.
"""
from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from .accounts import Account, AccountStore
from .core import Scope, ScopeError, utcnow
from .net import RateLimiter, http_request

LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}
MAX_ERROR_DETAIL = 200


class OAuthError(Exception):
    """The refresh request itself is malformed or outside policy."""


@dataclass(slots=True)
class RefreshResult:
    """Outcome of one refresh attempt. Never carries token material."""

    slot: str
    ok: bool
    reason: str
    status: int | None = None
    refreshed: bool = False
    expires_in: int = 0
    token_type: str = ""
    account: Account | None = None
    attempted_at: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "slot": self.slot,
            "ok": self.ok,
            "reason": self.reason,
            "status": self.status,
            "refreshed": self.refreshed,
            "expires_in": self.expires_in,
            "token_type": self.token_type,
            "attempted_at": self.attempted_at,
            "account": self.account.public() if self.account else None,
        }


def _loopback(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return host in LOOPBACK_HOSTS


def _int_or_zero(value: Any) -> int:
    try:
        return max(0, int(float(value)))
    except (TypeError, ValueError):
        return 0


class TokenRefresher:
    """Redeem ``refresh_token`` at the account's declared ``token_url``."""

    def __init__(
        self,
        scope: Scope,
        store: AccountStore,
        *,
        proxy: str | None = None,
        limiter: RateLimiter | None = None,
        timeout: float = 15.0,
        user_agent: str = "reconflow-oauth/1.0",
        event_log: str | Path | None = None,
    ) -> None:
        self.scope = scope
        self.store = store
        self.proxy = proxy
        self.limiter = limiter or RateLimiter(1.0)
        self.timeout = timeout
        self.user_agent = user_agent
        self.event_log = Path(event_log).expanduser() if event_log else None

    def _log(self, event: str, **fields: Any) -> None:
        if self.event_log is None:
            return
        entry = {"ts": utcnow(), "event": event}
        entry.update(fields)
        self.event_log.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.event_log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, (json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8"))
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        finally:
            os.close(fd)

    def _token_request(self, account: Account) -> tuple[dict[str, str], dict[str, str], bytes]:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
        }
        form: dict[str, str] = {
            "grant_type": "refresh_token",
            "refresh_token": account.refresh_token,
        }
        if account.token_scope:
            form["scope"] = account.token_scope
        if account.client_id:
            form["client_id"] = account.client_id
        if account.token_auth == "basic":
            if not account.client_secret:
                raise OAuthError("token_auth=basic needs client_secret")
            raw = f"{quote(account.client_id, safe='')}:{quote(account.client_secret, safe='')}"
            headers["Authorization"] = "Basic " + base64.b64encode(raw.encode()).decode("ascii")
        elif account.client_secret:
            form["client_secret"] = account.client_secret
        return headers, form, urlencode(form).encode("utf-8")

    def refresh(self, slot: str, *, force: bool = False) -> RefreshResult:
        stamp = utcnow()
        account = self.store.get(slot)
        if account is None:
            return RefreshResult(slot, False, "unknown account slot", attempted_at=stamp)
        if not force and not account.token_expired():
            return RefreshResult(
                slot, True, "access token not near expiry", refreshed=False,
                account=account, attempted_at=stamp,
            )
        if not account.refresh_token:
            return RefreshResult(slot, False, "account has no refresh_token", account=account, attempted_at=stamp)
        if not account.token_url:
            return RefreshResult(slot, False, "account has no token_url", account=account, attempted_at=stamp)
        parts = urlsplit(account.token_url)
        if parts.scheme not in ("http", "https"):
            return RefreshResult(slot, False, "token_url must be http(s)", account=account, attempted_at=stamp)
        if parts.scheme != "https" and not _loopback(account.token_url):
            return RefreshResult(
                slot, False, "refusing plaintext token exchange with a non-loopback host",
                account=account, attempted_at=stamp,
            )
        try:
            self.scope.check_url(account.token_url)
        except ScopeError as exc:
            return RefreshResult(slot, False, f"token_url outside scope: {exc}", account=account, attempted_at=stamp)
        try:
            headers, _form, body = self._token_request(account)
        except OAuthError as exc:
            return RefreshResult(slot, False, str(exc), account=account, attempted_at=stamp)
        resp = http_request(
            account.token_url,
            self.scope,
            limiter=self.limiter,
            method="POST",
            body=body,
            content_type="application/x-www-form-urlencoded",
            timeout=self.timeout,
            user_agent=self.user_agent,
            headers=headers,
            proxy=self.proxy,
            follow_redirects=False,
        )
        if resp.error:
            result = RefreshResult(slot, False, f"network: {resp.error}", None, False, 0, "", account, stamp)
            self._log("refresh", slot=slot, ok=False, reason=result.reason)
            return result
        if not 200 <= resp.status < 300:
            detail = ""
            try:
                parsed = json.loads(resp.text or "{}")
                if isinstance(parsed, dict):
                    code = str(parsed.get("error") or "").strip()
                    desc = str(parsed.get("error_description") or "").strip()
                    detail = ": ".join(part for part in (code, desc) if part)[:MAX_ERROR_DETAIL]
            except (ValueError, TypeError):
                detail = ""
            reason = f"HTTP {resp.status}" + (f" ({detail})" if detail else "")
            result = RefreshResult(slot, False, reason, resp.status, False, 0, "", account, stamp)
            self._log("refresh", slot=slot, ok=False, status=resp.status, reason=reason)
            return result
        try:
            payload = json.loads(resp.text or "{}")
        except ValueError:
            payload = None
        if not isinstance(payload, dict) or not str(payload.get("access_token") or "").strip():
            result = RefreshResult(
                slot, False, "token response is not JSON with access_token", resp.status,
                False, 0, "", account, stamp,
            )
            self._log("refresh", slot=slot, ok=False, status=resp.status, reason=result.reason)
            return result
        access_token = str(payload["access_token"]).strip()
        rotated = payload.get("refresh_token")
        expires_in = _int_or_zero(payload.get("expires_in"))
        token_type = str(payload.get("token_type") or "").strip()
        account.set_tokens(
            access_token=access_token,
            refresh_token=str(rotated).strip() if rotated else None,
            expires_in=expires_in or None,
            token_type=token_type,
        )
        account.status = "alive"
        account.last_verdict = "ALIVE"
        account.last_login = stamp
        self.store.upsert(account)
        result = RefreshResult(slot, True, "refreshed", resp.status, True, expires_in, token_type, account, stamp)
        self._log("refresh", slot=slot, ok=True, status=resp.status, expires_in=expires_in)
        return result


__all__ = ["OAuthError", "RefreshResult", "TokenRefresher"]
