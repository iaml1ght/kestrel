"""Declarative, gatekeeper-only registration and re-login.

Apps differ, so the flow is data: an ``auth-profile.json`` lists the register and
login steps, the fields to submit, the status codes that mean success, the
regexes that pull CSRF/access tokens out of responses, and the CAPTCHA markers
that require a human. The runner never invents endpoints and never bypasses the
proxy: every hop goes through :func:`reconflow.net.http_request`, which enforces
scope and the local gatekeeper.

CAPTCHAs are never solved automatically. They open a HITL request in a JSON
queue, return a structured ``captcha`` outcome, and can be resumed with a token
the operator pasted after solving the challenge.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import secrets
import string
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlencode, urljoin, urlsplit

from .accounts import Account, AccountStore
from .core import Scope, ScopeError, normalize_host, utcnow
from .mailbox import MailPoller, Verification
from .net import RateLimiter, Response, http_request
from .totp import TotpError, totp

METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}
DEFAULT_CAPTCHA_MARKERS = (
    "g-recaptcha",
    "hcaptcha",
    "cf-turnstile",
    "data-sitekey",
    "captcha",
)
VARIABLE_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
SET_COOKIE_SPLIT = re.compile(r",(?=[^;,]+=)")


class AuthFlowError(Exception):
    """The profile is invalid or a step failed its declared expectations."""


def _atomic_write(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    fd, tmp_name = tempfile.mkstemp(prefix=".auth-", suffix=".tmp", dir=path.parent)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _validate_header(name: str, value: str) -> None:
    if not name or any(ch in name for ch in "\r\n:") or any(ch in str(value) for ch in "\r\n"):
        raise AuthFlowError(f"unsafe header {name!r}")


@dataclass(slots=True)
class AuthStep:
    """One HTTP request in a register/login flow."""

    name: str
    method: str = "GET"
    url: str = ""
    body: dict[str, Any] = field(default_factory=dict)
    body_raw: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    content_type: str = "application/x-www-form-urlencoded"
    expect: tuple[int, ...] = ()
    success: str = ""
    failure: str = ""
    extract: dict[str, str] = field(default_factory=dict)
    follow: bool = False
    use_link: bool = False
    wait_mail: bool = False
    captcha_field: str = ""
    # When set, the current TOTP code is injected into this body field at send
    # time. ``${totp}`` inside url/body/headers works too and is resolved late.
    totp_field: str = ""
    optional: bool = False

    def __post_init__(self) -> None:
        self.method = (self.method or "GET").upper()
        if self.method not in METHODS:
            raise AuthFlowError(f"step {self.name}: unsupported method {self.method}")
        if not self.url:
            raise AuthFlowError(f"step {self.name}: url is required")
        for key, value in self.headers.items():
            _validate_header(str(key), str(value))
        for key, pattern in self.extract.items():
            try:
                re.compile(pattern)
            except re.error as exc:
                raise AuthFlowError(f"step {self.name}: bad extract regex for {key}: {exc}") from exc

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AuthStep":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        payload = {k: v for k, v in (data or {}).items() if k in known}
        payload.setdefault("name", "step")
        if "expect" in payload:
            payload["expect"] = tuple(int(code) for code in payload["expect"])
        if not isinstance(payload.get("body"), dict):
            payload["body"] = {}
        if not isinstance(payload.get("headers"), dict):
            payload["headers"] = {}
        if not isinstance(payload.get("extract"), dict):
            payload["extract"] = {}
        return cls(**payload)


def _csrf_step(name: str, url: str, field: str = "csrf_token", var: str = "csrf") -> AuthStep:
    """Convenience GET step that captures a hidden CSRF input value."""
    escaped = re.escape(field)
    pattern = rf"name=[\"\x27]{escaped}[\"\x27][^>]*?value=[\"\x27]([^\"\x27]+)"
    pattern2 = rf"value=[\"\x27]([^\"\x27]+)[\"\x27][^>]*?name=[\"\x27]{escaped}[\"\x27]"
    return AuthStep(name=name, method="GET", url=url, extract={var: pattern + "|" + pattern2})


@dataclass(slots=True)
class AuthProfile:
    name: str
    register: tuple[AuthStep, ...]
    login: tuple[AuthStep, ...]
    probe: AuthStep | None = None
    captcha_markers: tuple[str, ...] = DEFAULT_CAPTCHA_MARKERS
    email_template: str = "kestrel.{slot}.{rand}@example.test"
    mail_hosts: tuple[str, ...] = ()
    version: int = 1

    def __post_init__(self) -> None:
        if self.version != 1:
            raise AuthFlowError(f"unsupported auth profile version {self.version}")
        if not self.register:
            raise AuthFlowError("auth profile needs at least one register step")
        if not self.login:
            raise AuthFlowError("auth profile needs at least one login step")
        if "{slot}" not in self.email_template or "@" not in self.email_template:
            raise AuthFlowError("email_template must contain {slot} and an @domain")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AuthProfile":
        data = data or {}
        return cls(
            name=str(data.get("name") or "default"),
            version=int(data.get("version", 1)),
            register=tuple(AuthStep.from_dict(row) for row in data.get("register") or []),
            login=tuple(AuthStep.from_dict(row) for row in data.get("login") or []),
            probe=AuthStep.from_dict(data["probe"]) if data.get("probe") else None,
            captcha_markers=tuple(data.get("captcha_markers") or DEFAULT_CAPTCHA_MARKERS),
            email_template=str(data.get("email_template") or "kestrel.{slot}.{rand}@example.test"),
            mail_hosts=tuple(str(h) for h in data.get("mail_hosts") or []),
        )

    @classmethod
    def load(cls, path: str | Path) -> "AuthProfile":
        raw = Path(path).expanduser().read_text(encoding="utf-8")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise AuthFlowError(f"auth profile is not valid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise AuthFlowError("auth profile must be a JSON object")
        return cls.from_dict(data)


@dataclass(slots=True)
class HitlRequest:
    id: str
    kind: str
    slot: str
    stage: str
    url: str
    detail: str = ""
    answer_field: str = ""
    status: str = "pending"
    answer: str = ""
    note: str = ""
    created_at: str = field(default_factory=utcnow)
    resolved_at: str = ""
    step_index: int = 0
    checkpoint: dict[str, str] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "slot": self.slot,
            "stage": self.stage,
            "url": self.url,
            "detail": self.detail,
            "answer_field": self.answer_field,
            "status": self.status,
            "answer": self.answer,
            "note": self.note,
            "created_at": self.created_at,
            "resolved_at": self.resolved_at,
            "step_index": self.step_index,
            "checkpoint": dict(self.checkpoint),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "HitlRequest":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        filtered = {k: v for k, v in data.items() if k in known}
        if "checkpoint" in filtered and not isinstance(filtered["checkpoint"], dict):
            filtered["checkpoint"] = {}
        return cls(**filtered)


class HitlQueue:
    """Cross-process JSON queue for challenges that require a human."""

    def __init__(self, path: str | Path = "~/.kestrel/hitl-queue.json") -> None:
        self.path = Path(path).expanduser()

    def _locked(self, mutate: bool, fn: Any) -> Any:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = self.path.with_suffix(self.path.suffix + ".lock")
        with lock_path.open("a+", encoding="utf-8") as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            try:
                requests: list[HitlRequest] = []
                if self.path.is_file():
                    try:
                        raw = json.loads(self.path.read_text(encoding="utf-8"))
                    except json.JSONDecodeError as exc:
                        raise AuthFlowError(f"HITL queue is corrupt: {exc}") from exc
                    rows = raw.get("requests", []) if isinstance(raw, dict) else raw
                    requests = [HitlRequest.from_dict(row) for row in rows if isinstance(row, dict)]
                result = fn(requests)
                if mutate:
                    payload = {"version": 1, "requests": [row.as_dict() for row in requests]}
                    _atomic_write(self.path, json.dumps(payload, indent=2, ensure_ascii=False))
                return result
            finally:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)

    def add(
        self,
        *,
        kind: str,
        slot: str,
        stage: str,
        url: str,
        detail: str = "",
        answer_field: str = "",
        step_index: int = 0,
        checkpoint: dict[str, str] | None = None,
    ) -> HitlRequest:
        request = HitlRequest(
            id=uuid.uuid4().hex[:12],
            kind=kind,
            slot=slot,
            stage=stage,
            url=url,
            detail=detail,
            answer_field=answer_field,
            step_index=max(0, int(step_index)),
            checkpoint={str(k): str(v) for k, v in (checkpoint or {}).items()},
        )

        def _add(rows: list[HitlRequest]) -> HitlRequest:
            rows.append(request)
            return request

        return self._locked(True, _add)

    def list(self, *, status: str | None = None) -> list[HitlRequest]:
        def _list(rows: list[HitlRequest]) -> list[HitlRequest]:
            return [row for row in rows if status is None or row.status == status]

        return self._locked(False, _list)

    def get(self, request_id: str) -> HitlRequest | None:
        return next((row for row in self.list() if row.id == request_id), None)

    def resolve(
        self,
        request_id: str,
        *,
        approved: bool,
        answer: str = "",
        note: str = "",
    ) -> HitlRequest | None:
        def _resolve(rows: list[HitlRequest]) -> HitlRequest | None:
            for row in rows:
                if row.id != request_id:
                    continue
                if row.status != "pending":
                    return row
                row.status = "approved" if approved else "rejected"
                row.answer = answer if approved else ""
                row.note = note
                row.resolved_at = utcnow()
                return row
            return None

        return self._locked(True, _resolve)

    def wait(self, request_id: str, *, timeout: float = 900.0, poll_interval: float = 2.0) -> HitlRequest | None:
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            row = self.get(request_id)
            if row is not None and row.status != "pending":
                return row
            if time.monotonic() >= deadline:
                return row
            time.sleep(max(0.05, poll_interval))


@dataclass(slots=True)
class AuthOutcome:
    slot: str
    ok: bool
    stage: str
    reason: str = ""
    status: int | None = None
    hitl_id: str = ""
    captcha: bool = False
    account: Account | None = None
    steps: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "slot": self.slot,
            "ok": self.ok,
            "stage": self.stage,
            "reason": self.reason,
            "status": self.status,
            "hitl_id": self.hitl_id,
            "captcha": self.captcha,
            "steps": self.steps,
            "account": self.account.public() if self.account else None,
        }


class AuthRunner:
    """Execute register/login profiles through the gatekeeper."""

    def __init__(
        self,
        profile: AuthProfile,
        scope: Scope,
        store: AccountStore,
        *,
        proxy: str | None = None,
        limiter: RateLimiter | None = None,
        hitl: HitlQueue | None = None,
        mail: MailPoller | None = None,
        event_log: str | Path | None = None,
        timeout: float = 15.0,
        user_agent: str = "reconflow-auth/1.0",
    ) -> None:
        self.profile = profile
        self.scope = scope
        self.store = store
        self.proxy = proxy
        self.limiter = limiter or RateLimiter(2.0)
        self.hitl = hitl
        self.mail = mail
        self.event_log = Path(event_log).expanduser() if event_log else None
        self.timeout = timeout
        self.user_agent = user_agent

    def _log(self, event: str, **fields: Any) -> None:
        if self.event_log is None:
            return
        entry = {"ts": utcnow(), "event": event}
        entry.update(fields)
        self.event_log.parent.mkdir(parents=True, exist_ok=True)
        with self.event_log.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
        try:
            os.chmod(self.event_log, 0o600)
        except OSError:
            pass

    @staticmethod
    def _safe_url(url: str) -> str:
        parts = urlsplit(url)
        return f"{parts.scheme}://{parts.netloc}{parts.path}"

    def _render(self, value: Any, ctx: dict[str, str]) -> str:
        def repl(match: re.Match[str]) -> str:
            key = match.group(1)
            if key not in ctx:
                raise AuthFlowError(f"missing template variable {key!r}")
            return str(ctx[key])

        return VARIABLE_RE.sub(repl, str(value))

    def _absolute(self, base_url: str, path: str) -> str:
        if path.startswith(("http://", "https://")):
            return path
        return urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))

    def _merge_cookies(self, resp: Response, ctx: dict[str, str]) -> None:
        raw = resp.headers.get("set-cookie", "")
        if not raw:
            return
        jar: dict[str, str] = {}
        existing = ctx.get("cookie_jar")
        if existing:
            for part in existing.split("; "):
                if "=" in part:
                    key, val = part.split("=", 1)
                    jar[key] = val
        for chunk in SET_COOKIE_SPLIT.split(raw):
            cookie = SimpleCookie()
            try:
                cookie.load(chunk)
            except Exception:
                continue
            for key, morsel in cookie.items():
                if morsel.value:
                    jar[key] = morsel.value
        ctx["cookie_jar"] = "; ".join(f"{k}={v}" for k, v in jar.items())

    def _extract(self, step: AuthStep, resp: Response, ctx: dict[str, str]) -> None:
        for var, spec in step.extract.items():
            value = ""
            if spec.startswith("header:"):
                value = resp.headers.get(spec[7:].strip().lower(), "")
            elif spec.startswith("json:"):
                path = spec[5:].strip()
                try:
                    node: Any = json.loads(resp.text)
                    for part in path.split("."):
                        if isinstance(node, list):
                            node = node[int(part)]
                        else:
                            node = node[part]
                    value = "" if node is None else str(node)
                except (ValueError, KeyError, IndexError, TypeError):
                    value = ""
            else:
                match = re.search(spec, resp.text)
                if match:
                    value = match.group(1) if match.groups() else match.group(0)
            if value:
                ctx[var] = value
                if var in ("token", "access_token", "jwt", "id_token"):
                    ctx["access_token"] = value

    def _captcha_marker(self, resp: Response) -> str:
        body = (resp.text or "").lower()
        for marker in self.profile.captcha_markers:
            if marker and marker.lower() in body:
                return marker
        return ""

    def _send(self, step: AuthStep, ctx: dict[str, str], base_url: str, *, authenticated: bool = False) -> Response:
        if step.use_link:
            target = ctx.get("verification", "")
            if not target:
                raise AuthFlowError(f"step {step.name}: no verification token to follow")
            url = target
            method = "GET"
            body = None
        else:
            url = self._absolute(base_url, self._render(step.url, ctx))
            method = step.method
            body = self._render_body(step, ctx)
        headers: dict[str, str] = {}
        for key, value in step.headers.items():
            headers[key] = self._render(value, ctx)
        if ctx.get("cookie_jar"):
            headers["Cookie"] = ctx["cookie_jar"]
        if authenticated and ctx.get("access_token") and not any(k.lower() == "authorization" for k in headers):
            headers["Authorization"] = "Bearer " + ctx["access_token"]
        return http_request(
            url,
            self.scope,
            limiter=self.limiter,
            method=method,
            body=body,
            content_type=step.content_type,
            timeout=self.timeout,
            user_agent=self.user_agent,
            follow_redirects=step.follow,
            headers=headers,
            proxy=self.proxy,
        )

    def _render_body(self, step: AuthStep, ctx: dict[str, str]) -> bytes | None:
        if step.body_raw:
            if step.totp_field:
                raise AuthFlowError(
                    f"step {step.name}: totp_field needs a structured body, not body_raw"
                )
            return self._render(step.body_raw, ctx).encode("utf-8")
        rendered = {str(k): self._render(v, ctx) for k, v in step.body.items()}
        if step.totp_field:
            code = ctx.get("totp", "")
            if not code:
                raise AuthFlowError(
                    f"step {step.name}: totp_field is set but no otp_secret is available"
                )
            rendered[step.totp_field] = code
        if not rendered:
            return None
        if "json" in step.content_type.lower():
            return json.dumps(rendered).encode("utf-8")
        return urlencode(rendered).encode("utf-8")

    def _refresh_totp(self, ctx: dict[str, str], otp_secret: str) -> None:
        if not otp_secret:
            return
        try:
            ctx["totp"] = totp(otp_secret)
        except TotpError as exc:
            raise AuthFlowError(f"cannot generate TOTP: {exc}") from exc

    def _execute(
        self,
        steps: Iterable[AuthStep],
        ctx: dict[str, str],
        base_url: str,
        stage: str,
        *,
        captcha_answer: str = "",
        start_index: int = 0,
        otp_secret: str = "",
    ) -> AuthOutcome | None:
        count = 0
        for idx, step in enumerate(list(steps)):
            if idx < start_index:
                continue
            count += 1
            # Recompute per step: a slow mail wait can cross a 30s TOTP window.
            self._refresh_totp(ctx, otp_secret)
            if captcha_answer and idx == start_index:
                field = step.captcha_field or "captcha"
                ctx[field] = captcha_answer
                ctx["captcha"] = captcha_answer
            baseline = self.mail.source.current_uid() if (step.wait_mail and self.mail is not None) else 0
            resp = self._send(step, ctx, base_url, authenticated=(step.name == "probe"))
            marker = self._captcha_marker(resp)
            if marker and captcha_answer:
                field = step.captcha_field or "captcha"
                ctx[field] = captcha_answer
                ctx["captcha"] = captcha_answer
                resp = self._send(step, ctx, base_url, authenticated=(step.name == "probe"))
                marker = self._captcha_marker(resp)
            if marker:
                hitl_id = ""
                if self.hitl is not None:
                    safe_checkpoint = {
                        k: v
                        for k, v in ctx.items()
                        if k not in ("password", "access_token", "token", "captcha")
                    }
                    request = self.hitl.add(
                        kind="captcha",
                        slot=ctx.get("slot", ""),
                        stage=stage,
                        url=self._safe_url(resp.url),
                        detail=f"{marker} on step {step.name}",
                        answer_field=step.captcha_field or "captcha",
                        step_index=idx,
                        checkpoint=safe_checkpoint,
                    )
                    hitl_id = request.id
                self._log("captcha", slot=ctx.get("slot", ""), stage=stage, step=step.name, hitl_id=hitl_id, marker=marker)
                return AuthOutcome(
                    slot=ctx.get("slot", ""),
                    ok=False,
                    stage="captcha",
                    reason=f"CAPTCHA ({marker}) at {step.name}",
                    status=resp.status,
                    hitl_id=hitl_id,
                    captcha=True,
                    steps=count,
                )
            if resp.error:
                return AuthOutcome(ctx.get("slot", ""), False, stage, f"{step.name}: {resp.error}", None, steps=count)
            body = resp.text or ""
            if step.failure and step.failure in body:
                return AuthOutcome(ctx.get("slot", ""), False, stage, f"{step.name}: failure marker present", resp.status, steps=count)
            expected = step.expect or tuple(range(200, 400))
            if resp.status not in expected:
                if step.optional and resp.status < 500:
                    self._log("optional", slot=ctx.get("slot", ""), stage=stage, step=step.name, status=resp.status)
                else:
                    return AuthOutcome(
                        ctx.get("slot", ""),
                        False,
                        stage,
                        f"{step.name}: HTTP {resp.status} not in {list(expected)}",
                        resp.status,
                        steps=count,
                    )
            if step.success and step.success not in body:
                return AuthOutcome(ctx.get("slot", ""), False, stage, f"{step.name}: success marker missing", resp.status, steps=count)
            self._merge_cookies(resp, ctx)
            self._extract(step, resp, ctx)
            if step.wait_mail:
                if self.mail is None:
                    return AuthOutcome(ctx.get("slot", ""), False, stage, f"{step.name}: no mailbox configured", resp.status, steps=count)
                token = self.mail.wait_for(
                    expected_hosts=self.profile.mail_hosts,
                    recipient=ctx.get("email", ""),
                    start_uid=baseline,
                )
                if token is None:
                    return AuthOutcome(ctx.get("slot", ""), False, stage, f"{step.name}: verification mail timeout", resp.status, steps=count)
                ctx["verification"] = token.value
                ctx["verification_kind"] = token.kind
                self._log("verification", slot=ctx.get("slot", ""), stage=stage, kind=token.kind, uid=token.uid)
            self._log("step", slot=ctx.get("slot", ""), stage=stage, step=step.name, status=resp.status)
        return None

    @staticmethod
    def _generate_password(length: int = 24) -> str:
        alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
        while True:
            candidate = "".join(secrets.choice(alphabet) for _ in range(max(16, length)))
            if (any(ch.islower() for ch in candidate) and any(ch.isupper() for ch in candidate)
                    and any(ch.isdigit() for ch in candidate) and any(not ch.isalnum() for ch in candidate)):
                return candidate

    def _new_email(self, slot: str) -> str:
        for _ in range(5):
            candidate = self.profile.email_template.format(
                slot=slot,
                rand=secrets.token_hex(4),
            )
            if not any(account.email == candidate for account in self.store.list(public=False)):  # type: ignore[union-attr]
                return candidate
        raise AuthFlowError("could not generate a unique email address")

    def _persist(self, account: Account, ctx: dict[str, str], *, status: str) -> Account:
        token = ctx.get("access_token") or ctx.get("token") or account.token
        rotated = ctx.get("refresh_token") or None
        expires_in: int | None = None
        if ctx.get("expires_in"):
            try:
                expires_in = int(float(ctx["expires_in"]))
            except (TypeError, ValueError):
                expires_in = None
        if token or rotated or expires_in is not None:
            account.set_tokens(
                access_token=token,
                refresh_token=rotated,
                expires_in=expires_in,
                token_type=ctx.get("token_type", ""),
            )
        if ctx.get("cookie_jar"):
            cookies: dict[str, str] = {}
            for part in ctx["cookie_jar"].split("; "):
                if "=" in part:
                    key, val = part.split("=", 1)
                    cookies[key] = val
            account.cookies = cookies
        account.identifier = ctx.get("identifier") or ctx.get("user_id") or account.identifier
        account.status = status
        account.last_verdict = status.upper()
        if status == "alive":
            account.last_login = utcnow()
        self.store.upsert(account)
        return account

    def register(
        self,
        slot: str,
        base_url: str,
        *,
        email: str | None = None,
        password: str | None = None,
        captcha_answer: str = "",
        force: bool = False,
        start_index: int = 0,
        checkpoint: dict[str, str] | None = None,
    ) -> AuthOutcome:
        self.scope.check_url(base_url)
        existing = self.store.get(slot)
        if existing is not None and not force:
            return AuthOutcome(slot, True, "exists", "account already registered", account=existing)
        address = email or (existing.email if existing else self._new_email(slot))
        secret = password or (existing.password if existing else self._generate_password())
        ctx: dict[str, str] = {
            "slot": slot,
            "email": address,
            "password": secret,
            "name": address.split("@", 1)[0],
            "identifier": address,
            "number": "+1555" + "".join(secrets.choice(string.digits) for _ in range(7)),
            "rand": secrets.token_hex(4),
            "captcha": "",
            "totp": "",
        }
        if existing and existing.cookies:
            ctx["cookie_jar"] = "; ".join(f"{k}={v}" for k, v in existing.cookies.items())
        if checkpoint:
            for k, v in checkpoint.items():
                if k not in ("password", "slot"):
                    ctx[k] = v
        account = Account(
            slot=slot,
            email=address,
            password=secret,
            cookies=dict(existing.cookies) if existing else {},
            otp_secret=existing.otp_secret if existing else "",
            token_url=existing.token_url if existing else "",
            client_id=existing.client_id if existing else "",
            client_secret=existing.client_secret if existing else "",
            token_auth=existing.token_auth if existing else "body",
            token_scope=existing.token_scope if existing else "",
            status="provisioning",
        )
        self.store.upsert(account)
        outcome = self._execute(
            self.profile.register,
            ctx,
            base_url,
            "register",
            captcha_answer=captcha_answer,
            start_index=start_index,
            otp_secret=account.otp_secret,
        )
        if outcome is not None:
            self._persist(account, ctx, status="captcha" if outcome.captcha else "register_failed")
            outcome.account = account
            return outcome
        outcome = self._execute(
            self.profile.login, ctx, base_url, "login",
            captcha_answer=captcha_answer, otp_secret=account.otp_secret,
        )
        if outcome is not None:
            self._persist(account, ctx, status="registered")
            outcome.account = account
            return outcome
        if self.profile.probe is not None:
            outcome = self._execute([self.profile.probe], ctx, base_url, "probe", captcha_answer=captcha_answer)
            if outcome is not None:
                self._persist(account, ctx, status="registered")
                outcome.account = account
                return outcome
        if not ctx.get("access_token") and not ctx.get("cookie_jar"):
            self._persist(account, ctx, status="registered")
            return AuthOutcome(slot, False, "register", "no credential captured after registration", account=account)
        self._persist(account, ctx, status="alive")
        self._log("registered", slot=slot)
        return AuthOutcome(slot, True, "registered", "registered and logged in", account=account)

    def login(
        self,
        slot: str,
        base_url: str,
        *,
        captcha_answer: str = "",
        start_index: int = 0,
        checkpoint: dict[str, str] | None = None,
    ) -> AuthOutcome:
        self.scope.check_url(base_url)
        account = self.store.get(slot)
        if account is None:
            return AuthOutcome(slot, False, "login", "unknown account slot")
        if not account.password:
            return AuthOutcome(slot, False, "login", "account has no stored password", account=account)
        ctx: dict[str, str] = {
            "slot": slot,
            "email": account.email,
            "password": account.password,
            "name": account.email.split("@", 1)[0],
            "identifier": account.identifier or account.email,
            "access_token": account.token,
            "cookie_jar": "; ".join(f"{k}={v}" for k, v in account.cookies.items()),
            "captcha": "",
            "totp": "",
        }
        if checkpoint:
            for k, v in checkpoint.items():
                if k not in ("password", "slot"):
                    ctx[k] = v
        outcome = self._execute(
            self.profile.login,
            ctx,
            base_url,
            "login",
            captcha_answer=captcha_answer,
            start_index=start_index,
            otp_secret=account.otp_secret,
        )
        if outcome is not None:
            self._persist(account, ctx, status="captcha" if outcome.captcha else "expired")
            outcome.account = account
            return outcome
        if self.profile.probe is not None:
            outcome = self._execute([self.profile.probe], ctx, base_url, "probe", captcha_answer=captcha_answer)
            if outcome is not None:
                self._persist(account, ctx, status="expired")
                outcome.account = account
                return outcome
        if not ctx.get("access_token") and not ctx.get("cookie_jar"):
            self._persist(account, ctx, status="expired")
            return AuthOutcome(slot, False, "login", "no credential captured after login", account=account)
        self._persist(account, ctx, status="alive")
        self._log("login", slot=slot)
        return AuthOutcome(slot, True, "alive", "logged in", account=account)

    def run(self, slot: str, base_url: str, *, captcha_answer: str = "") -> AuthOutcome:
        account = self.store.get(slot)
        if account is None or not account.password:
            return self.register(slot, base_url, captcha_answer=captcha_answer)
        return self.login(slot, base_url, captcha_answer=captcha_answer)

    def ensure(self, slots: Iterable[str], base_url: str) -> list[AuthOutcome]:
        return [self.run(slot, base_url) for slot in slots]

    def resume(self, request_id: str, base_url: str, *, answer: str = "") -> AuthOutcome:
        if self.hitl is None:
            return AuthOutcome("", False, "resume", "no HITL queue configured")
        row = self.hitl.get(request_id)
        if row is None:
            return AuthOutcome("", False, "resume", f"unknown HITL request {request_id}")
        if row.status == "rejected":
            return AuthOutcome(row.slot, False, "resume", "HITL request was rejected")
        if row.status == "pending":
            return AuthOutcome(row.slot, False, "resume", "HITL request is still pending approval")
        token = answer or row.answer
        if row.stage == "register":
            outcome = self.register(
                row.slot,
                base_url,
                captcha_answer=token,
                force=True,
                start_index=row.step_index,
                checkpoint=row.checkpoint,
            )
        else:
            outcome = self.login(
                row.slot,
                base_url,
                captcha_answer=token,
                start_index=row.step_index,
                checkpoint=row.checkpoint,
            )
        return outcome


__all__ = [
    "AuthFlowError",
    "AuthOutcome",
    "AuthProfile",
    "AuthRunner",
    "AuthStep",
    "HitlQueue",
    "HitlRequest",
    "DEFAULT_CAPTCHA_MARKERS",
]
