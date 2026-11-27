"""Deterministic confirmers.

Every confirmer is a pure function over recorded arms: it never decides from a
model's opinion, only from status codes, byte-exact bodies, and hashes. Missing
or ambiguous input yields INCONCLUSIVE, never PASS.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

PASS = "PASS"
FAIL = "FAIL"
INCONCLUSIVE = "INCONCLUSIVE"

NONCE_RE = re.compile(r"verify[0-9a-f]{12}")


@dataclass(frozen=True, slots=True)
class Arm:
    """One recorded request/response pair used as evidence."""

    name: str
    url: str = ""
    method: str = "GET"
    status: int | None = None
    body: str = ""
    headers: Mapping[str, str] = field(default_factory=dict)
    error: str | None = None
    http_exchange_id: str | None = None
    elapsed: float = 0.0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Arm":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        payload = {key: value for key, value in (data or {}).items() if key in known}
        payload.setdefault("name", "arm")
        headers = payload.get("headers") or {}
        payload["headers"] = {str(k): str(v) for k, v in headers.items()} if isinstance(headers, Mapping) else {}
        return cls(**payload)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.body.encode("utf-8", errors="replace")).hexdigest()

    def evidence(self) -> dict[str, Any]:
        row: dict[str, Any] = {
            "arm": self.name,
            "method": self.method,
            "url": self.url,
            "status": self.status,
            "response_sha256": self.sha256,
        }
        if self.http_exchange_id:
            row["http_exchange_id"] = self.http_exchange_id
        if self.error:
            row["error"] = self.error
        if self.elapsed:
            row["elapsed"] = round(float(self.elapsed), 3)
        return row


@dataclass(slots=True)
class ConfirmerResult:
    confirmer: str
    verdict: str
    reasons: list[str] = field(default_factory=list)
    arms: list[dict[str, Any]] = field(default_factory=list)
    claims: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.verdict == PASS

    def as_dict(self) -> dict[str, Any]:
        return {
            "confirmer": self.confirmer,
            "verdict": self.verdict,
            "reasons": list(self.reasons),
            "arms": list(self.arms),
            "claims": list(self.claims),
        }


def _finish(confirmer: str, arms: Sequence[Arm], reasons: list[str], claims: list[str]) -> ConfirmerResult:
    """PASS only when no problem was recorded; a missing instrument is INCONCLUSIVE."""
    verdict = PASS if not reasons else FAIL
    evidence = [arm.evidence() for arm in arms]
    if any(arm.error for arm in arms):
        verdict = FAIL
    if any(reason.startswith("MISSING:") for reason in reasons):
        verdict = INCONCLUSIVE
    return ConfirmerResult(confirmer=confirmer, verdict=verdict, reasons=reasons, arms=evidence, claims=claims)


def _all_status(arms: Iterable[Arm], status: int) -> bool:
    return all(arm.status == status for arm in arms)


# ---------------------------------------------------------------- confirmer 1
def authz_matrix(owner: Arm, attacker: Arm, control: Arm) -> ConfirmerResult:
    """Three-arm broken-access-control check.

    owner    : the resource fetched with its real owner credential
    attacker : the same resource fetched with a different account (same role)
    control  : a request that must still be denied for both (e.g. no credential)

    PASS requires: owner and attacker both succeed, bodies carry the same
    resource marker, and the control arm is still denied. Any deviation is a
    FAIL with a named reason, so the caller can see which arm broke.
    """
    reasons: list[str] = []
    if owner.error or attacker.error or control.error:
        reasons.append("ARM_ERROR: one arm failed at the transport level")
    if owner.status is None or attacker.status is None or control.status is None:
        reasons.append("NO_STATUS: an arm has no status code")
    else:
        if not (200 <= (owner.status or 0) < 300):
            reasons.append(f"OWNER_NOT_OK: owner arm status {owner.status}")
        if not (200 <= (attacker.status or 0) < 300):
            reasons.append(f"ATTACKER_DENIED: attacker arm status {attacker.status}")
        if 200 <= (control.status or 0) < 300:
            reasons.append(f"CONTROL_NOT_DENIED: control arm status {control.status}")
        if owner.body and attacker.body and owner.sha256 != attacker.sha256:
            reasons.append("BODY_DIVERGES: attacker body differs from owner body")
    claims = ["cross-account read of the same resource"] if not reasons else []
    return _finish("authz_matrix", [owner, attacker, control], reasons, claims)


# ---------------------------------------------------------------- confirmer 2
def diff_3req(baseline: Arm, true_arm: Arm, false_arm: Arm, *, min_delta: int = 8) -> ConfirmerResult:
    """Boolean-blind style check for injection.

    baseline  : the parameter absent or neutral
    true_arm  : payload whose condition is true
    false_arm : payload whose condition is false

    PASS requires the true arm to differ from baseline by at least ``min_delta``
    bytes while the false arm returns to the baseline length, i.e. a signal that
    follows the payload's truth value instead of random noise.
    """
    reasons: list[str] = []
    if baseline.error or true_arm.error or false_arm.error:
        reasons.append("ARM_ERROR: one arm failed at the transport level")
    if _all_status([baseline, true_arm, false_arm], baseline.status) is False:
        reasons.append("STATUS_DRIFT: status codes are not stable across arms")
    base_len = len(baseline.body)
    true_len = len(true_arm.body)
    false_len = len(false_arm.body)
    if abs(true_len - base_len) < min_delta:
        reasons.append(f"NO_SIGNAL: true arm differs from baseline by only {abs(true_len - base_len)} bytes")
    if abs(false_len - base_len) > min_delta:
        reasons.append(f"FALSE_ARM_DRIFT: false arm differs from baseline by {abs(false_len - base_len)} bytes")
    if true_arm.sha256 == baseline.sha256:
        reasons.append("IDENTICAL_BODY: true arm body is byte-identical to baseline")
    claims = ["payload-dependent response difference"] if not reasons else []
    return _finish("diff_3req", [baseline, true_arm, false_arm], reasons, claims)


# ---------------------------------------------------------------- confirmer 3
def _nonce_in_executable_context(body: str, nonce: str) -> bool:
    """True when the nonce appears unescaped inside a script block or event attribute."""
    if nonce not in body:
        return False
    for match in re.finditer(r"<script\b[^>]*>(.*?)</script>", body, re.S | re.I):
        if nonce in match.group(1):
            return True
    for match in re.finditer(r"\son[a-z]+\s*=\s*\"([^\"]*)\"", body, re.I):
        if nonce in match.group(1):
            return True
    if re.search(r"=\s*" + re.escape(nonce) + r"(?![\w-])", body):
        return True
    return False


def verify_xss(arm: Arm, *, nonce: str | None = None) -> ConfirmerResult:
    """Nonce-in-markup check: the reflected nonce must land in an executable spot.

    ``nonce`` defaults to the first ``verify<12 hex>`` token found in the body,
    which is the format the injected payload uses.
    """
    reasons: list[str] = []
    if arm.error:
        reasons.append(f"ARM_ERROR: {arm.error}")
    if arm.status is None or not (200 <= arm.status < 300):
        reasons.append(f"NOT_OK: status {arm.status}")
    found = nonce or (NONCE_RE.search(arm.body).group(0) if NONCE_RE.search(arm.body) else "")
    if not found:
        reasons.append("NO_NONCE: response carries no verify<hex> token")
    elif not _nonce_in_executable_context(arm.body, found):
        reasons.append("ESCAPED: nonce is present but not in an executable context")
    claims = [f"nonce {found} rendered unescaped"] if not reasons else []
    return _finish("verify_xss", [arm], reasons, claims)


# ---------------------------------------------------------------- confirmer 4
def oob_callback(
    token: str,
    hits: Iterable[Mapping[str, Any]],
    *,
    expected_path: str = "/",
) -> ConfirmerResult:
    """Out-of-band check: a callback carrying the token must appear in the listener log."""
    reasons: list[str] = []
    matched: list[dict[str, Any]] = []
    for hit in hits:
        blob = json.dumps(hit, ensure_ascii=False, default=str)
        if token and token in blob:
            if expected_path != "/" and expected_path not in blob:
                continue
            matched.append(dict(hit))
    if not token:
        reasons.append("NO_TOKEN: no callback token supplied")
    elif not matched:
        reasons.append(f"NO_CALLBACK: token {token} never reached the listener")
    claims = [f"out-of-band callback with {token}"] if not reasons else []
    arm = Arm(
        name="oob",
        url=str(matched[0].get("path", "")) if matched else "",
        status=int(matched[0].get("status", 200)) if matched else None,
        body=json.dumps(matched, ensure_ascii=False, sort_keys=True) if matched else "",
    )
    return _finish("oob_callback", [arm], reasons, claims)


def load_callback_log(path: str | Path) -> list[dict[str, Any]]:
    """Read a JSONL listener log (one hit per line)."""
    rows: list[dict[str, Any]] = []
    file = Path(path)
    if not file.is_file():
        return rows
    for line in file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


Fetcher = Callable[[Arm], Arm]


def run_authz_matrix(
    owner: Arm,
    attacker: Arm,
    control: Arm,
    fetch: Fetcher,
) -> ConfirmerResult:
    """Execute the three arms through ``fetch`` then evaluate them."""
    return authz_matrix(fetch(owner), fetch(attacker), fetch(control))


def run_diff_3req(baseline: Arm, true_arm: Arm, false_arm: Arm, fetch: Fetcher, *, min_delta: int = 8) -> ConfirmerResult:
    """Execute the three arms through ``fetch`` then evaluate them."""
    return diff_3req(fetch(baseline), fetch(true_arm), fetch(false_arm), min_delta=min_delta)


# ------------------------------------------------------- write / injection suite
SQL_ERROR_SIGNATURES = (
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "pg_query()",
    "postgresql",
    "ora-00933",
    "ora-01756",
    "microsoft odbc",
    "sqlite error",
    "sqlite3.operationalerror",
    "syntax error at or near",
    "sqlstate[",
)


def _is_2xx(arm: Arm) -> bool:
    return arm.status is not None and 200 <= arm.status < 300


def write_bola(
    owner_before: Arm,
    attacker_write: Arm,
    owner_after: Arm,
    control_write: Arm,
    *,
    marker: str,
) -> ConfirmerResult:
    """POST/PUT/PATCH BOLA: attacker writes, owner sees the attacker marker.

    PASS requires: the attacker write succeeds, the owner subsequently reads a
    body containing the unique marker, that marker was absent before the write,
    and an unauthenticated control write is still denied. This is a write-side
    proof, not a read-only IDOR.
    """
    reasons: list[str] = []
    if not marker:
        reasons.append("MISSING: no unique write marker supplied")
    if owner_before.error or attacker_write.error or owner_after.error or control_write.error:
        reasons.append("ARM_ERROR: one arm failed at the transport level")
    if attacker_write.method.upper() not in ("POST", "PUT", "PATCH"):
        reasons.append("MISSING: attacker arm is not a write method")
    if any(arm.status is None for arm in (owner_before, attacker_write, owner_after, control_write)):
        reasons.append("MISSING: a write-BOLA arm has no status code")
    else:
        if not _is_2xx(owner_before):
            reasons.append(f"OWNER_BASELINE_FAILED: status {owner_before.status}")
        if not _is_2xx(attacker_write):
            reasons.append(f"ATTACKER_WRITE_DENIED: status {attacker_write.status}")
        if not _is_2xx(owner_after):
            reasons.append(f"OWNER_READ_FAILED: status {owner_after.status}")
        if marker and marker in owner_before.body:
            reasons.append("MARKER_PREEXISTING: marker was already in the owner baseline")
        if marker and marker not in owner_after.body:
            reasons.append("MARKER_NOT_VISIBLE: owner did not read the attacker marker")
        if _is_2xx(control_write):
            reasons.append(f"CONTROL_NOT_DENIED: unauthenticated write status {control_write.status}")
    claims = ["cross-account write persisted on the resource"] if not reasons else []
    return _finish("write_bola", [owner_before, attacker_write, owner_after, control_write], reasons, claims)


def sqli_error(
    baseline: Arm,
    probe: Arm,
    *,
    signatures: Iterable[str] = SQL_ERROR_SIGNATURES,
) -> ConfirmerResult:
    """Error-based SQLi: the payload arm leaks a database error the baseline does not."""
    reasons: list[str] = []
    if baseline.error or probe.error:
        reasons.append("ARM_ERROR: one arm failed at the transport level")
    if baseline.status is None or probe.status is None:
        reasons.append("MISSING: a SQLi arm has no status code")
        return _finish("sqli_error", [baseline, probe], reasons, [])
    base = baseline.body.lower()
    attacked = probe.body.lower()
    known = tuple(signature.lower() for signature in signatures if signature)
    if not known:
        reasons.append("MISSING: no database error signatures configured")
    base_hits = [signature for signature in known if signature in base]
    probe_hits = [signature for signature in known if signature in attacked]
    if base_hits:
        reasons.append(f"BASELINE_DB_ERROR: baseline already contains {base_hits[0]!r}")
    if not probe_hits:
        reasons.append("NO_DB_ERROR: payload response contains no known database error")
    if probe_hits and base_hits:
        reasons.append("AMBIGUOUS: both arms contain database errors")
    claims = [f"database error leaked: {probe_hits[0]}"] if probe_hits and not base_hits and not reasons else []
    return _finish("sqli_error", [baseline, probe], reasons, claims)


def sqli_time(
    baseline: Arm,
    probe: Arm,
    control: Arm,
    *,
    min_delay: float = 2.5,
    ratio: float = 1.5,
) -> ConfirmerResult:
    """Time-based blind SQLi with a slow-payload arm and a fast control arm.

    The threshold scales with the measured baseline so a slow target does not
    become a finding by accident. Timing must be recorded on all three arms.
    """
    reasons: list[str] = []
    if baseline.elapsed <= 0 or probe.elapsed <= 0 or control.elapsed <= 0:
        reasons.append("MISSING: per-arm elapsed time was not recorded")
    if baseline.error or probe.error or control.error:
        reasons.append("ARM_ERROR: one arm failed at the transport level")
    if baseline.status is None or probe.status is None or control.status is None:
        reasons.append("MISSING: a timing arm has no status code")
    threshold = max(float(min_delay), baseline.elapsed * float(ratio) + 0.5)
    if not reasons:
        if probe.elapsed < threshold:
            reasons.append(f"NO_TIME_DELAY: payload took {probe.elapsed:.2f}s, threshold {threshold:.2f}s")
        if control.elapsed >= threshold:
            reasons.append(f"CONTROL_SLOW: control took {control.elapsed:.2f}s, threshold {threshold:.2f}s")
    claims = [f"time-based delay {probe.elapsed:.2f}s vs baseline {baseline.elapsed:.2f}s"] if not reasons else []
    return _finish("sqli_time", [baseline, probe, control], reasons, claims)


def sqli_boolean(baseline: Arm, true_arm: Arm, false_arm: Arm, *, min_delta: int = 8) -> ConfirmerResult:
    """Boolean-blind SQLi: response length tracks payload truth, not random noise."""
    result = diff_3req(baseline, true_arm, false_arm, min_delta=min_delta)
    result.confirmer = "sqli_boolean"
    if result.verdict == PASS:
        result.claims.append("boolean-blind SQL injection")
    return result


def _contains_number(body: str, value: str) -> bool:
    if value.isdigit():
        return re.search(r"(?<!\d)" + re.escape(value) + r"(?!\d)", body) is not None
    return value in body


def ssti_arithmetic(
    baseline: Arm,
    probe: Arm,
    control: Arm,
    *,
    expected: str = "49",
    control_expected: str = "36",
) -> ConfirmerResult:
    """SSTI: the server evaluates template arithmetic in the probe, not the control.

    A string that merely echoes the payload is not enough; the evaluated product
    must appear, and a second expression must produce its own distinct product.
    """
    reasons: list[str] = []
    if not expected or not control_expected:
        reasons.append("MISSING: arithmetic products are required")
    if baseline.error or probe.error or control.error:
        reasons.append("ARM_ERROR: one arm failed at the transport level")
    if not all(_is_2xx(arm) for arm in (baseline, probe, control)):
        reasons.append("ARM_STATUS: every SSTI arm must succeed")
    if _contains_number(baseline.body, expected):
        reasons.append("BASELINE_EVALUATED: baseline already contains the product")
    if not _contains_number(probe.body, expected):
        reasons.append("NO_EVALUATION: probe response lacks the arithmetic product")
    if not _contains_number(control.body, control_expected):
        reasons.append("CONTROL_NOT_EVALUATED: control expression did not evaluate")
    if _contains_number(control.body, expected):
        reasons.append("CONTROL_LEAKED: control contains the probe product")
    claims = [f"template evaluated {expected}"] if not reasons else []
    return _finish("ssti_arithmetic", [baseline, probe, control], reasons, claims)


def lfi_file_read(
    baseline: Arm,
    probe: Arm,
    control: Arm,
    *,
    signature: str = "root:x:0:0:",
) -> ConfirmerResult:
    """LFI: the traversal arm returns a known file signature the controls do not."""
    reasons: list[str] = []
    if len(signature) < 6:
        reasons.append("MISSING: file signature is too short to be proof")
    if baseline.error or probe.error or control.error:
        reasons.append("ARM_ERROR: one arm failed at the transport level")
    if not _is_2xx(probe):
        reasons.append(f"PROBE_NOT_OK: traversal status {probe.status}")
    if signature and signature in baseline.body:
        reasons.append("BASELINE_HAS_SIGNATURE: file content was already present")
    if signature and signature in control.body:
        reasons.append("CONTROL_HAS_SIGNATURE: control path also returned the file")
    if signature and signature not in probe.body:
        reasons.append("NO_FILE_READ: traversal response lacks the file signature")
    claims = [f"local file read: {signature}"] if not reasons else []
    return _finish("lfi_file_read", [baseline, probe, control], reasons, claims)


CONFIRMERS: dict[str, Callable[..., ConfirmerResult]] = {
    "authz_matrix": authz_matrix,
    "diff_3req": diff_3req,
    "verify_xss": verify_xss,
    "oob_callback": oob_callback,
    "write_bola": write_bola,
    "sqli_error": sqli_error,
    "sqli_time": sqli_time,
    "sqli_boolean": sqli_boolean,
    "ssti_arithmetic": ssti_arithmetic,
    "lfi_file_read": lfi_file_read,
}


def get_confirmer(name: str) -> Callable[..., ConfirmerResult]:
    try:
        return CONFIRMERS[name]
    except KeyError as exc:
        raise KeyError(f"unknown confirmer {name!r}; known: {sorted(CONFIRMERS)}") from exc


def confirm(name: str, arms: Mapping[str, Arm], **kwargs: Any) -> ConfirmerResult:
    """Invoke a registered confirmer by name with a mapping of named arms."""
    return get_confirmer(name)(**dict(arms), **kwargs)
