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
    """PASS only when no problem was recorded."""
    verdict = PASS if not reasons else FAIL
    evidence = [arm.evidence() for arm in arms]
    if any(arm.error for arm in arms):
        verdict = FAIL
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
