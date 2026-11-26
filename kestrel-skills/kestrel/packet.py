"""The evidence packet: the only object a finding is allowed to travel in.

Most agent security workflows fail at the same seam. The model writes a
confident paragraph, the operator files it, and a triager discovers there was
never a second request. A prose finding cannot be checked by a machine, so
nothing checks it. A packet fixes the seam by making the *shape* of proof
mandatory and mechanical:

* a claim without an observation is not a claim,
* an observation without a control is not an exploit,
* a pair of requests without a scope assertion is not authorized,
* one run is a demo, not a reproduction.

Verdicts are the same four values the runtime analyzers use, and only one of
them ships: ``CONFIRMED``. Everything else is recorded, never reported. The
validator here is deliberately hostile — it looks for the reasons a packet is
wrong, and refuses when it cannot find the reasons it is right.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PACKET_KIND = "kestrel.finding/1"
CONFIRMED = "CONFIRMED"
REFUTED = "REFUTED"
NEEDS_MORE = "NEEDS_MORE_EVIDENCE"
UNAVAILABLE = "UNAVAILABLE"
VERDICTS = (CONFIRMED, REFUTED, NEEDS_MORE, UNAVAILABLE)

#: A CONFIRMED packet must show at least this many executing runs.
MIN_RUNS = 2

_ROLE_ATTACKER = "attacker"
_ROLE_BASELINE = ("owner", "control", "baseline")

_SHA_RE = re.compile(r"^[0-9a-f]{64}$")


class PacketError(ValueError):
    """The packet is malformed, not merely wrong."""


@dataclass(frozen=True)
class Problem:
    """One reason a packet may not ship."""

    code: str
    message: str
    fix: str = ""

    def as_line(self) -> str:
        tail = f"  fix: {self.fix}" if self.fix else ""
        return f"[{self.code}] {self.message}{tail}"


@dataclass
class Validation:
    ok: bool
    verdict: str
    problems: tuple[Problem, ...] = ()
    notes: tuple[str, ...] = ()
    counts: dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "verdict": self.verdict,
            "problems": [p.__dict__ for p in self.problems],
            "notes": list(self.notes),
            "counts": dict(self.counts),
        }


# --------------------------------------------------------------------- loading
def load_packet(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise PacketError(f"no packet at {p}") from exc
    except json.JSONDecodeError as exc:
        raise PacketError(f"{p} is not JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise PacketError(f"{p}: packet must be a JSON object")
    return data


def packet_hash(packet: dict[str, Any]) -> str:
    """Stable hash of the packet content, ignoring its own hash field."""
    body = {k: v for k, v in packet.items() if k != "packet_sha256"}
    blob = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def seal(packet: dict[str, Any]) -> dict[str, Any]:
    packet["packet_sha256"] = packet_hash(packet)
    return packet


def scaffold(
    title: str,
    *,
    target: str,
    verdict: str = NEEDS_MORE,
    cwe: str = "",
    program: str = "",
) -> dict[str, Any]:
    """A packet that is honest by construction: empty evidence, explicit gap."""
    return seal(
        {
            "kind": PACKET_KIND,
            "id": slug(title),
            "title": title,
            "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "verdict": verdict,
            "gap": "fill this in: what single observation is still missing?",
            "asset": {"target": target, "component": "", "surface": ""},
            "scope": {
                "program": program,
                "in_scope_hosts": [],
                "authorized_by": "",
                "asserted_at": "",
            },
            "preconditions": [],
            "claims": [],
            "evidence": {"requests": [], "runtime": []},
            "controls": [],
            "reproduction": {"runs": 0, "stability": "0/0", "command": "", "steps": []},
            "impact": {"data": "", "who": "", "scale": "", "cwe": cwe, "cvss": ""},
            "kill_criteria": [],
        }
    )


def slug(text: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return cleaned[:60] or "finding"


# ------------------------------------------------------------------ validation
def _s(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _requests(packet: dict[str, Any]) -> list[dict[str, Any]]:
    ev = packet.get("evidence")
    if not isinstance(ev, dict):
        return []
    reqs = ev.get("requests")
    return [r for r in reqs if isinstance(r, dict)] if isinstance(reqs, list) else []


def _runtime(packet: dict[str, Any]) -> list[dict[str, Any]]:
    ev = packet.get("evidence")
    if not isinstance(ev, dict):
        return []
    runs = ev.get("runtime")
    return [r for r in runs if isinstance(r, dict)] if isinstance(runs, list) else []


def _request_problems(reqs: list[dict[str, Any]]) -> list[Problem]:
    out: list[Problem] = []
    for i, req in enumerate(reqs, start=1):
        label = f"requests[{i}]"
        if not _s(req.get("url")):
            out.append(Problem("REQ_NO_URL", f"{label} has no url", "quote the exact URL you sent"))
        if not _s(req.get("method")):
            out.append(Problem("REQ_NO_METHOD", f"{label} has no method"))
        if req.get("status") in (None, ""):
            out.append(
                Problem(
                    "REQ_NO_STATUS",
                    f"{label} has no status",
                    "a status code is the cheapest falsifier; record it",
                )
            )
        if not (_s(req.get("response_excerpt")) or _s(req.get("response_sha256"))):
            out.append(
                Problem(
                    "REQ_NO_RESPONSE",
                    f"{label} has no response excerpt or hash",
                    "quote the bytes that prove the claim, and hash the full body",
                )
            )
        sha = _s(req.get("response_sha256"))
        if sha and not _SHA_RE.match(sha):
            out.append(Problem("REQ_BAD_HASH", f"{label} response_sha256 is not a sha256 hex digest"))
    return out


def _runtime_problems(runs: list[dict[str, Any]]) -> list[Problem]:
    out: list[Problem] = []
    for i, run in enumerate(runs, start=1):
        label = f"runtime[{i}]"
        if not _s(run.get("command")):
            out.append(Problem("RUN_NO_COMMAND", f"{label} has no command", "the replay must be literal"))
        if not _s(run.get("observed")):
            out.append(
                Problem(
                    "RUN_NO_OBSERVATION",
                    f"{label} states no observed result",
                    'write what you saw, not what you expected: "Status: ok", "uid=0(root)"',
                )
            )
    return out


def validate(packet: dict[str, Any], *, scope_hosts: list[str] | None = None) -> Validation:
    """Decide whether this packet may be reported. Fails closed."""
    problems: list[Problem] = []
    notes: list[str] = []
    verdict = _s(packet.get("verdict")).upper()

    if _s(packet.get("kind")) != PACKET_KIND:
        problems.append(
            Problem("KIND", f"kind must be {PACKET_KIND!r}", "scaffold with `kestrel packet new`")
        )
    if verdict not in VERDICTS:
        problems.append(Problem("VERDICT", f"verdict {verdict!r} is not one of {VERDICTS}"))
        # keep going so the operator sees everything wrong at once
    if not _s(packet.get("title")):
        problems.append(Problem("NO_TITLE", "packet has no title"))
    if not _s((packet.get("asset") or {}).get("target") if isinstance(packet.get("asset"), dict) else ""):
        problems.append(Problem("NO_TARGET", "asset.target is empty"))

    reqs = _requests(packet)
    runs = _runtime(packet)
    controls = packet.get("controls") if isinstance(packet.get("controls"), list) else []
    counts = {"requests": len(reqs), "runtime": len(runs), "controls": len(controls)}

    if verdict == NEEDS_MORE:
        if not _s(packet.get("gap")):
            problems.append(
                Problem(
                    "GAP",
                    "NEEDS_MORE_EVIDENCE without a stated gap",
                    "name the one missing observation; an unnamed gap never gets closed",
                )
            )
        return Validation(not problems, verdict, tuple(problems), tuple(notes), counts)

    if verdict == UNAVAILABLE:
        if not _s(packet.get("blocker")):
            problems.append(Problem("BLOCKER", "UNAVAILABLE without a stated blocker"))
        return Validation(not problems, verdict, tuple(problems), tuple(notes), counts)

    if verdict == REFUTED:
        if not reqs and not runs:
            problems.append(
                Problem(
                    "REFUTED_NOTHING_RAN",
                    "a REFUTED packet has no executed probe",
                    "absence of a test is not absence of a bug — use UNAVAILABLE instead",
                )
            )
        if not _s(packet.get("refuted_reason")):
            problems.append(
                Problem("NO_REASON", "REFUTED without refuted_reason", "state what killed the hypothesis")
            )
        problems.extend(_request_problems(reqs))
        problems.extend(_runtime_problems(runs))
        return Validation(not problems, verdict, tuple(problems), tuple(notes), counts)

    # --------------------------------------------------------------- CONFIRMED
    problems.extend(_request_problems(reqs))
    problems.extend(_runtime_problems(runs))

    if not reqs and not runs:
        problems.append(
            Problem("NO_EVIDENCE", "CONFIRMED with nothing executed", "one probe, run twice, minimum")
        )
    else:
        roles = {_s(r.get("role")).lower() for r in reqs}
        has_attacker = _ROLE_ATTACKER in roles
        has_baseline = any(role in roles for role in _ROLE_BASELINE)
        if reqs and not has_attacker:
            problems.append(
                Problem(
                    "NO_ATTACKER_ARM",
                    "no request is marked role=attacker",
                    "the packet must show the request made by the attacker",
                )
            )
        if reqs and not has_baseline:
            problems.append(
                Problem(
                    "NO_BASELINE_ARM",
                    "no request is marked role=owner|control|baseline",
                    "without a baseline you cannot tell a broken check from an open resource",
                )
            )

    if not controls:
        problems.append(
            Problem(
                "NO_CONTROL",
                "no negative control",
                "record the probe that should have failed and did not, or the one that did",
            )
        )

    repro = packet.get("reproduction") if isinstance(packet.get("reproduction"), dict) else {}
    runs_claimed = repro.get("runs")
    if not isinstance(runs_claimed, int) or runs_claimed < MIN_RUNS:
        problems.append(
            Problem(
                "NOT_REPRODUCED",
                f"reproduction.runs must be >= {MIN_RUNS}",
                "run it twice from a clean state; flaky exploits are triager bait",
            )
        )
    stability = _s(repro.get("stability"))
    match = re.match(r"^(\d+)/(\d+)$", stability)
    if not match:
        problems.append(Problem("NO_STABILITY", "reproduction.stability must look like '2/2'"))
    else:
        good, total = int(match.group(1)), int(match.group(2))
        if total < MIN_RUNS or good < total:
            problems.append(
                Problem(
                    "FLAKY",
                    f"stability {stability} is not {MIN_RUNS}/{MIN_RUNS} or better",
                    "an exploit that works sometimes is NEEDS_MORE_EVIDENCE, not CONFIRMED",
                )
            )
    if not _s(repro.get("command")) and not runs:
        problems.append(
            Problem("NO_REPLAY", "no reproduction.command and no runtime command to replay")
        )

    scope = packet.get("scope") if isinstance(packet.get("scope"), dict) else {}
    if not _s(scope.get("asserted_at")):
        problems.append(
            Problem(
                "NO_SCOPE_ASSERTION",
                "scope.asserted_at is empty",
                "run `kestrel scope assert --target <host>` and paste the timestamp",
            )
        )
    hosts = [_s(h) for h in (scope.get("in_scope_hosts") or []) if _s(h)]
    if not hosts:
        problems.append(
            Problem("NO_SCOPE_HOSTS", "scope.in_scope_hosts is empty", "authorization is not implied")
        )
    if scope_hosts:
        hosts = scope_hosts
    if hosts:
        from kestrel.scope import host_in_scope  # local import: scope imports nothing from here

        for req in reqs:
            url = _s(req.get("url"))
            if not url:
                continue
            ok, why = host_in_scope(url, hosts)
            if not ok:
                problems.append(
                    Problem("OUT_OF_SCOPE", f"{url} is outside scope: {why}", "stop; do not report it")
                )

    impact = packet.get("impact") if isinstance(packet.get("impact"), dict) else {}
    if not _s(impact.get("data")):
        problems.append(
            Problem(
                "NO_IMPACT_DATA",
                "impact.data is empty",
                'name the asset the attacker gained, e.g. "other tenant invoices (PII)"',
            )
        )
    if not _s(impact.get("who")):
        problems.append(
            Problem("NO_IMPACT_WHO", "impact.who is empty", "who must the attacker be? unauthenticated? any user?")
        )

    claims = packet.get("claims") if isinstance(packet.get("claims"), list) else []
    evidenced = _s(packet.get("evidence_summary"))
    if not claims and not evidenced:
        problems.append(
            Problem(
                "NO_CLAIMS",
                "no claims and no evidence_summary",
                "state each claim and which observation supports it",
            )
        )
    for i, claim in enumerate(claims, start=1):
        if not isinstance(claim, dict):
            problems.append(Problem("BAD_CLAIM", f"claims[{i}] is not an object"))
            continue
        if not _s(claim.get("claim")):
            problems.append(Problem("CLAIM_TEXT", f"claims[{i}] has no text"))
        if not (_s(claim.get("observed")) or _s(claim.get("ref"))):
            problems.append(
                Problem(
                    "CLAIM_UNSUPPORTED",
                    f"claims[{i}] has no observation or ref",
                    "point the claim at a request url, a runtime command, or a control",
                )
            )

    if not packet.get("kill_criteria"):
        notes.append(
            "no kill_criteria recorded: a hypothesis without a falsifier is a hope. "
            "Add what would have proven you wrong."
        )

    claimed = packet.get("packet_sha256")
    if claimed and claimed != packet_hash(packet):
        problems.append(
            Problem(
                "TAMPERED",
                "packet_sha256 does not match the content",
                "reseal with `kestrel packet seal`; do not hand-edit a sealed packet",
            )
        )

    return Validation(not problems, verdict, tuple(problems), tuple(notes), counts)


def render(validation: Validation, packet: dict[str, Any]) -> str:
    """Human-readable verdict, in the order an operator reads it."""
    head = "PASS" if validation.ok else "FAIL"
    lines = [
        f"{head}  verdict={validation.verdict}  {packet.get('id', '?')}  {packet.get('title', '')}".rstrip(),
        f"      requests={validation.counts.get('requests', 0)} "
        f"runtime={validation.counts.get('runtime', 0)} "
        f"controls={validation.counts.get('controls', 0)}",
    ]
    if validation.problems:
        lines.append("")
        lines.extend("  " + p.as_line() for p in validation.problems)
    if validation.notes:
        lines.append("")
        lines.extend("  note: " + n for n in validation.notes)
    if validation.ok and validation.verdict == CONFIRMED:
        lines.append("")
        lines.append("  shippable. Write the report from the packet, not from memory.")
    return "\n".join(lines)
