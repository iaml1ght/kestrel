"""The coverage ledger: what makes "no findings" an answer instead of a shrug.

A report that says *0 vulnerabilities* is indistinguishable from a report where
nothing ran. The ledger removes the ambiguity: every surface is a row with a
status, and the renderer refuses to present a summary without saying how much of
the surface was never touched. This is the single cheapest defence against the
most common agent failure in security work — confident silence.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

LEDGER_KIND = "kestrel.ledger/1"

#: Outcomes that represent work. Everything else is a gap wearing a status.
PROVEN = "PROVEN"
KILLED = "KILLED"
CLEAN = "CLEAN"
NOT_TESTED = "NOT_TESTED"
BLOCKED = "BLOCKED"
OUT_OF_SCOPE = "OUT_OF_SCOPE"

STATUSES = (PROVEN, KILLED, CLEAN, NOT_TESTED, BLOCKED, OUT_OF_SCOPE)

WORKED = (PROVEN, KILLED, CLEAN)
_STATUS_NOTE = {
    PROVEN: "exploited and proven",
    KILLED: "hypothesis falsified; reason recorded",
    CLEAN: "tested, no defect observed",
    NOT_TESTED: "in scope, no probe was run",
    BLOCKED: "needs a device, account, credential, or permission",
    OUT_OF_SCOPE: "excluded by the program rules",
}


class LedgerError(ValueError):
    pass


@dataclass
class Entry:
    surface: str
    status: str
    reason: str = ""
    evidence: str = ""
    platform: str = ""
    at: str = ""
    owner: str = ""

    def __post_init__(self) -> None:
        if self.status not in STATUSES:
            raise LedgerError(f"status {self.status!r} is not one of {STATUSES}")
        if not self.surface.strip():
            raise LedgerError("entry needs a surface")
        if self.status in WORKED and not self.reason.strip():
            raise LedgerError(
                f"{self.status} needs a reason: a blank verdict is a claim without content"
            )
        self.at = self.at or datetime.now(UTC).isoformat(timespec="seconds")

    def as_dict(self) -> dict[str, Any]:
        return {
            "surface": self.surface,
            "status": self.status,
            "reason": self.reason,
            "evidence": self.evidence,
            "platform": self.platform,
            "at": self.at,
            "owner": self.owner,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Entry:
        return cls(
            surface=str(data.get("surface", "")),
            status=str(data.get("status", "")),
            reason=str(data.get("reason", "")),
            evidence=str(data.get("evidence", "")),
            platform=str(data.get("platform", "")),
            at=str(data.get("at", "")),
            owner=str(data.get("owner", "")),
        )


@dataclass
class Ledger:
    target: str = ""
    program: str = ""
    entries: list[Entry] = field(default_factory=list)
    path: Path | None = None

    # ---------------------------------------------------------------- load/save
    @classmethod
    def load(cls, path: str | Path) -> Ledger:
        p = Path(path)
        if not p.is_file():
            return cls(path=p)
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise LedgerError(f"{p}: ledger must be a JSON object")
        entries = [Entry.from_dict(e) for e in data.get("entries", []) if isinstance(e, dict)]
        return cls(
            target=str(data.get("target", "")),
            program=str(data.get("program", "")),
            entries=entries,
            path=p,
        )

    def save(self, path: str | Path | None = None) -> Path:
        p = Path(path or self.path or "coverage.json")
        payload = {
            "kind": LEDGER_KIND,
            "target": self.target,
            "program": self.program,
            "written_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "entries": [e.as_dict() for e in self.entries],
        }
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        self.path = p
        return p

    # -------------------------------------------------------------------- edits
    def add(self, entry: Entry) -> None:
        """One row per (surface, platform): re-testing replaces, never stacks."""
        for i, existing in enumerate(self.entries):
            if existing.surface == entry.surface and existing.platform == entry.platform:
                self.entries[i] = entry
                return
        self.entries.append(entry)

    # ------------------------------------------------------------------- counts
    def counts(self) -> dict[str, int]:
        out = dict.fromkeys(STATUSES, 0)
        for entry in self.entries:
            out[entry.status] = out.get(entry.status, 0) + 1
        return out

    def worked(self) -> int:
        return sum(1 for e in self.entries if e.status in WORKED)

    def gaps(self) -> list[Entry]:
        return [e for e in self.entries if e.status in (NOT_TESTED, BLOCKED)]

    def is_clean_result(self) -> bool:
        """True only if something was actually executed and nothing was found."""
        return self.worked() > 0 and not any(e.status == PROVEN for e in self.entries)

    # ------------------------------------------------------------------- render
    def render(self) -> str:
        counts = self.counts()
        lines: list[str] = []
        title = self.target or "(unnamed target)"
        lines.append(f"# Coverage ledger — {title}")
        if self.program:
            lines.append("")
            lines.append(f"Program: `{self.program}`")
        lines.append("")

        if self.worked() == 0:
            lines.append("> **NOTHING WAS TESTED.** No surface in this ledger carries a probe. ")
            lines.append("> This is a gap report, not a clean result. Say so in the first paragraph.")
            lines.append("")

        lines.append("| status | count | meaning |")
        lines.append("|---|---|---|")
        for status in STATUSES:
            lines.append(f"| {status} | {counts.get(status, 0)} | {_STATUS_NOTE[status]} |")
        lines.append("")

        groups = (
            (PROVEN, "Proven — reportable"),
            (KILLED, "Falsified — keep the reason, not the finding"),
            (CLEAN, "Tested clean"),
            (BLOCKED, "Blocked — needs something you did not have"),
            (NOT_TESTED, "Not tested — the honest remainder"),
            (OUT_OF_SCOPE, "Out of scope"),
        )
        for status, heading in groups:
            rows = [e for e in self.entries if e.status == status]
            if not rows:
                continue
            lines.append(f"## {heading} ({len(rows)})")
            lines.append("")
            for entry in sorted(rows, key=lambda e: e.surface):
                bits = [f"- `{entry.surface}`"]
                if entry.platform:
                    bits.append(f"[{entry.platform}]")
                if entry.reason:
                    bits.append(f"— {entry.reason}")
                if entry.evidence:
                    bits.append(f"(evidence: {entry.evidence})")
                lines.append(" ".join(bits))
            lines.append("")

        if self.gaps():
            lines.append("## Before you call this done")
            lines.append("")
            lines.append(
                f"{len(self.gaps())} surface(s) carry no verdict. Either probe them, or state in the "
                "report that they were not covered and why. An unstated gap becomes a reviewer's "
                "finding against you."
            )
            lines.append("")
        return "\n".join(lines).rstrip() + "\n"

    def render_json(self) -> str:
        return json.dumps(
            {
                "target": self.target,
                "program": self.program,
                "counts": self.counts(),
                "worked": self.worked(),
                "clean_result": self.is_clean_result(),
                "entries": [e.as_dict() for e in self.entries],
            },
            indent=2,
        )


# --------------------------------------------------------------- reconciliation
def reconcile(ledger: Ledger, packets: list[dict[str, Any]]) -> list[str]:
    """Cross-check packets against the ledger. Both directions must hold."""
    problems: list[str] = []
    proven = {e.surface for e in ledger.entries if e.status == PROVEN}
    confirmed_ids = set()
    for packet in packets:
        pid = str(packet.get("id", "?"))
        if str(packet.get("verdict", "")).upper() == "CONFIRMED":
            confirmed_ids.add(pid)
            if not proven:
                problems.append(
                    f"packet {pid} is CONFIRMED but the ledger has no PROVEN row — "
                    "coverage and packets disagree about what was found"
                )
    for surface in proven:
        if confirmed_ids and not any(surface in pid or surface == pid for pid in confirmed_ids):
            problems.append(
                f"ledger row {surface!r} is PROVEN but no CONFIRMED packet references it"
            )
    if packets and not confirmed_ids and any(e.status == PROVEN for e in ledger.entries):
        problems.append("ledger claims PROVEN but no packet is CONFIRMED")
    return problems
