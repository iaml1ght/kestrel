"""Mobile replay evidence: turn a probe case into a verdict.

Mirrors the desktop probe verdict contract for the Android track. A static signal says
"this looked exploitable"; this module answers the only question a report gate
should trust — *did it reproduce on the device, twice, with the same observation?*

Verdicts:

``CONFIRMED``
    The expected observation appeared in every replay.
``NEEDS_MORE_EVIDENCE``
    Flaky, partially observed, execution not authorised, or no device.
``REFUTED``
    The probe ran and produced no expected observation. Absence on a device is not
    proof of safety, so a refuted probe is recorded and never reported as a bug.

Execution fails closed: without ``KESTREL_MOBILE_EXECUTE=1`` (or an explicit
``authorized=True``) the runner only produces plans.
"""

from __future__ import annotations

import json
import re
import shlex
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from kestrel.env import flag
from kestrel.mobile.device import DeviceController

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

    from kestrel.mobile.intent_fuzz import ProbeCase


CONFIRMED = "CONFIRMED"
REFUTED = "REFUTED"
NEEDS_MORE_EVIDENCE = "NEEDS_MORE_EVIDENCE"

_LOGCAT_LINES = 400
_SETTLE_SECONDS = 1.5


@dataclass(frozen=True)
class ProbeOutcome:
    """Result of replaying one probe case."""

    case_id: str
    component: str
    verdict: str
    runs: int
    observed: tuple[str, ...] = ()
    missing: tuple[str, ...] = ()
    reason: str = ""
    evidence: tuple[str, ...] = field(default=())
    commands: tuple[str, ...] = ()

    @property
    def reportable(self) -> bool:
        return self.verdict == CONFIRMED

    def as_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "component": self.component,
            "verdict": self.verdict,
            "runs": self.runs,
            "observed": list(self.observed),
            "missing": list(self.missing),
            "reason": self.reason,
            "evidence": list(self.evidence),
            "commands": list(self.commands),
        }


def execution_authorised() -> bool:
    return flag("MOBILE_EXECUTE")


def parse_adb_command(command: str) -> list[str]:
    """Split a generated ``adb shell ...`` line into shell arguments."""
    tokens = shlex.split(command)
    if tokens and tokens[0] == "adb":
        tokens = tokens[1:]
    if tokens and tokens[0] == "shell":
        tokens = tokens[1:]
    return tokens


_RESUMED_PATTERNS = (
    re.compile(r"topResumedActivity=\s*ActivityRecord\{[^}]*?\s(\S+/\S+)(?=[\s}])"),
    re.compile(r"\bResumedActivity:\s*ActivityRecord\{[^}]*?\s(\S+/\S+)(?=[\s}])"),
    # Older Androids report the resumed activity this way, with either record type;
    # Android 16 has no `mResumedActivity` at all and uses the lines above.
    re.compile(r"mResumedActivity:\s*(?:ActivityRecord|ActivityInfo)\{[^}]*?\s(\S+/\S+)(?=[\s}])"),
)


def resumed_component(dump: str) -> str:
    """The component Android reports as *currently resumed*, or "".

    Substring-scanning the whole dump was wrong in both directions: ``dumpsys
    activity activities`` lists every record in the recent-tasks history, so a
    component that merely *exists* in history looked resumed (35 mentions of one
    activity on Android 16), and a component present in the baseline dump could
    never become "newly resumed". Only the resumed record answers the question.
    """
    for pattern in _RESUMED_PATTERNS:
        match = pattern.search(dump)
        if match:
            return match.group(1).strip()
    return ""


def _is_resumed_in(dump: str, package: str) -> bool:
    """Is any component of this package the resumed activity?"""
    current = resumed_component(dump)
    return bool(current) and current.partition("/")[0] == package


def _is_resumed(component: str, dump: str) -> bool:
    """Does this class belong to the resumed record? ``.Foo`` == ``pkg.Foo``."""
    current = resumed_component(dump)
    if not current:
        return False
    package, _, klass = current.partition("/")
    wanted_simple = component.rsplit(".", 1)[-1]
    current_simple = klass.rsplit(".", 1)[-1]
    if wanted_simple != current_simple:
        return False
    return component.startswith(package) or klass == component


# A provider read has four distinguishable outcomes, and collapsing them was a bug:
# "No result found" is a *successful* query against an empty table — proof the read
# was allowed — while a permission denial is the opposite. The old code treated both
# as "no rows", which reported an unguarded provider as safe.
_DENIAL_MARKERS = ("permission denial", "securityexception", "requires permission")
_URI_REJECTED_MARKERS = ("unknown uri", "illegalargumentexception", "unable to find", "<error:")
_EMPTY_MARKERS = ("no result found",)
_REFUSAL_MARKERS = (
    "permission denial",
    "securityexception",
    "does not exist",
    "unable to find",
    "error: activity not started",
    "error type 3",
    "error type 1",
    "not exported",
)
_ACTIVITY_LINE = re.compile(r"^\s*Activity:\s*(\S+)\s*$", re.MULTILINE)


def content_query_outcome(text: str) -> tuple[str, str]:
    """Classify a ``content query`` reply: ``rows``, ``empty``, ``denied``, ``rejected_uri``.

    ``content query`` prints one ``Row: N ...`` line per row, so anything else is not
    data. The three non-row outcomes mean different things and must not be merged:
    a denial says the provider is protected, an unknown URI says *our probe* was
    wrong, and "No result found" says the read was allowed and the table is empty.
    """
    stripped = text.strip()
    lines = stripped.splitlines() or ["empty output"]

    def _explaining_line(markers: tuple[str, ...]) -> str:
        """The line that names the failure — better evidence than the wrapper line."""
        for line in lines:
            if any(marker in line.lower() for marker in markers):
                return line.strip()[:200]
        return lines[0].strip()[:200]

    lowered = stripped.lower()
    if any(marker in lowered for marker in _DENIAL_MARKERS):
        return "denied", _explaining_line(_DENIAL_MARKERS)
    if any(marker in lowered for marker in _URI_REJECTED_MARKERS):
        return "rejected_uri", _explaining_line(_URI_REJECTED_MARKERS)
    rows = [line for line in stripped.splitlines() if line.strip().startswith("Row:")]
    if rows:
        return "rows", rows[0][:200]
    if any(marker in lowered for marker in _EMPTY_MARKERS):
        return "empty", _explaining_line(_EMPTY_MARKERS)
    return "empty", lines[0].strip()[:200]


def content_rows(text: str) -> tuple[bool, str]:
    """Did ``content query`` return at least one row? See ``content_query_outcome``."""
    outcome, detail = content_query_outcome(text)
    return outcome == "rows", detail


def launch_verdict(apk_output: str, target_component: str) -> tuple[str, str]:
    """Read ``am start``'s own answer: ``ok``, ``refused``, ``redirected`` or ``unknown``.

    ``am`` tells us whether the system accepted the intent, and which activity it
    actually put in front. Reading that is better evidence than watching dumpsys for
    side effects: a refusal is a fact about the export, and a redirect means the
    component did run but the app's own logic moved on — export proven, impact not.
    """
    lowered = apk_output.lower()
    for marker in _REFUSAL_MARKERS:
        if marker in lowered:
            return "refused", apk_output.strip().splitlines()[0][:200]
    match = _ACTIVITY_LINE.search(apk_output)
    if match:
        landed = match.group(1)
        if landed.rsplit(".", 1)[-1] == target_component.rsplit(".", 1)[-1]:
            return "ok", landed
        if "status: ok" in lowered:
            return "redirected", landed
    if "status: ok" in lowered:
        return "ok", target_component
    return "unknown", apk_output.strip()[:160]


_INCONCLUSIVE_OBSERVATIONS = {
    "activity_redirected",
    "provider_answered_empty",
    "probe_rejected_uri",
}
_INCONCLUSIVE_REASONS = {
    "activity_redirected": (
        "the component started but the app redirected away from it, so the export is proven "
        "and the impact is not: reach the required app state and replay"
    ),
    "provider_answered_empty": (
        "the provider answered without a permission check but returned no rows, so the read is "
        "proven and the data is not: seed the table (or probe a populated URI) and replay; only "
        "a refusal would make this safe"
    ),
    "probe_rejected_uri": (
        "the provider rejected our URI as unknown, so the probe was wrong rather than the "
        "provider being safe: derive the registered paths and replay"
    ),
}


def decide_verdict(per_run: Sequence[set[str]], expected: set[str]) -> tuple[str, str]:
    """Turn per-replay observations into one verdict and the sentence that explains it.

    The rules, in order: a repeated expected observation confirms; a refusal from the
    system refutes; a provider denial refutes; anything that proves the request was
    accepted without exercising the impact is inconclusive; a witness that appeared
    only in some replays is flaky; everything else is a refutation.
    """
    hits = [run & expected for run in per_run]
    # The witness must be the *same* signal in every replay. Taking "any signal in
    # each run" let run 1 resume and run 2 crash count as one reproduced
    # observation, which is exactly the flakiness a report must not hide.
    witness = set.intersection(*hits)
    union = set().union(*per_run)
    if expected and witness:
        return CONFIRMED, f"reproduced in every replay: {', '.join(sorted(witness))}"
    if "start_refused" in union:
        return REFUTED, "the system refused the launch: the component is not reachable as claimed"
    if "provider_denied" in union:
        return REFUTED, "the provider refused the read: a permission check is enforced"
    confirmed_across = set.intersection(*per_run)
    for observation in _INCONCLUSIVE_OBSERVATIONS:
        if observation in confirmed_across:
            return NEEDS_MORE_EVIDENCE, _INCONCLUSIVE_REASONS[observation]
    if any(hits):
        return (
            NEEDS_MORE_EVIDENCE,
            "observation was flaky across replays; not enough for a report",
        )
    return REFUTED, "probe ran but produced none of the expected observations"


_RESET_ATTEMPTS = 3
_RESET_SETTLE_SECONDS = 1.0


def reset_commands(package: str) -> tuple[str, ...]:
    """The commands that put the target back into a known pre-state."""
    return (f"adb shell am force-stop {package}",)


class MobileEvidenceRunner:
    """Replay probe cases on a governed device and record verdicts."""

    def __init__(
        self,
        controller: DeviceController | None = None,
        state_dir: str | Path | None = None,
        *,
        allow_writes: bool | None = None,
    ) -> None:
        self.controller = controller or DeviceController()
        self.state_dir = Path(state_dir) if state_dir else None
        # Writing into the target app is a mutation, so it is off unless the operator
        # says otherwise: KESTREL_MOBILE_ALLOW_WRITES=1, or allow_writes=True.
        self.allow_writes = flag("MOBILE_ALLOW_WRITES") if allow_writes is None else allow_writes
        self._state: dict[str, dict[str, Any]] = self._load_state()

    # ------------------------------------------------------------------ state
    def _state_path(self) -> Path | None:
        if self.state_dir is None:
            return None
        return self.state_dir / "mobile_verify_state.json"

    def _load_state(self) -> dict[str, dict[str, Any]]:
        path = self._state_path()
        if path is None or not path.is_file():
            return {}
        try:
            data = json.loads(path.read_text("utf-8"))
        except (OSError, json.JSONDecodeError):
            # Fail closed: an unreadable ledger must not look like "nothing ran".
            return {}
        return data if isinstance(data, dict) else {}

    def _save_state(self) -> None:
        path = self._state_path()
        if path is None:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._state, indent=2, sort_keys=True), encoding="utf-8")
        tmp.replace(path)

    def verdict_for(self, case_id: str) -> str | None:
        record = self._state.get(case_id)
        return record.get("verdict") if record else None

    # ---------------------------------------------------------------- planning
    def plan(self, case: ProbeCase) -> ProbeOutcome:
        return ProbeOutcome(
            case_id=case.case_id,
            component=case.component,
            verdict=NEEDS_MORE_EVIDENCE,
            runs=0,
            reason=(
                "execution not authorised: set KESTREL_MOBILE_EXECUTE=1 and attach the target "
                "device before replaying this case"
            ),
            evidence=(case.rationale,) if case.rationale else (),
            commands=case.adb_commands,
        )

    def _remember(self, outcome: ProbeOutcome, *, overwrite: bool = True) -> None:
        """Persist a verdict, never downgrading an existing CONFIRMED record."""
        existing = self._state.get(outcome.case_id)
        if existing and existing.get("verdict") == CONFIRMED and not overwrite:
            return
        if existing and existing.get("verdict") == CONFIRMED and outcome.verdict != CONFIRMED:
            return
        self._state[outcome.case_id] = outcome.as_dict()
        self._save_state()

    # ---------------------------------------------------------------- executing
    def _capture(self, serial: str, command: list[str], timeout: float) -> str:
        try:
            code, out, err = self.controller.shell(serial, *command, timeout=timeout)
        except (ValueError, OSError) as exc:
            return f"<error: {exc}>"
        return (
            "\n".join(part for part in (out, err) if part)
            if code == 0
            else f"<exit {code}> {out} {err}"
        )

    def _reset_target(self, serial: str, package: str) -> str | None:
        """Force-stop the target so the probe starts from a known pre-state.

        Returns ``None`` when the target is no longer resumed, or the reason it
        could not be reset. Without this, a case whose component happens to be in
        the foreground is unreadable: it was already "resumed" before the probe
        acted, so the observation proves nothing — and calling that ``REFUTED``
        deletes a real bug from the report.
        """
        self._capture(serial, ["am", "force-stop", package], 15.0)
        for _ in range(_RESET_ATTEMPTS):
            time.sleep(_RESET_SETTLE_SECONDS)
            dump = self._capture(serial, ["dumpsys", "activity", "activities"], 20.0)
            if not _is_resumed_in(dump, package):
                return None
        current = resumed_component(dump) or "an unknown activity"
        return (
            f"could not reach a clean pre-state: {package} is still in front "
            f"({current}) after {_RESET_ATTEMPTS} force-stop attempts"
        )

    def _snapshot_baseline(self, serial: str) -> str:
        self._capture(serial, ["logcat", "-c"], 10.0)
        return self._capture(serial, ["dumpsys", "activity", "activities"], 20.0)

    def _observe(
        self,
        serial: str,
        case: ProbeCase,
        stdout: str,
        baseline: str,
    ) -> tuple[set[str], tuple[str, ...]]:
        observed: set[str] = set()
        evidence: list[str] = []
        dumpsys = self._capture(serial, ["dumpsys", "activity", "activities"], 20.0)
        logcat = self._capture(serial, ["logcat", "-d", "-t", str(_LOGCAT_LINES)], 20.0)

        simple_name = case.component.rsplit(".", 1)[-1]
        if _is_resumed(case.component, dumpsys) and not _is_resumed(case.component, baseline):
            observed.add("activity_resumed")
            evidence.append(f"dumpsys shows {simple_name} as the resumed activity")
        if "FATAL EXCEPTION" in logcat and (case.package in logcat or simple_name in logcat):
            observed.add("logcat_fatal")
            evidence.append("logcat contains FATAL EXCEPTION for the target package")
        if simple_name and simple_name in logcat and "logcat_fatal" not in observed:
            for label in ("logcat_component_start", "logcat_receiver"):
                if label in case.expected_signals:
                    observed.add(label)
                    evidence.append(f"logcat mentions {simple_name}")
                    break
        if "content_rows" in case.expected_signals:
            outcome, detail = content_query_outcome(stdout)
            label = {
                "rows": "content_rows",
                "empty": "provider_answered_empty",
                "denied": "provider_denied",
                "rejected_uri": "probe_rejected_uri",
            }[outcome]
            observed.add(label)
            evidence.append(
                {
                    "content_rows": f"provider returned rows: {detail}",
                    "provider_answered_empty": (
                        f"provider answered with no rows, so the read was allowed: {detail}"
                    ),
                    "provider_denied": f"provider refused the read: {detail}",
                    "probe_rejected_uri": f"the provider rejected our URI: {detail}",
                }[label]
            )
        if case.component_kind in ("activity", "activity-alias"):
            state, detail = launch_verdict(stdout, case.component)
            if state == "refused":
                observed.add("start_refused")
                evidence.append(f"the launch was refused: {detail}")
            elif state == "redirected":
                observed.add("activity_redirected")
                evidence.append(f"component started, app redirected to {detail}")
        if "http_request" in case.expected_signals and "attacker.example" in logcat:
            observed.add("http_request")
            evidence.append("target app made a request to the probe URL")
        return observed, tuple(evidence)

    def _seed_and_reobserve(
        self, serial: str, case: ProbeCase, timeout: float
    ) -> tuple[list[str], set[str]]:
        """Create one row, then read it back: an empty table is not evidence.

        Returns the evidence lines and the observations from the read-back. Writes
        happen only when the operator authorised them; the row is harmless test data
        and is named so it can be recognised later.
        """
        lines = [
            f"seeding the provider to test the read: {command}" for command in case.seed_commands
        ]
        for command in case.seed_commands:
            args = parse_adb_command(command)
            if not args:
                continue
            output = self._capture(serial, args, timeout)
            if output.strip():
                lines.append(f"insert said: {output.strip()[:160]}")
        time.sleep(_SETTLE_SECONDS)
        stdout_parts: list[str] = []
        for command in case.adb_commands:
            args = parse_adb_command(command)
            if not args:
                continue
            stdout_parts.append(self._capture(serial, args, timeout))
        observed, read_evidence = self._observe(serial, case, "\n".join(stdout_parts), "")
        return lines + list(read_evidence), observed

    def run_case(
        self,
        serial: str,
        case: ProbeCase,
        *,
        repeats: int = 2,
        authorized: bool | None = None,
        timeout: float = 25.0,
    ) -> ProbeOutcome:
        allowed = execution_authorised() if authorized is None else authorized
        if not allowed:
            return ProbeOutcome(
                case_id=case.case_id,
                component=case.component,
                verdict=NEEDS_MORE_EVIDENCE,
                runs=0,
                reason=(
                    "execution not authorised: set KESTREL_MOBILE_EXECUTE=1 or attach an "
                    "authorised device session"
                ),
                commands=case.adb_commands,
            )

        reset_problem = self._reset_target(serial, case.package)
        if reset_problem:
            outcome = ProbeOutcome(
                case_id=case.case_id,
                component=case.component,
                verdict=NEEDS_MORE_EVIDENCE,
                runs=0,
                reason=reset_problem,
                evidence=(case.rationale,) if case.rationale else (),
                commands=(*reset_commands(case.package), *case.adb_commands),
            )
            self._remember(outcome, overwrite=False)
            return outcome

        baseline = self._snapshot_baseline(serial)
        per_run: list[set[str]] = []
        evidence: list[str] = []
        outputs: list[str] = []
        for _ in range(max(1, repeats)):
            stdout_parts: list[str] = []
            for command in case.adb_commands:
                args = parse_adb_command(command)
                if not args:
                    continue
                stdout_parts.append(self._capture(serial, args, timeout))
            stdout = "\n".join(stdout_parts)
            outputs.append(stdout)
            time.sleep(_SETTLE_SECONDS)
            observed, run_evidence = self._observe(serial, case, stdout, baseline)
            per_run.append(observed)
            evidence.extend(run_evidence)

        seed_evidence: list[str] = []
        if (
            case.seed_commands
            and self.allow_writes
            and not any(run & set(case.expected_signals) for run in per_run)
        ):
            seed_evidence, seeded = self._seed_and_reobserve(serial, case, timeout)
            if seeded:
                per_run.append(seeded)
                evidence.extend(seed_evidence)

        verdict, reason = (
            decide_verdict(per_run, set(case.expected_signals))
            if per_run
            else (NEEDS_MORE_EVIDENCE, "no replay ran, so nothing was observed")
        )

        observed_union = sorted(set().union(*per_run)) if per_run else []
        outcome = ProbeOutcome(
            case_id=case.case_id,
            component=case.component,
            verdict=verdict,
            runs=len(per_run),
            observed=tuple(observed_union),
            missing=tuple(sorted(set(case.expected_signals) - set(observed_union))),
            reason=(
                f"{reason} (the probe wrote one test row to make the read observable)"
                if seed_evidence
                else reason
            ),
            evidence=tuple(dict.fromkeys(evidence)),
            commands=case.adb_commands,
        )
        self._state[case.case_id] = outcome.as_dict()
        self._save_state()
        return outcome

    def run_cases(
        self,
        serial: str,
        cases: Iterable[ProbeCase],
        *,
        repeats: int = 2,
        authorized: bool | None = None,
    ) -> tuple[ProbeOutcome, ...]:
        outcomes: list[ProbeOutcome] = []
        for case in cases:
            if authorized is False or (authorized is None and not execution_authorised()):
                planned = self.plan(case)
                self._remember(planned, overwrite=False)
                outcomes.append(planned)
                continue
            outcomes.append(self.run_case(serial, case, repeats=repeats, authorized=True))
        return tuple(outcomes)


def summarise(outcomes: Iterable[ProbeOutcome]) -> dict[str, Any]:
    """Counts per verdict, for reports and coverage entries."""
    counts: dict[str, int] = {}
    confirmed: list[dict[str, Any]] = []
    for outcome in outcomes:
        counts[outcome.verdict] = counts.get(outcome.verdict, 0) + 1
        if outcome.reportable:
            confirmed.append(outcome.as_dict())
    return {"total": sum(counts.values()), "by_verdict": counts, "reportable": confirmed}
