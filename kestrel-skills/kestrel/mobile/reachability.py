"""Reachability signals for exported Android components (D1/D2 prerequisite).

An exported component is a *precondition*, not a bug. The reportable question is
whether attacker-controlled input that crosses that boundary reaches a native
sink: a WebView load, an ``Intent`` re-dispatch, a file read/write, or a process
spawn. That answer lives in the app's own code, so this module decompiles the
APK with ``jadx`` and pattern-matches inside the component class only.

Two deliberate constraints keep the output usable:

* **No decompiler, no claim.** Without ``jadx`` the result is
  ``available=False`` with a reason. A DEX-wide string match cannot be attributed
  to a class, and un-attributed signals are exactly what produces N/A reports.
* **Pattern match is labeled as such.** Every signal carries
  ``confidence="pattern-match"`` and the matching lines, so a reviewer (or
  :mod:`kestrel.mobile.evidence`) knows it still needs a dynamic replay before it
  can become a finding.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from kestrel.env import value

if TYPE_CHECKING:
    from collections.abc import Iterable

    from kestrel.mobile.apk_static import ApkStaticReport, Component


_DECOMPILER_TIMEOUT = 300
# jadx's launcher sets -XX:MaxRAMPercentage=70.0, so on a 11 GB laptop a single
# decompile claims ~7.7 GB and takes the desktop app down with it. The heap is
# capped here instead, and the thread count is bounded so the rest of the machine
# stays usable. Raise it with KESTREL_DECOMPILER_HEAP when a huge APK needs the room.
_DECOMPILER_HEAP = value("DECOMPILER_HEAP", "1600m")
_DECOMPILER_THREADS = value("DECOMPILER_THREADS", "2")
_MAX_FILE_BYTES = 2_000_000


@dataclass(frozen=True)
class SinkRule:
    """One source-to-sink pattern evaluated inside a single component class."""

    sink: str
    severity: str
    cwe: str
    title: str
    sources: tuple[str, ...]
    sinks: tuple[str, ...]
    detail: str


# ``sources`` are the externally-controlled extractors; ``sinks`` the dangerous
# operation. Both must appear in the same class for a signal to be emitted.
_SINK_RULES: tuple[SinkRule, ...] = (
    SinkRule(
        sink="webview_load_from_external_input",
        severity="high",
        cwe="CWE-749",
        title="WebView loads attacker-controlled content",
        sources=(r"getStringExtra\s*\(", r"getData(?:String)?\s*\(", r"getExtras\s*\("),
        sinks=(r"\.loadUrl\s*\(", r"\.loadData(?:WithBaseUrl)?\s*\("),
        detail=(
            "The component reads an Intent extra or data URI and hands it to a WebView. A "
            "javascript: or attacker-hosted URL here executes in the app's WebView context."
        ),
    ),
    SinkRule(
        sink="intent_redirection",
        severity="critical",
        cwe="CWE-926",
        title="Intent redirection (nested Intent re-dispatched)",
        sources=(r"getParcelableExtra\s*\(", r"getParcelableArrayListExtra\s*\("),
        sinks=(r"startActivity(?:IfNecessary)?\s*\(", r"startService\s*\(", r"sendBroadcast\s*\("),
        detail=(
            "A Parcelable Intent taken from the caller is forwarded to startActivity/startService. "
            "This bypasses component-level protection on every non-exported target in the app."
        ),
    ),
    SinkRule(
        sink="file_path_from_external_input",
        severity="high",
        cwe="CWE-22",
        title="Filesystem path taken from external input",
        sources=(r"getStringExtra\s*\(", r"getData(?:String)?\s*\("),
        sinks=(
            r"new\s+File\s*\(",
            r"FileInputStream\s*\(",
            r"openFileInput\s*\(",
            r"openFileOutput\s*\(",
            r"getExternalFilesDir\s*\(",
        ),
        detail=(
            "External input reaches a file API. With a traversal sequence this reads or writes "
            "outside the intended directory."
        ),
    ),
    SinkRule(
        sink="command_execution_from_external_input",
        severity="critical",
        cwe="CWE-78",
        title="External input reaches a process spawn",
        sources=(r"getStringExtra\s*\(", r"getData(?:String)?\s*\(", r"getExtras\s*\("),
        sinks=(
            r"Runtime\.getRuntime\(\)\.exec\s*\(",
            r"ProcessBuilder\s*\(",
            r"Runtime\.exec\s*\(",
        ),
        detail="An Intent value is concatenated into a shell command.",
    ),
    SinkRule(
        sink="raw_sql_from_external_input",
        severity="high",
        cwe="CWE-89",
        title="External input concatenated into a SQL query",
        sources=(r"getStringExtra\s*\(", r"getData(?:String)?\s*\("),
        sinks=(r"rawQuery\s*\(", r"execSQL\s*\("),
        detail=(
            "A query built by concatenation with caller input is injectable inside the app's own "
            "database."
        ),
    ),
    SinkRule(
        sink="weak_crypto",
        severity="medium",
        cwe="CWE-327",
        title="Weak cipher or ECB mode in the component",
        sources=(r"getStringExtra\s*\(", r"getParcelableExtra\s*\(", r"getIntent\s*\("),
        sinks=(
            r'Cipher\.getInstance\s*\(\s*"[^"]*(?:/ECB|DES|RC4|RC2)',
            r"SecretKeySpec\s*\(",
        ),
        detail="A component that handles data with ECB/DES/RC4 provides no real confidentiality.",
    ),
)


@dataclass(frozen=True)
class ReachabilitySignal:
    """A source-to-sink match inside one exported component."""

    component: str
    component_kind: str
    sink: str
    severity: str
    cwe: str
    title: str
    detail: str
    confidence: str
    source_file: str | None
    evidence: tuple[str, ...] = ()
    matched_sources: tuple[str, ...] = ()
    matched_sinks: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "component": self.component,
            "component_kind": self.component_kind,
            "sink": self.sink,
            "severity": self.severity,
            "cwe": self.cwe,
            "title": self.title,
            "detail": self.detail,
            "confidence": self.confidence,
            "source_file": self.source_file,
            "evidence": list(self.evidence),
            "matched_sources": list(self.matched_sources),
            "matched_sinks": list(self.matched_sinks),
        }


@dataclass(frozen=True)
class ReachabilityResult:
    """Outcome of a decompile-and-match pass."""

    available: bool
    decompiler: str | None
    reason: str
    signals: tuple[ReachabilitySignal, ...] = ()
    analysed_components: tuple[str, ...] = ()
    unresolved_components: tuple[str, ...] = ()
    workdir: str | None = None
    notes: tuple[str, ...] = field(default=())

    def as_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "decompiler": self.decompiler,
            "reason": self.reason,
            "analysed_components": list(self.analysed_components),
            "unresolved_components": list(self.unresolved_components),
            "signals": [s.as_dict() for s in self.signals],
            "notes": list(self.notes),
        }

    def as_findings_input(self) -> list[dict[str, Any]]:
        """Signals shaped for the report gate, still marked unconfirmed."""
        return [s.as_dict() for s in self.signals]


def find_decompiler() -> str | None:
    """Return the configured or on-PATH decompiler binary, if any."""
    override = value("DECOMPILER").strip()
    if override:
        return override if shutil.which(override) or Path(override).is_file() else None
    return shutil.which("jadx")


def _class_candidates(component: Component, package_name: str) -> list[str]:
    names: list[str] = []
    raw = component.target_activity if component.kind == "activity-alias" else component.name
    raw = raw or component.name
    if raw.startswith("."):
        names.append(package_name + raw)
    elif "." not in raw:
        names.append(f"{package_name}.{raw}")
    else:
        names.append(raw)
    return names


def _java_file_for(class_name: str, root: Path) -> Path | None:
    relative = class_name.replace(".", "/")
    for suffix in (".java", ".kt"):
        candidate = root / f"{relative}{suffix}"
        if candidate.is_file():
            return candidate
    # Nested or obfuscated layouts: fall back to a name search.
    leaf = relative.rsplit("/", 1)[-1]
    for candidate in root.rglob(f"{leaf}.java"):
        return candidate
    for candidate in root.rglob(f"{leaf}.kt"):
        return candidate
    return None


def _read_text(path: Path) -> str:
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return ""
        return path.read_text("utf-8", "replace")
    except OSError:
        return ""


def _line_evidence(text: str, patterns: Iterable[str], limit: int = 3) -> tuple[str, ...]:
    compiled = [re.compile(p) for p in patterns]
    hits: list[str] = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "*", "/*")):
            continue
        if any(p.search(stripped) for p in compiled):
            hits.append(f"L{number}: {stripped[:200]}")
            if len(hits) >= limit:
                break
    return tuple(hits)


def _match_component(text: str, component: Component) -> list[ReachabilitySignal]:
    signals: list[ReachabilitySignal] = []
    for rule in _SINK_RULES:
        source_hits = _line_evidence(text, rule.sources)
        sink_hits = _line_evidence(text, rule.sinks)
        if not source_hits or not sink_hits:
            continue
        source_matches = tuple(p for p in rule.sources if re.search(p, text))
        sink_matches = tuple(p for p in rule.sinks if re.search(p, text))
        signals.append(
            ReachabilitySignal(
                component=component.name,
                component_kind=component.kind,
                sink=rule.sink,
                severity=rule.severity,
                cwe=rule.cwe,
                title=rule.title,
                detail=rule.detail,
                confidence="pattern-match",
                source_file=None,
                evidence=source_hits + sink_hits,
                matched_sources=source_matches,
                matched_sinks=sink_matches,
            )
        )
    return signals


def decompiler_env(heap: str | None = None) -> dict[str, str]:
    """Environment that keeps the decompiler from eating the machine.

    ``JADX_OPTS`` is appended after the launcher's defaults, so ``-Xmx`` there wins
    over ``-XX:MaxRAMPercentage=70.0``. This is a real hazard, not a precaution: an
    unbounded decompile on an 11 GB machine peaked near 10 GB and closed the editor
    that was running next to it.
    """
    env = dict(os.environ)
    env["JADX_OPTS"] = f"-Xmx{heap or _DECOMPILER_HEAP} -XX:+UseSerialGC"
    return env


def decompiler_command(
    decompiler: str, out_dir: Path, apk_path: Path, *, threads: str | None = None
) -> list[str]:
    """The exact argv used for a decompile run, capped in threads and output."""
    return [
        decompiler,
        "-d",
        str(out_dir),
        "--no-res",
        "--show-bad-code",
        "--threads-count",
        threads or _DECOMPILER_THREADS,
        str(apk_path),
    ]


def _decompile(apk_path: Path, decompiler: str) -> tuple[Path | None, str | None]:
    out_dir = Path(tempfile.mkdtemp(prefix="stryx-jadx-"))
    command = decompiler_command(decompiler, out_dir, apk_path)
    try:
        proc = subprocess.run(  # noqa: S603 - fixed argv, operator-supplied binary
            command,
            capture_output=True,
            text=True,
            timeout=_DECOMPILER_TIMEOUT,
            check=False,
            env=decompiler_env(),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"decompiler failed: {exc}"
    if not out_dir.exists() or not any(out_dir.rglob("*.java")):
        detail = (proc.stderr or proc.stdout or "").strip()[-400:]
        return None, f"decompiler produced no sources ({detail or 'empty output'})"
    return out_dir, None


def decompile_apk(
    apk_path: str | Path, decompiler: str | None = None
) -> tuple[Path | None, str | None, str | None]:
    """Decompile an APK into a temporary source tree.

    Returns ``(workdir, decompiler_binary, error)``; the caller owns cleanup.
    """
    binary = decompiler or find_decompiler()
    if not binary:
        return (
            None,
            None,
            ("no decompiler available: install jadx in the sandbox or set KESTREL_DECOMPILER"),
        )
    workdir, error = _decompile(Path(apk_path), binary)
    return workdir, binary, error


def _attribute(signal: ReachabilitySignal, source_file: str) -> ReachabilitySignal:
    """Attach the decompiled file a matched signal came from."""
    return ReachabilitySignal(
        component=signal.component,
        component_kind=signal.component_kind,
        sink=signal.sink,
        severity=signal.severity,
        cwe=signal.cwe,
        title=signal.title,
        detail=signal.detail,
        confidence=signal.confidence,
        source_file=source_file,
        evidence=signal.evidence,
        matched_sources=signal.matched_sources,
        matched_sinks=signal.matched_sinks,
    )


def analyze_reachability(
    apk_path: str | Path,
    report: ApkStaticReport,
    *,
    decompiler: str | None = None,
    keep_workdir: bool = False,
) -> ReachabilityResult:
    """Decompile ``apk_path`` and match source-to-sink patterns per component."""
    path = Path(apk_path)
    exported = [
        c
        for c in report.components
        if c.exported and c.kind in ("activity", "activity-alias", "service", "receiver")
    ]
    if not exported:
        return ReachabilityResult(
            available=False,
            decompiler=None,
            reason="no exported activity/service/receiver in this APK",
        )

    binary = decompiler or find_decompiler()
    if not binary:
        return ReachabilityResult(
            available=False,
            decompiler=None,
            reason=(
                "no decompiler available: install jadx in the sandbox or set KESTREL_DECOMPILER. "
                "Signals are withheld rather than guessed from DEX strings."
            ),
        )

    workdir, error = _decompile(path, binary)
    if workdir is None:
        return ReachabilityResult(
            available=False,
            decompiler=binary,
            reason=error or "decompilation failed",
        )

    signals: list[ReachabilitySignal] = []
    analysed: list[str] = []
    unresolved: list[str] = []
    notes: list[str] = []
    for component in exported:
        source_file = None
        for class_name in _class_candidates(component, report.package_name):
            source_file = _java_file_for(class_name, workdir)
            if source_file:
                break
        if source_file is None:
            unresolved.append(component.name)
            continue
        analysed.append(component.name)
        text = _read_text(source_file)
        if not text:
            unresolved.append(component.name)
            continue
        relative = str(source_file.relative_to(workdir))
        signals.extend(_attribute(signal, relative) for signal in _match_component(text, component))

    if unresolved:
        notes.append(
            f"{len(unresolved)} exported component(s) had no decompiled source (library-provided "
            "or obfuscated); they stay unproven rather than reported."
        )
    signals.sort(key=lambda s: s.component)
    return ReachabilityResult(
        available=True,
        decompiler=binary,
        reason="decompiled and matched",
        signals=tuple(signals),
        analysed_components=tuple(analysed),
        unresolved_components=tuple(unresolved),
        workdir=str(workdir) if keep_workdir else None,
        notes=tuple(notes),
    )
