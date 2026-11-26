"""Electron application analysis: trust boundaries, findings, and chain surfaces.

The desktop counterpart of :mod:`kestrel.mobile.apk_static`. It reads a packaged
``app.asar`` or an unpacked ``resources/app`` tree and answers three questions:

1. Which trust boundaries exist (renderer → preload → IPC → main → OS)?
2. Which are configured so attacker input becomes a native capability?
3. What does the app hold that is worth taking?

The single most important step is **file role classification**. ``shell.openExternal``
appearing in a bundled renderer asset is a string from a preload bridge, not a
main-process call; scanning both the same way produces dozens of findings that a
triager correctly rejects. Every finding therefore names the file, the line, and
whether the runtime still has to prove reachability.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from kestrel.chains import Surface
from kestrel.desktop.asar import AsarArchive, AsarError, find_app_asar

if TYPE_CHECKING:
    from collections.abc import Iterator


_JS_SUFFIXES = (".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx")
_SKIP_PREFIXES = ("node_modules/", ".git/")
_MAX_FILE_BYTES = 1_500_000
_MAX_FILES = 800
_RULE_LIMIT = 3

_PRELOAD_RE = re.compile(r"""preload\s*:\s*[`'"]([^`'"]+)[`'"]""")
_IPC_RE = re.compile(r"ipcMain\.(handle|on|once)\(\s*[`'\"]([^`'\"]+)[`'\"]")
_BRIDGE_RE = re.compile(r"exposeInMainWorld\(\s*[`'\"]([^`'\"]+)[`'\"]")

_RENDERER_PATH_MARKERS = (
    "dist/client/",
    "dist/renderer/",
    "/renderer/",
    "src/renderer/",
    "static/js/",
    "assets/",
)

_ASSET_HINTS: tuple[tuple[str, str], ...] = (
    ("wallet", "wallet_seed"),
    ("seed", "wallet_seed"),
    ("keychain", "signing_secret"),
    ("signing", "signing_secret"),
    ("password", "credential"),
    ("vault", "credential"),
    ("credential", "credential"),
    ("token", "session_token"),
    ("auth", "session_token"),
    ("session", "session_token"),
    ("bank", "payment"),
    ("payment", "payment"),
    ("trading", "payment"),
    ("vpn", "credential"),
    ("mail", "private_user_data"),
    ("chat", "private_user_data"),
    ("discord", "private_user_data"),
    ("slack", "private_user_data"),
    ("backup", "private_user_data"),
)


@dataclass(frozen=True)
class DesktopFinding:
    """One configuration fact, with its evidence and the probe that settles it."""

    rule_id: str
    severity: str
    title: str
    detail: str
    file: str | None = None
    line: int | None = None
    evidence: tuple[str, ...] = ()
    cwe: str | None = None
    requires_runtime_proof: bool = False
    probe: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "file": self.file,
            "line": self.line,
            "evidence": list(self.evidence),
            "cwe": self.cwe,
            "requires_runtime_proof": self.requires_runtime_proof,
            "probe": self.probe,
        }


@dataclass(frozen=True)
class DesktopReport:
    """Everything a static pass over an Electron app can state."""

    target: str
    app_name: str
    app_version: str
    electron_version: str | None
    files_scanned: int
    source_kind: str
    findings: tuple[DesktopFinding, ...] = ()
    surfaces: tuple[Surface, ...] = ()
    notes: tuple[str, ...] = field(default=())

    def as_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "app_name": self.app_name,
            "app_version": self.app_version,
            "electron_version": self.electron_version,
            "source_kind": self.source_kind,
            "files_scanned": self.files_scanned,
            "counts_by_severity": counts_by_severity(self.findings),
            "findings": [f.as_dict() for f in self.findings],
            "surfaces": [s.as_dict() for s in self.surfaces],
            "notes": list(self.notes),
        }


def counts_by_severity(findings: tuple[DesktopFinding, ...]) -> dict[str, int]:
    out: dict[str, int] = {}
    for finding in findings:
        out[finding.severity] = out.get(finding.severity, 0) + 1
    return out


# --------------------------------------------------------------------- sources
class _Source:
    """Uniform read access over an asar archive or an unpacked directory."""

    kind = "unknown"

    def names(self) -> list[str]:
        raise NotImplementedError

    def read(self, name: str) -> str:
        raise NotImplementedError

    def has(self, name: str) -> bool:
        raise NotImplementedError


class _AsarSource(_Source):
    kind = "asar"

    def __init__(self, archive: AsarArchive) -> None:
        self.archive = archive

    def names(self) -> list[str]:
        return self.archive.names()

    def read(self, name: str) -> str:
        return self.archive.text(name, max_bytes=_MAX_FILE_BYTES)

    def has(self, name: str) -> bool:
        return self.archive.has(name)


class _DirSource(_Source):
    kind = "directory"

    def __init__(self, root: Path) -> None:
        self.root = root

    def names(self) -> list[str]:
        return [str(p.relative_to(self.root)) for p in sorted(self.root.rglob("*")) if p.is_file()]

    def read(self, name: str) -> str:
        path = self.root / name
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                return ""
            return path.read_text("utf-8", "replace")
        except OSError:
            return ""

    def has(self, name: str) -> bool:
        return (self.root / name).is_file()


def _open_source(target: str | Path) -> tuple[_Source | None, str | None]:
    path = Path(target)
    archive_path = find_app_asar(path)
    if archive_path is not None:
        try:
            return _AsarSource(AsarArchive(archive_path)), None
        except AsarError as exc:
            return None, f"asar unreadable: {exc}"
    if path.is_dir():
        if (path / "package.json").is_file():
            return _DirSource(path), None
        nested = path / "resources" / "app"
        if (nested / "package.json").is_file():
            return _DirSource(nested), None
        return None, "no app.asar and no package.json in the given directory"
    return None, f"not an Electron bundle: {target}"


# ------------------------------------------------------------------- scanning
def _lines(text: str) -> Iterator[tuple[int, str]]:
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped and not stripped.startswith(("//", "*", "/*")):
            yield number, stripped


def _hits(text: str, pattern: str | re.Pattern[str], limit: int = 3) -> list[tuple[int, str]]:
    compiled = re.compile(pattern) if isinstance(pattern, str) else pattern
    found = [(n, line[:170]) for n, line in _lines(text) if compiled.search(line)]
    return found[:limit]


def _classify(name: str, text: str, main_entry: str | None, preload_names: set[str]) -> str:
    """Label a file as main, preload, or renderer — the step that prevents noise."""
    lowered = name.lower()
    role = "unknown"
    if main_entry and lowered.endswith(main_entry.lower()):
        role = "main"
    elif "preload" in lowered or any(lowered.endswith(p.lower()) for p in preload_names):
        role = "preload"
    elif any(marker in lowered for marker in _RENDERER_PATH_MARKERS):
        role = "renderer"
    elif any(marker in text for marker in ("app.whenReady", "new BrowserWindow", "ipcMain.")):
        role = "main"
    elif any(marker in text for marker in ("document.", "createRoot(", "ReactDOM")):
        role = "renderer"
    return role


def _asset_for(app_name: str, description: str, file_names: list[str]) -> str:
    haystack = " ".join([app_name, description, " ".join(file_names)]).lower()
    for hint, asset in _ASSET_HINTS:
        if hint in haystack:
            return asset
    return "unknown"


def _cap(findings: list[DesktopFinding], rule_id: str) -> bool:
    return sum(1 for f in findings if f.rule_id == rule_id) < _RULE_LIMIT


@dataclass(frozen=True)
class _WindowFacts:
    """What the windows in one file say about isolation.

    ``contextBridge`` only runs when context isolation is on, so a preload that
    exposes a bridge is *dead code* in an app whose only window sets
    ``contextIsolation: false``. That fact lives in a different file from the
    preload, which is why it has to be collected during the scan and applied after.
    """

    count: int = 0
    isolation_off: int = 0
    isolation_on: int = 0
    preload: str | None = None


def _scan_windows(name: str, text: str, findings: list[DesktopFinding]) -> _WindowFacts:
    """Read BrowserWindow webPreferences flags."""
    blocks = [
        text[match.start() : match.start() + 2500]
        for match in re.finditer(r"new\s+BrowserWindow\s*\(", text)
    ]
    if not blocks:
        return _WindowFacts()
    joined = "\n".join(blocks)
    flags = (
        (
            "nodeIntegration: true",
            r"nodeIntegration\s*:\s*true",
            "critical",
            "node_integration_enabled",
            "Renderer has Node.js access (require/process/fs).",
            "CWE-749",
        ),
        (
            "contextIsolation: false",
            r"contextIsolation\s*:\s*false",
            "high",
            "context_isolation_disabled",
            "Preload shares a JavaScript world with page content.",
            "CWE-693",
        ),
        (
            "webSecurity: false",
            r"webSecurity\s*:\s*false",
            "high",
            "web_security_disabled",
            "Same-origin policy is disabled for this window.",
            "CWE-346",
        ),
        (
            "sandbox: false",
            r"sandbox\s*:\s*false",
            "medium",
            "renderer_sandbox_disabled",
            "Renderer process is not sandboxed.",
            "CWE-693",
        ),
        (
            "allowRunningInsecureContent: true",
            r"allowRunningInsecureContent\s*:\s*true",
            "medium",
            "insecure_content_allowed",
            "Mixed HTTP content is allowed in a privileged window.",
            "CWE-319",
        ),
    )
    for label, pattern, severity, rule, detail, cwe in flags:
        hits = _hits(joined, pattern, limit=1)
        if not hits or not _cap(findings, f"electron_{rule}"):
            continue
        findings.append(
            DesktopFinding(
                rule_id=f"electron_{rule}",
                severity=severity,
                title=f"BrowserWindow sets {label}",
                detail=(
                    f"{detail} Severity depends on what the window loads: local files only is not "
                    "exploitable, remote navigation is."
                ),
                file=name,
                line=hits[0][0],
                evidence=(hits[0][1],),
                cwe=cwe,
                requires_runtime_proof=True,
                probe=(
                    "In DevTools run `typeof require` and `window.location.href`; a defined "
                    "`require` on a remote origin is RCE."
                ),
            )
        )
    preload = _hits(joined, _PRELOAD_RE, limit=1)
    return _WindowFacts(
        count=len(blocks),
        isolation_off=len(re.findall(r"contextIsolation\s*:\s*false", joined)),
        isolation_on=len(re.findall(r"contextIsolation\s*:\s*true", joined)),
        preload=preload[0][1] if preload else None,
    )


def _scan_ipc(name: str, text: str, findings: list[DesktopFinding]) -> None:
    channels = [m.group(2) for m in _IPC_RE.finditer(text)]
    if not channels or not _cap(findings, "electron_ipc_no_sender_check"):
        return
    validates = re.search(
        r"senderFrame|validateSender|sender\.getURL|senderFrame\.url|event\.sender\.id", text
    )
    if validates:
        return
    line = _hits(text, r"ipcMain\.(handle|on|once)\(", limit=1)
    findings.append(
        DesktopFinding(
            rule_id="electron_ipc_no_sender_check",
            severity="high",
            title=f"{len(channels)} IPC handler(s) without a sender check",
            detail=(
                "Handlers accept messages from any renderer. If one touches fs, child_process, "
                "shell, or credentials, a hostile renderer inherits that capability."
            ),
            file=name,
            line=line[0][0] if line else None,
            evidence=tuple(channels[:6]),
            cwe="CWE-862",
            requires_runtime_proof=True,
            probe=(
                "From a renderer, call each channel with attacker-shaped arguments and observe "
                "whether the main process validates or rejects them."
            ),
        )
    )


def _scan_bridge(name: str, text: str, findings: list[DesktopFinding]) -> None:
    exposed = [m.group(1) for m in _BRIDGE_RE.finditer(text)]
    if not exposed:
        return
    if not re.search(r"""exposeInMainWorld\(\s*[`'"][^`'"]+[`'"]\s*,\s*ipcRenderer""", text):
        return
    if not _cap(findings, "electron_bridge_exposes_ipc_renderer"):
        return
    line = _hits(text, r"exposeInMainWorld\(", limit=1)
    findings.append(
        DesktopFinding(
            rule_id="electron_bridge_exposes_ipc_renderer",
            severity="high",
            title="contextBridge is handed the raw ipcRenderer object",
            detail=(
                "Intended to give page content every channel the main process registered. On "
                "modern Electron the prototype methods (send/invoke) are stripped during the "
                "bridge copy, so this can end up exposing less than it looks like; the runtime "
                "probe decides, and older runtimes expose more."
            ),
            file=name,
            line=line[0][0] if line else None,
            evidence=tuple(exposed[:6]),
            cwe="CWE-749",
            requires_runtime_proof=True,
            probe=(
                "In DevTools run `Object.keys(window.<bridgeName>)`; an empty object means the "
                "prototype methods were stripped, a non-empty one means real IPC reach."
            ),
        )
    )


def _scan_bridge_forwarding(name: str, text: str, findings: list[DesktopFinding]) -> None:
    """A preload that hands page content specific ipcRenderer calls.

    This is the pattern that survives modern Electron: `{ send: (c, d) =>
    ipcRenderer.send(c, d) }` becomes an own function property, is proxied across
    the bridge, and the page can call it. It is also the pattern a report is
    usually built on, so it gets its own rule instead of hiding inside the raw
    exposure one.
    """
    if not re.search(r"""exposeInMainWorld\(\s*[`'"][^`'"]+[`'"]\s*,\s*\{""", text):
        return
    calls = re.findall(
        r"ipcRenderer\.(?:send|sendSync|invoke|postMessage)\(\s*([`'\"]?)",
        text,
    )
    if not calls:
        return
    if not _cap(findings, "electron_bridge_forwards_ipc"):
        return
    # A literal channel means page content can only reach that one handler; a
    # variable channel means it chooses where the message goes.
    open_channel = any(quote == "" for quote in calls)
    line = _hits(text, r"exposeInMainWorld\(", limit=1)
    findings.append(
        DesktopFinding(
            rule_id="electron_bridge_forwards_ipc",
            severity="high" if open_channel else "medium",
            title=(
                "Preload forwards ipcRenderer calls with a caller-chosen channel"
                if open_channel
                else "Preload forwards one fixed IPC channel to page content"
            ),
            detail=(
                "The bridge exposes named functions that call ipcRenderer. Whatever the main "
                "process does with those channels is reachable from page content, so the "
                "channel handlers are the real attack surface."
                + (
                    ""
                    if open_channel
                    else " The channel is a literal, so only that handler is reachable."
                )
            ),
            file=name,
            line=line[0][0] if line else None,
            cwe="CWE-749",
            requires_runtime_proof=True,
            probe=(
                "In DevTools list the bridge's own keys and call one with attacker-shaped "
                "arguments; the main-process handler's validation is the answer."
            ),
        )
    )


def _scan_shell(name: str, text: str, findings: list[DesktopFinding]) -> None:
    hits = _hits(text, r"shell\.openExternal\s*\(", limit=3)
    if hits and _cap(findings, "electron_open_external"):
        attacker_fed = bool(
            re.search(r"openExternal\(\s*[a-zA-Z_$]", text)
            and re.search(r"(ipcMain|ipcRenderer|invoke\(|argv|searchParams)", text)
        )
        findings.append(
            DesktopFinding(
                rule_id="electron_open_external",
                severity="high" if attacker_fed else "medium",
                title="shell.openExternal reaches the OS handler",
                detail=(
                    "openExternal hands a URL to the OS. Attacker-influenced input allows "
                    "file://, smb://, or a registered protocol to leak credentials or launch "
                    "a local handler."
                ),
                file=name,
                line=hits[0][0],
                evidence=tuple(s for _l, s in hits),
                cwe="CWE-939",
                requires_runtime_proof=True,
                probe=(
                    "Push an attacker URL through the same path and watch for an OS prompt or an "
                    "outbound SMB request."
                ),
            )
        )
    exec_hits = _hits(text, r"(child_process|execSync|execFileSync|spawnSync|\.exec\()", limit=3)
    if exec_hits and _cap(findings, "electron_process_spawn"):
        findings.append(
            DesktopFinding(
                rule_id="electron_process_spawn",
                severity="high",
                title="Main process spawns external commands",
                detail=(
                    "A spawn is the payload end of every renderer-to-RCE chain. Trace whether any "
                    "argument is renderer- or IPC-influenced before calling it a bug."
                ),
                file=name,
                line=exec_hits[0][0],
                evidence=tuple(s for _l, s in exec_hits),
                cwe="CWE-78",
                requires_runtime_proof=True,
                probe=(
                    "Trace each spawn argument to a renderer/IPC source; attacker-shaped means RCE."
                ),
            )
        )


def _scan_updater(
    name: str, text: str, findings: list[DesktopFinding], has_updater_dep: bool
) -> None:
    hits = _hits(text, r"(autoUpdater|setFeedURL|quitAndInstall|checkForUpdates)", limit=3)
    if not hits or not _cap(findings, "electron_autoupdater"):
        return
    findings.append(
        DesktopFinding(
            rule_id="electron_autoupdater",
            severity="high" if has_updater_dep else "medium",
            title="Application updates itself in-process",
            detail=(
                "An updater that trusts a feed without an independent signature check is a "
                "code-execution path for whoever can answer that feed."
            ),
            file=name,
            line=hits[0][0],
            evidence=tuple(s for _l, s in hits),
            cwe="CWE-494",
            requires_runtime_proof=True,
            probe=(
                "Proxy the feed to a local server and check whether an unsigned payload installs."
            ),
        )
    )


def _scan_protocol(name: str, text: str, findings: list[DesktopFinding]) -> None:
    hits = _hits(
        text, r"(setAsDefaultProtocolClient|registerSchemesAsPrivileged|protocol\.handle)", limit=3
    )
    if not hits or not _cap(findings, "electron_custom_protocol"):
        return
    findings.append(
        DesktopFinding(
            rule_id="electron_custom_protocol",
            severity="medium",
            title="Application registers a custom protocol handler",
            detail=(
                "Protocol URIs arrive from the OS with attacker-controlled argv, and privileged "
                "scheme registration decides what remote content may do."
            ),
            file=name,
            line=hits[0][0],
            evidence=tuple(s for _l, s in hits),
            cwe="CWE-939",
            requires_runtime_proof=True,
            probe='Open `appname://x" --flag` from a terminal and observe argv handling.',
        )
    )


def _scan_local_server(name: str, text: str, findings: list[DesktopFinding]) -> None:
    if not re.search(r"createServer\s*\(", text) or not re.search(r"\.listen\s*\(", text):
        return
    hits = _hits(text, r"\.listen\s*\(", limit=2)
    if not hits or not _cap(findings, "electron_local_server"):
        return
    findings.append(
        DesktopFinding(
            rule_id="electron_local_server",
            severity="high",
            title="Application exposes a loopback HTTP server",
            detail=(
                "A loopback server with permissive CORS is a CSRF-to-native bridge: any page the "
                "user visits can drive it."
            ),
            file=name,
            line=hits[0][0],
            evidence=tuple(s for _l, s in hits),
            cwe="CWE-350",
            requires_runtime_proof=True,
            probe=(
                "From a page on another origin, POST to 127.0.0.1:<port> and check for an action."
            ),
        )
    )


def _apply_isolation_reality(
    findings: list[DesktopFinding], window_facts: _WindowFacts
) -> list[DesktopFinding]:
    """Downgrade bridge claims that the app's own window configuration defeats.

    ``contextBridge.exposeInMainWorld`` throws when context isolation is off. A
    preload that exposes a bridge in an app whose only window disables isolation is
    dead code, and reporting it as high is the kind of claim a triager debunks in
    one line. The lab proved this on a real Electron build.
    """
    broken = window_facts.isolation_off > 0 and window_facts.isolation_on == 0
    if not broken:
        return findings
    bridge_rules = {"electron_bridge_exposes_ipc_renderer", "electron_bridge_forwards_ipc"}
    adjusted: list[DesktopFinding] = []
    for finding in findings:
        if finding.rule_id not in bridge_rules:
            adjusted.append(finding)
            continue
        adjusted.append(
            DesktopFinding(
                rule_id=finding.rule_id,
                severity="low",
                title=finding.title + " (defeated by contextIsolation: false)",
                detail=(
                    finding.detail + " However the app's window sets contextIsolation: false, and "
                    "contextBridge throws in that mode, so this preload does not run at "
                    "all. Report the isolation flag, not the bridge."
                ),
                file=finding.file,
                line=finding.line,
                evidence=finding.evidence,
                cwe=finding.cwe,
                requires_runtime_proof=True,
                probe=(
                    "Confirm the bridge is absent: `typeof window.<name>` is 'undefined' "
                    "in the running app, which makes the preload dead code."
                ),
            )
        )
    return adjusted


def _scan_csp(source: _Source, findings: list[DesktopFinding]) -> None:
    for candidate in ("index.html", "src/index.html", "public/index.html", "app/index.html"):
        if not source.has(candidate):
            continue
        text = source.read(candidate)
        if text and "Content-Security-Policy" not in text:
            findings.append(
                DesktopFinding(
                    rule_id="electron_renderer_no_csp",
                    severity="low",
                    title="Renderer HTML has no Content-Security-Policy",
                    detail=(
                        "Without a CSP an injected script runs unrestricted; on its own this is "
                        "informational, but it amplifies a renderer XSS into an IPC chain."
                    ),
                    file=candidate,
                )
            )
        return


# ------------------------------------------------------------------ surfaces
def _surfaces(findings: list[DesktopFinding], asset: str, app_name: str) -> tuple[Surface, ...]:
    rules = {finding.rule_id for finding in findings}
    surfaces: list[Surface] = []

    def add(
        boundary: str,
        sink: str,
        evidence: str,
        pre: tuple[str, ...] = (),
        control: str = "external",
    ) -> None:
        surfaces.append(
            Surface(
                boundary=boundary,
                sink=sink,
                asset=asset,
                platform="desktop",
                evidence=(evidence,),
                preconditions=pre,
                control=control,
            )
        )

    if {"electron_node_integration_enabled", "electron_web_security_disabled"} & rules:
        add(
            f"{app_name}: privileged renderer can load remote content",
            "command_execution_from_external_input",
            "webPreferences.nodeIntegration=true",
            ("the window must load attacker-influenced content",),
            control="partial",
        )
    if "electron_bridge_exposes_ipc_renderer" in rules or "electron_bridge_forwards_ipc" in rules:
        add(
            f"{app_name}: page content can call every IPC channel",
            "command_execution_from_external_input",
            "contextBridge exposes ipcRenderer",
            ("attacker content must reach that renderer",),
            control="partial",
        )
    if "electron_ipc_no_sender_check" in rules:
        add(
            f"{app_name}: IPC handlers accept any renderer",
            "service_action",
            "ipcMain.handle without senderFrame validation",
            ("a hostile renderer must exist inside the app",),
            control="partial",
        )
    if "electron_open_external" in rules:
        add(
            f"{app_name}: URL reaches shell.openExternal",
            "command_execution_from_external_input",
            "shell.openExternal(variable)",
            ("the URL must be attacker-controlled",),
            control="partial",
        )
    if "electron_autoupdater" in rules:
        add(
            f"{app_name}: in-process updater trusts its feed",
            "command_execution_from_external_input",
            "autoUpdater/electron-updater present",
            ("network position or a malicious feed",),
            control="partial",
        )
    if "electron_local_server" in rules:
        add(
            f"{app_name}: loopback HTTP server reachable from a page",
            "receiver_action",
            "http server listening on loopback",
            ("the user browses an attacker page while the app runs",),
        )
    if "electron_custom_protocol" in rules:
        add(
            f"{app_name}: protocol handler takes OS-delivered arguments",
            "deeplink_entry",
            "protocol registration",
            ("the victim opens an attacker-crafted URI",),
        )
    return tuple(surfaces)


# ------------------------------------------------------------------ entrypoint
def _load_package(source: _Source) -> dict[str, Any]:
    for candidate in ("package.json", "app/package.json", "dist/package.json"):
        if not source.has(candidate):
            continue
        try:
            value = json.loads(source.read(candidate) or "{}")
        except json.JSONDecodeError:
            return {}
        return value if isinstance(value, dict) else {}
    return {}


def _discover_preloads(source: _Source, candidates: list[str]) -> set[str]:
    found: set[str] = set()
    for name in candidates:
        text = source.read(name)
        if not text or "preload" not in text:
            continue
        for match in _PRELOAD_RE.finditer(text):
            value = match.group(1).lstrip("./")
            if not value.endswith(_JS_SUFFIXES):
                continue
            found.add(value)
            found.add(Path(value).name)
    return found


def analyze_electron(target: str | Path) -> DesktopReport:
    """Statically analyse a packaged Electron app (asar or unpacked tree)."""
    source, error = _open_source(target)
    if source is None:
        return DesktopReport(
            target=str(target),
            app_name=Path(str(target)).stem,
            app_version="",
            electron_version=None,
            files_scanned=0,
            source_kind="unknown",
            notes=(error or "unreadable target",),
        )

    package = _load_package(source)
    name = str(package.get("name") or Path(str(target)).stem)
    dev = package.get("devDependencies") or {}
    deps = {**(package.get("dependencies") or {}), **dev}
    js_files = [
        n
        for n in source.names()
        if n.endswith(_JS_SUFFIXES)
        and not n.startswith(_SKIP_PREFIXES)
        and "node_modules/" not in n
    ][:_MAX_FILES]

    main_entry = str(package.get("main") or "").lstrip("./") or None
    preloads = _discover_preloads(source, js_files)
    roles = {
        candidate: _classify(candidate, source.read(candidate), main_entry, preloads)
        for candidate in js_files
        if source.read(candidate)
    }

    findings: list[DesktopFinding] = []
    window_facts = _WindowFacts()
    for name_ in [n for n, role in roles.items() if role in ("main", "preload", "unknown")]:
        text = source.read(name_)
        scanned = _scan_windows(name_, text, findings)
        window_facts = _WindowFacts(
            count=window_facts.count + scanned.count,
            isolation_off=window_facts.isolation_off + scanned.isolation_off,
            isolation_on=window_facts.isolation_on + scanned.isolation_on,
            preload=window_facts.preload or scanned.preload,
        )
        if scanned.preload:
            preloads.add(scanned.preload)
        _scan_ipc(name_, text, findings)
        _scan_bridge(name_, text, findings)
        _scan_bridge_forwarding(name_, text, findings)
        _scan_shell(name_, text, findings)
        _scan_updater(name_, text, findings, "electron-updater" in deps)
        _scan_protocol(name_, text, findings)
        _scan_local_server(name_, text, findings)
    _scan_csp(source, findings)
    findings = _apply_isolation_reality(findings, window_facts)

    notes: list[str] = []
    renderers = [n for n, role in roles.items() if role == "renderer"]
    if not roles:
        notes.append("no JavaScript found; the bundle may be ASAR-unpacked or native-packed")
    if renderers:
        notes.append(
            f"{len(renderers)} renderer bundle(s) excluded from the main-process scan; APIs named "
            "there are bridge calls, not privileged calls"
        )
    if preloads:
        notes.append("preload scripts referenced: " + ", ".join(sorted(preloads)[:4]))
    electron_version = str(dev.get("electron") or "") or None
    if electron_version:
        notes.append(f"electron {electron_version} declared in devDependencies")

    asset = _asset_for(name, str(package.get("description") or ""), js_files[:40])
    ordered = tuple(sorted(findings, key=lambda f: (f.severity, f.rule_id)))
    return DesktopReport(
        target=str(target),
        app_name=name,
        app_version=str(package.get("version") or ""),
        electron_version=electron_version,
        files_scanned=len(roles),
        source_kind=source.kind,
        findings=ordered,
        surfaces=_surfaces(list(ordered), asset, name),
        notes=tuple(notes),
    )
