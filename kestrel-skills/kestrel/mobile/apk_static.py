"""Static analysis engine for Android APK packages (Milestone M3).

Performs deep static analysis of APK binaries without executing code:

* ``AndroidManifest.xml`` via a real AXML reader (:mod:`kestrel.mobile.axml`):
  package identity, SDK levels, permissions, component graph with intent
  filters, provider authorities, task affinity, launch mode, and app flags
* ``res/xml/*network_security_config*`` trust anchors and cleartext policy
* DEX / JS string scanning for insecure WebView configuration and leaked
  secrets, reported as *signals* (never as findings) because string presence is
  not reachability
* A rule engine that turns the above into :class:`RiskSignal` records ordered
  by severity, each one carrying the evidence a report needs

Design rule: this module never claims exploitability. It states what the
manifest and the binary declare, and marks every claim whose truth depends on
code flow with ``needs_reachability=True`` so :mod:`kestrel.mobile.reachability`
or a dynamic probe has to confirm it before it may become a report.
"""

from __future__ import annotations

import hashlib
import logging
import re
import zipfile
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

from kestrel.mobile.axml import ANDROID_NS, AxmlNode, parse_manifest_bytes  # noqa: F401

logger = logging.getLogger("stryx.mobile.static")

_SOURCE_EXTENSIONS = (".dex", ".js", ".json", ".properties", ".xml")

_PRIVATE_KEY_TYPE = "Private Key Marker"

_PLACEHOLDER_TOKENS = (
    "your_api_key",
    "your_key",
    "insert_key_here",
    "insert_key",
    "changeme",
    "replace_me",
    "placeholder",
    "<your",
)

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS Access Key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("AWS Secret Key", re.compile(r"\b(aws_secret_access_key)\s*[:=]\s*['\"]([A-Za-z0-9/+=]{40})")),
    ("Google API Key", re.compile(r"\b(AIza[0-9A-Za-z_-]{30,38})\b")),
    (
        "Generic Bearer/Secret",
        re.compile(
            r"(?i)(?:api_key|access_token|secret_key)[\s:=]+['\"]([0-9a-zA-Z\\-_]{20,})['\"]"
        ),
    ),
    (
        "Hardcoded JWT",
        re.compile(r"\b(ey[A-Za-z0-9_-]{10,}\.ey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
    ),
    ("Private Key Marker", re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----")),
    ("Slack Token", re.compile(r"\b(xox[abposr]-[0-9A-Za-z-]{10,})")),
    ("Google OAuth Client Secret", re.compile(r"\b(GOCSPX-[0-9A-Za-z_-]{20,})")),
    ("Firebase URL", re.compile(r"https://[a-z0-9-]+\.firebaseio\.com")),
)

_WEBVIEW_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("setJavaScriptEnabled", re.compile(r"setJavaScriptEnabled\s*\(\s*true\s*\)"), "high"),
    ("addJavascriptInterface", re.compile(r"addJavascriptInterface\s*\("), "critical"),
    ("setAllowFileAccess", re.compile(r"setAllowFileAccess\s*\(\s*true\s*\)"), "medium"),
    (
        "setAllowUniversalAccessFromFileURLs",
        re.compile(r"setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)"),
        "high",
    ),
    (
        "setAllowFileAccessFromFileURLs",
        re.compile(r"setAllowFileAccessFromFileURLs\s*\(\s*true\s*\)"),
        "high",
    ),
    (
        "onReceivedSslError_ignore",
        re.compile(r"onReceivedSslError[\s\S]{0,100}proceed\s*\(\s*\)"),
        "critical",
    ),
)

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass(frozen=True)
class IntentFilter:
    """A parsed ``<intent-filter>`` on an exported platform component."""

    actions: tuple[str, ...] = ()
    categories: tuple[str, ...] = ()
    schemes: tuple[str, ...] = ()
    hosts: tuple[str, ...] = ()
    paths: tuple[str, ...] = ()
    auto_verify: bool | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)

    @property
    def deeplink_uris(self) -> tuple[str, ...]:
        """Reconstruct browsable URIs (``scheme://host/path``) for PoC input."""
        uris: list[str] = []
        for scheme in self.schemes or ("",):
            for host in self.hosts or ("",):
                for path in self.paths or ("",):
                    if not scheme:
                        continue
                    base = f"{scheme}://{host}" if host else f"{scheme}://"
                    uris.append(
                        base + (path if path.startswith("/") else f"/{path}" if path else "")
                    )
        return tuple(dict.fromkeys(uris))


@dataclass(frozen=True)
class Component:
    """One ``<activity|service|receiver|provider>`` declaration."""

    kind: str
    name: str
    exported: bool
    exported_declared: bool | None = None
    permission: str | None = None
    intent_filters: tuple[IntentFilter, ...] = ()
    task_affinity: str | None = None
    launch_mode: str | None = None
    authorities: tuple[str, ...] = ()
    grant_uri_permissions: bool | None = None
    read_permission: str | None = None
    write_permission: str | None = None
    path_permissions: tuple[dict[str, Any], ...] = ()
    enabled: bool = True
    target_activity: str | None = None

    def as_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["intent_filters"] = [f.as_dict() for f in self.intent_filters]
        data["deeplinks"] = sorted({u for f in self.intent_filters for u in f.deeplink_uris})
        return data

    @property
    def is_launcher(self) -> bool:
        return any("android.intent.category.LAUNCHER" in f.categories for f in self.intent_filters)


@dataclass(frozen=True)
class RiskSignal:
    """A static signal with the evidence needed to justify or discard it."""

    rule_id: str
    severity: str
    title: str
    detail: str
    component: str | None = None
    evidence: tuple[str, ...] = ()
    needs_reachability: bool = False
    cwe: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AppFlags:
    """Application-level manifest switches that gate whole bug classes."""

    debuggable: bool = False
    allow_backup: bool = True
    uses_cleartext_traffic: bool | None = None
    network_security_config: str | None = None
    full_backup_content: str | None = None
    test_only: bool = False
    shared_user_id: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ApkStaticReport:
    """Findings from static inspection of an APK."""

    package_name: str
    version_name: str
    version_code: int
    min_sdk: int
    target_sdk: int
    compile_sdk: int | None
    permissions: tuple[str, ...]
    exported_components: tuple[dict[str, Any], ...]
    components: tuple[Component, ...]
    deep_links: tuple[str, ...]
    insecure_webviews: tuple[dict[str, Any], ...]
    extracted_secrets: tuple[dict[str, str], ...]
    network_security_config: dict[str, Any]
    flags: AppFlags
    risk_signals: tuple[RiskSignal, ...]
    signature_schemes: tuple[str, ...]
    sha256: str
    size_bytes: int = 0
    manifest_parsed: bool = False
    notes: tuple[str, ...] = ()

    # ---------------------------------------------------------------- helpers
    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["components"] = [c.as_dict() for c in self.components]
        data["risk_signals"] = [s.as_dict() for s in self.risk_signals]
        data["flags"] = self.flags.as_dict()
        return data

    def signals_of(self, min_severity: str = "low") -> tuple[RiskSignal, ...]:
        cutoff = _SEVERITY_ORDER.get(min_severity, 3)
        return tuple(s for s in self.risk_signals if _SEVERITY_ORDER.get(s.severity, 9) <= cutoff)

    def exported(self, kind: str | None = None) -> tuple[Component, ...]:
        return tuple(c for c in self.components if c.exported and (kind is None or c.kind == kind))


# --------------------------------------------------------------------- parsing
def _text(node: AxmlNode, name: str, default: Any = None) -> Any:
    return node.attrs.get(name, default)


def _bool(node: AxmlNode, name: str) -> bool | None:
    value = node.attrs.get(name)
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    return str(value).strip().lower() == "true"


def _int(node: AxmlNode, name: str) -> int | None:
    value = node.attrs.get(name)
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None


def _intent_filter(node: AxmlNode) -> IntentFilter:
    actions: list[str] = []
    categories: list[str] = []
    schemes: list[str] = []
    hosts: list[str] = []
    paths: list[str] = []
    auto_verify = _bool(node, "autoVerify")
    for child in node.children:
        name = _text(child, "name")
        if child.tag == "action" and name:
            actions.append(str(name))
        elif child.tag == "category" and name:
            categories.append(str(name))
        elif child.tag == "data":
            if _text(child, "scheme"):
                schemes.append(str(_text(child, "scheme")).lower())
            if _text(child, "host"):
                hosts.append(str(_text(child, "host")))
            for key in ("path", "pathPrefix", "pathPattern", "pathAdvancedPattern"):
                value = _text(child, key)
                if value:
                    paths.append(str(value))
    return IntentFilter(
        actions=tuple(dict.fromkeys(actions)),
        categories=tuple(dict.fromkeys(categories)),
        schemes=tuple(dict.fromkeys(schemes)),
        hosts=tuple(dict.fromkeys(hosts)),
        paths=tuple(dict.fromkeys(paths)),
        auto_verify=auto_verify,
    )


def _components(manifest: AxmlNode, target_sdk: int) -> tuple[Component, ...]:
    app = manifest.find("application")
    if app is None:
        return ()
    components: list[Component] = []
    for kind in ("activity", "activity-alias", "service", "receiver", "provider"):
        for node in app.find_all(kind):
            filters = tuple(
                _intent_filter(child) for child in node.children if child.tag == "intent-filter"
            )
            declared = _bool(node, "exported")
            # Pre-Android 12 default: an intent filter implies exported.
            implicit = bool(filters) and target_sdk < 31
            exported = implicit if declared is None else declared
            path_permissions = tuple(
                {
                    "path": _text(child, "path")
                    or _text(child, "pathPrefix")
                    or _text(child, "pathPattern")
                    or "/",
                    "read_permission": _text(child, "readPermission"),
                    "write_permission": _text(child, "writePermission"),
                }
                for child in node.children
                if child.tag == "path-permission"
            )
            components.append(
                Component(
                    kind="provider" if kind == "provider" else kind,
                    name=str(_text(node, "name") or ""),
                    exported=exported,
                    exported_declared=declared,
                    permission=_text(node, "permission"),
                    intent_filters=filters,
                    task_affinity=_text(node, "taskAffinity"),
                    launch_mode=_text(node, "launchMode"),
                    authorities=tuple(
                        a.strip()
                        for a in str(_text(node, "authorities") or "").split(";")
                        if a.strip()
                    ),
                    grant_uri_permissions=_bool(node, "grantUriPermissions"),
                    read_permission=_text(node, "readPermission"),
                    write_permission=_text(node, "writePermission"),
                    path_permissions=path_permissions,
                    enabled=_bool(node, "enabled") is not False,
                    target_activity=_text(node, "targetActivity"),
                )
            )
    return tuple(components)


def _permissions_from_manifest(manifest: AxmlNode) -> tuple[tuple[str, ...], dict[str, Any]]:
    declared: list[str] = []
    custom: dict[str, Any] = {}
    for node in manifest.find_all("uses-permission"):
        name = _text(node, "name")
        if name:
            declared.append(str(name))
    for node in manifest.find_all("permission"):
        name = str(_text(node, "name") or "")
        if not name:
            continue
        custom[name] = {
            "protection_level": _text(node, "protectionLevel"),
            "permission_group": _text(node, "permissionGroup"),
        }
    return tuple(dict.fromkeys(declared)), custom


def _sdk_levels(manifest: AxmlNode) -> tuple[int, int, int | None]:
    uses_sdk = manifest.find("uses-sdk")
    min_sdk = 21
    target_sdk = 21
    compile_sdk = None
    if uses_sdk is not None:
        min_sdk = _int(uses_sdk, "minSdkVersion") or min_sdk
        target_sdk = _int(uses_sdk, "targetSdkVersion") or min_sdk
        compile_sdk = _int(uses_sdk, "compileSdkVersion")
    return min_sdk, target_sdk, compile_sdk


def _network_security_config(
    zf: zipfile.ZipFile, names: set[str], attr_path: str | None
) -> dict[str, Any]:
    config: dict[str, Any] = {
        "declared": attr_path,
        "cleartext_permitted": None,
        "trust_anchors": [],
        "debug_overrides": False,
        "domain_configs": [],
        "source": None,
    }
    candidates = [
        n
        for n in names
        if n.startswith("res/xml/")
        and "network_security_config" in n.lower()
        and n.endswith(".xml")
    ]
    if not candidates:
        return config
    try:
        raw = zf.read(sorted(candidates)[0])
    except (KeyError, zipfile.BadZipFile):
        return config
    try:
        roots = parse_manifest_bytes(raw)
    except Exception as exc:  # noqa: BLE001 - degrade, never fail the scan
        logger.debug("network security config unreadable: %s", exc)
        return config
    root = roots[0]
    config["source"] = sorted(candidates)[0]
    base = root.find("base-config")
    if base is not None:
        cleartext = _bool(base, "cleartextTrafficPermitted")
        if cleartext is not None:
            config["cleartext_permitted"] = cleartext
    for anchors in root.find_all("trust-anchors"):
        for cert in anchors.children:
            if cert.tag != "certificates":
                continue
            src = _text(cert, "src")
            if src:
                config["trust_anchors"].append(str(src))
    debug = root.find("debug-overrides")
    if debug is not None:
        config["debug_overrides"] = True
    for domain in root.find_all("domain-config"):
        entry = {
            "cleartext": _bool(domain, "cleartextTrafficPermitted"),
            "domains": [
                str(_text(child, "domain"))
                for child in domain.children
                if child.tag == "domain" and _text(child, "domain")
            ],
        }
        if entry["domains"]:
            config["domain_configs"].append(entry)
    config["trust_anchors"] = list(dict.fromkeys(config["trust_anchors"]))
    return config


def _is_placeholder(value: str) -> bool:
    """Filter literal fill-in-the-blank tokens, not every string containing a hint word.

    A naive substring match on words like ``example`` deleted the canonical AWS
    documentation key from every report; the value has to *be* the placeholder.
    """
    lowered = value.strip().lower()
    if lowered in _PLACEHOLDER_TOKENS:
        return True
    if len(set(lowered)) <= 2 and len(lowered) >= 8:
        return True
    return any(lowered.startswith(token) for token in ("your_", "<your", "insert_your"))


def _scan_code_and_secrets(
    zf: zipfile.ZipFile,
    namelist: set[str],
    insecure_webviews: list[dict[str, Any]],
    extracted_secrets: list[dict[str, str]],
) -> None:
    for fname in sorted(namelist):
        if not fname.endswith(_SOURCE_EXTENSIONS):
            continue
        try:
            text = zf.read(fname).decode("latin1", "replace")
        except (KeyError, zipfile.BadZipFile):
            continue
        for rule_name, pat, severity in _WEBVIEW_PATTERNS:
            if pat.search(text):
                insecure_webviews.append(
                    {
                        "file": fname,
                        "rule": rule_name,
                        "severity": severity,
                        "description": f"Insecure WebView API ({rule_name}) referenced in {fname}",
                        "confidence": "unconfirmed-reference",
                    }
                )
        for secret_type, pat in _SECRET_PATTERNS:
            for match in pat.finditer(text):
                groups = [g for g in match.groups() if g]
                value = (
                    match.group(0)
                    if secret_type == _PRIVATE_KEY_TYPE
                    else (groups[-1] if groups else match.group(0))
                )
                if not value or (len(value) < 16 and secret_type != _PRIVATE_KEY_TYPE):
                    continue
                if _is_placeholder(value):
                    continue
                snippet = value[:8] + "..." + value[-4:] if len(value) > 12 else value
                extracted_secrets.append(
                    {
                        "type": secret_type,
                        "file": fname,
                        "snippet": snippet,
                        "confidence": "string-match",
                    }
                )


def _signature_schemes(names: set[str]) -> tuple[str, ...]:
    schemes: list[str] = []
    for name in names:
        upper = name.upper()
        if upper.startswith("META-INF/") and upper.endswith((".RSA", ".DSA", ".EC")):
            schemes.append("v1")
        if upper == "META-INF/MANIFEST.MF":
            schemes.append("v1-manifest")
    # A v2/v3 block lives in the signing blob in front of the ZIP central
    # directory; presence can be read from the APK Signing Block magic.
    return tuple(dict.fromkeys(schemes))


# ----------------------------------------------------------------------- rules
def _signal(
    rule_id: str,
    severity: str,
    title: str,
    detail: str,
    *,
    component: str | None = None,
    evidence: tuple[str, ...] = (),
    needs_reachability: bool = False,
    cwe: str | None = None,
) -> RiskSignal:
    return RiskSignal(
        rule_id=rule_id,
        severity=severity,
        title=title,
        detail=detail,
        component=component,
        evidence=evidence,
        needs_reachability=needs_reachability,
        cwe=cwe,
    )


def _export_boundary_rules(report: ApkStaticReport) -> list[RiskSignal]:
    """Exported activity/service/receiver/provider reachable by any installed app."""
    signals: list[RiskSignal] = []
    for kind, rule_id, severity, cwe in (
        ("activity", "android_exported_activity", "medium", "CWE-926"),
        ("activity-alias", "android_exported_activity_alias", "medium", "CWE-926"),
        ("service", "android_exported_service", "high", "CWE-926"),
        ("receiver", "android_exported_receiver", "medium", "CWE-926"),
    ):
        for comp in report.components:
            if comp.kind != kind or not comp.exported or comp.permission:
                continue
            if kind == "activity" and comp.is_launcher:
                continue
            actions = sorted({a for f in comp.intent_filters for a in f.actions})
            origin = "declared" if comp.exported_declared is not None else "implicit intent-filter"
            signals.append(
                _signal(
                    rule_id,
                    severity,
                    f"Exported {kind} '{comp.name}' callable by any installed app",
                    (
                        f"{kind} is exported with no android:permission. Any app on the device "
                        "can reach it via am start/startservice/broadcast. Actions: "
                        f"{', '.join(actions) if actions else 'none declared'}."
                    ),
                    component=comp.name,
                    evidence=(f"exported={origin}", f"permission={comp.permission or 'none'}"),
                    needs_reachability=True,
                    cwe=cwe,
                )
            )
    return signals


def _provider_rules(report: ApkStaticReport) -> list[RiskSignal]:
    signals: list[RiskSignal] = []
    for comp in report.components:
        if comp.kind != "provider" or not comp.exported:
            continue
        authorities = ", ".join(comp.authorities) or "none"
        if not (comp.permission or comp.read_permission or comp.write_permission):
            signals.append(
                _signal(
                    "android_exported_provider",
                    "high",
                    f"ContentProvider '{comp.name}' exported without read/write permission",
                    (
                        "Any installed app can query this provider. An exported provider is "
                        "world-readable/writable unless a permission or path-permission guards it."
                    ),
                    component=comp.name,
                    evidence=(
                        f"authorities={authorities}",
                        f"grantUriPermissions={comp.grant_uri_permissions}",
                        f"path_permissions={len(comp.path_permissions)}",
                    ),
                    needs_reachability=True,
                    cwe="CWE-926",
                )
            )
        if comp.grant_uri_permissions and comp.authorities:
            signals.append(
                _signal(
                    "android_provider_uri_grant",
                    "medium",
                    f"ContentProvider '{comp.name}' grants URI permissions",
                    (
                        "grantUriPermissions without fine-grained path-permission entries lets a "
                        "calling app persist access to the whole provider tree."
                    ),
                    component=comp.name,
                    evidence=(f"authorities={authorities}",),
                    needs_reachability=True,
                    cwe="CWE-732",
                )
            )
    return signals


def _hijack_rules(report: ApkStaticReport) -> list[RiskSignal]:
    signals: list[RiskSignal] = []
    for comp in report.components:
        if comp.kind != "activity" or not comp.exported or comp.permission:
            continue
        if comp.launch_mode not in ("singleTask", "singleInstance"):
            continue
        if comp.task_affinity and comp.task_affinity != report.package_name:
            continue
        signals.append(
            _signal(
                "android_task_hijacking",
                "medium",
                f"Exported activity '{comp.name}' can be task-hijacked",
                (
                    f"launchMode={comp.launch_mode} with taskAffinity="
                    f"{comp.task_affinity or '(default package)'} lets a malicious app place its "
                    "activity in the target task (StrandHogg class)."
                ),
                component=comp.name,
                evidence=(f"launchMode={comp.launch_mode}", f"taskAffinity={comp.task_affinity}"),
                needs_reachability=True,
                cwe="CWE-926",
            )
        )
    return signals


def _deeplink_rules(report: ApkStaticReport) -> list[RiskSignal]:
    signals: list[RiskSignal] = []
    for comp in report.components:
        if not comp.exported:
            continue
        for intent_filter in comp.intent_filters:
            if "android.intent.action.VIEW" not in intent_filter.actions:
                continue
            web_schemes = [s for s in intent_filter.schemes if s in ("http", "https")]
            if not web_schemes or intent_filter.auto_verify is True:
                continue
            signals.append(
                _signal(
                    "android_deeplink_unverified",
                    "medium",
                    f"Activity '{comp.name}' handles http(s) deep links without autoVerify",
                    (
                        "A browsable http(s) intent filter without android:autoVerify lets another "
                        "app register the same host and receive the links."
                    ),
                    component=comp.name,
                    evidence=(f"schemes={','.join(web_schemes)}", "autoVerify!=true"),
                    needs_reachability=True,
                    cwe="CWE-940",
                )
            )
    return signals


def _app_flag_rules(report: ApkStaticReport) -> list[RiskSignal]:
    signals: list[RiskSignal] = []
    flags = report.flags
    netsec = report.network_security_config
    if flags.debuggable:
        signals.append(
            _signal(
                "android_debuggable",
                "medium",
                "Application is marked android:debuggable=true",
                (
                    "A debuggable build exposes run-as, JDWP, and full data-dir access on a "
                    "physical device. Only report with evidence that data or a privileged action "
                    "is reachable."
                ),
                evidence=("android:debuggable=true",),
                needs_reachability=True,
                cwe="CWE-489",
            )
        )
    if flags.allow_backup:
        signals.append(
            _signal(
                "android_allow_backup",
                "low",
                "Application allows adb backup (android:allowBackup not disabled)",
                (
                    "allowBackup defaults to true. Where adb backup is permitted this exports "
                    "app-private data; confirm the data is sensitive before reporting."
                ),
                evidence=(f"fullBackupContent={flags.full_backup_content or 'default'}",),
                needs_reachability=True,
                cwe="CWE-312",
            )
        )
    if flags.uses_cleartext_traffic:
        signals.append(
            _signal(
                "android_cleartext_traffic",
                "medium",
                "Application opts into cleartext HTTP (usesCleartextTraffic=true)",
                "Traffic to any host may travel unencrypted; impact depends on the endpoints.",
                evidence=("android:usesCleartextTraffic=true",),
                needs_reachability=True,
                cwe="CWE-319",
            )
        )
    if netsec.get("cleartext_permitted") is True:
        signals.append(
            _signal(
                "android_nsc_cleartext",
                "medium",
                "Network security config permits cleartext traffic",
                "The active network-security-config sets cleartextTrafficPermitted=true.",
                evidence=(f"source={netsec.get('source')}",),
                needs_reachability=True,
                cwe="CWE-319",
            )
        )
    if "user" in (netsec.get("trust_anchors") or []):
        signals.append(
            _signal(
                "android_nsc_user_ca",
                "medium",
                "Network security config trusts user-installed CA certificates",
                (
                    "Trusting user CAs means a device-local attacker can intercept TLS. Report "
                    "only with a demonstrated authentication impact."
                ),
                evidence=(f"trust_anchors={netsec.get('trust_anchors')}",),
                needs_reachability=True,
                cwe="CWE-295",
            )
        )
    return signals


def _custom_permission_rules(custom_permissions: dict[str, Any]) -> list[RiskSignal]:
    signals: list[RiskSignal] = []
    for name, meta in custom_permissions.items():
        level = str(meta.get("protection_level") or "")
        if not level or level.startswith(("signature", "system", "internal")):
            continue
        signals.append(
            _signal(
                "android_custom_permission_dangerous",
                "low",
                f"Custom permission '{name}' uses protectionLevel={level}",
                (
                    "A custom permission that is not signature/system level can be granted to any "
                    "requesting app, so it does not gate the component that declares it."
                ),
                evidence=(f"protectionLevel={level}",),
            )
        )
    return signals


@dataclass(frozen=True)
class _WebviewRule:
    """One DEX-observable WebView weakness and the signal it raises."""

    marker: str
    rule_id: str
    severity: str
    title: str
    detail: str
    evidence: str
    cwe: str


_WEBVIEW_RULES: tuple[_WebviewRule, ...] = (
    _WebviewRule(
        "onReceivedSslError_ignore",
        "android_webview_ssl_errors_ignored",
        "high",
        "WebView proceeds after an SSL error",
        "onReceivedSslError calls proceed(), disabling certificate validation for that load.",
        "DEX/JS string match: onReceivedSslError -> proceed()",
        "CWE-295",
    ),
    _WebviewRule(
        "addJavascriptInterface",
        "android_webview_js_bridge",
        "high",
        "WebView exposes a JavaScript bridge (addJavascriptInterface)",
        (
            "A bridged Java object is a native capability sink. Exploitability depends on "
            "whether an attacker-controlled origin loads into that WebView; run the reachability "
            "check before reporting."
        ),
        "DEX/JS string match: addJavascriptInterface(",
        "CWE-749",
    ),
    _WebviewRule(
        "setAllowUniversalAccessFromFileURLs",
        "android_webview_file_origin",
        "medium",
        "WebView allows file:// origin access to other origins",
        "A file:// page can read other origins, escalating XSS to local file read.",
        "DEX/JS string match: *FileURLs(true)",
        "CWE-200",
    ),
    _WebviewRule(
        "setAllowFileAccessFromFileURLs",
        "android_webview_file_origin",
        "medium",
        "WebView allows file:// origin access to other origins",
        "A file:// page can read other origins, escalating XSS to local file read.",
        "DEX/JS string match: setAllowFileAccessFromFileURLs(true)",
        "CWE-200",
    ),
    _WebviewRule(
        "setAllowFileAccess",
        "android_webview_file_access",
        "low",
        "WebView file access enabled",
        "setAllowFileAccess(true) restores file:// loading recent APIs disable by default.",
        "DEX/JS string match: setAllowFileAccess(true)",
        "CWE-200",
    ),
)


def _webview_rules(report: ApkStaticReport) -> list[RiskSignal]:
    seen = {w["rule"] for w in report.insecure_webviews}
    emitted: set[str] = set()
    signals: list[RiskSignal] = []
    for rule in _WEBVIEW_RULES:
        if rule.marker not in seen or rule.rule_id in emitted:
            continue
        emitted.add(rule.rule_id)
        signals.append(
            _signal(
                rule.rule_id,
                rule.severity,
                rule.title,
                rule.detail,
                evidence=(rule.evidence,),
                needs_reachability=True,
                cwe=rule.cwe,
            )
        )
    return signals


_SECRET_SEVERITY = {
    "Private Key Marker": "high",
    "AWS Access Key": "high",
    "AWS Secret Key": "high",
    "Google OAuth Client Secret": "high",
    "Slack Token": "high",
    "Hardcoded JWT": "medium",
    "Generic Bearer/Secret": "medium",
}


def _secret_rules(report: ApkStaticReport) -> list[RiskSignal]:
    signals: list[RiskSignal] = []
    for secret in report.extracted_secrets:
        severity = _SECRET_SEVERITY.get(secret["type"], "low")
        signals.append(
            _signal(
                "android_secret_in_binary",
                severity,
                f"Possible {secret['type']} embedded in the APK",
                (
                    f"String match in {secret['file']} ({secret['snippet']}). Extraction alone is "
                    "not a finding: prove the credential is live and grants access, or that it is "
                    "a signing secret, before reporting."
                ),
                evidence=(f"{secret['file']}: {secret['snippet']}",),
                needs_reachability=True,
                cwe="CWE-798",
            )
        )
    return signals


def _rule_signals(
    report: ApkStaticReport,
    custom_permissions: dict[str, Any],
) -> tuple[RiskSignal, ...]:
    signals: list[RiskSignal] = []
    signals.extend(_export_boundary_rules(report))
    signals.extend(_provider_rules(report))
    signals.extend(_hijack_rules(report))
    signals.extend(_deeplink_rules(report))
    signals.extend(_app_flag_rules(report))
    signals.extend(_custom_permission_rules(custom_permissions))
    signals.extend(_webview_rules(report))
    signals.extend(_secret_rules(report))
    if not report.manifest_parsed:
        signals.append(
            _signal(
                "android_manifest_unparsed",
                "info",
                "AndroidManifest.xml could not be parsed",
                "Binary manifest decoding failed; component-level rules did not run for this APK.",
            )
        )
    signals.sort(key=lambda s: (_SEVERITY_ORDER.get(s.severity, 9), s.rule_id, s.component or ""))
    return tuple(signals)


# ------------------------------------------------------------------ entrypoint
def analyze_apk(apk_path: str | Path) -> ApkStaticReport:
    """Perform comprehensive static analysis on an APK file."""
    path = Path(apk_path)
    if not path.is_file():
        raise FileNotFoundError(f"APK file not found: {path}")

    raw = path.read_bytes()
    sha256 = hashlib.sha256(raw).hexdigest()
    permissions: tuple[str, ...] = ()
    components: tuple[Component, ...] = ()
    deep_links: list[str] = []
    insecure_webviews: list[dict[str, Any]] = []
    extracted_secrets: list[dict[str, str]] = []
    notes: list[str] = []
    package_name = "unknown.package"
    version_name = ""
    version_code = 0
    min_sdk = 21
    target_sdk = 21
    compile_sdk: int | None = None
    flags = AppFlags()
    custom_permissions: dict[str, Any] = {}
    manifest: AxmlNode | None = None
    netsec: dict[str, Any] = {
        "declared": None,
        "cleartext_permitted": None,
        "trust_anchors": [],
        "debug_overrides": False,
        "domain_configs": [],
        "source": None,
    }

    with zipfile.ZipFile(path, "r") as zf:
        names = set(zf.namelist())
        if "AndroidManifest.xml" in names:
            try:
                manifest = next(
                    (
                        n
                        for n in parse_manifest_bytes(zf.read("AndroidManifest.xml"))
                        if n.tag == "manifest"
                    ),
                    None,
                )
            except Exception as exc:  # noqa: BLE001 - a broken manifest must not abort
                logger.debug("manifest decode failed: %s", exc)
                notes.append(f"manifest decode failed: {exc}")
        else:
            notes.append("APK has no AndroidManifest.xml entry")

        if manifest is not None:
            package_name = str(manifest.attrs.get("package") or package_name)
            version_name = str(manifest.attrs.get("versionName") or "")
            version_code = _int(manifest, "versionCode") or 0
            min_sdk, target_sdk, compile_sdk = _sdk_levels(manifest)
            permissions, custom_permissions = _permissions_from_manifest(manifest)
            components = _components(manifest, target_sdk)
            app = manifest.find("application")
            if app is not None:
                flags = AppFlags(
                    debuggable=_bool(app, "debuggable") is True,
                    allow_backup=_bool(app, "allowBackup") is not False,
                    uses_cleartext_traffic=_bool(app, "usesCleartextTraffic"),
                    network_security_config=_text(app, "networkSecurityConfig"),
                    full_backup_content=_text(app, "fullBackupContent"),
                    test_only=_bool(app, "testOnly") is True,
                    shared_user_id=_text(app, "sharedUserId"),
                )
            for comp in components:
                for intent_filter in comp.intent_filters:
                    deep_links.extend(intent_filter.deeplink_uris)

        netsec = _network_security_config(zf, names, flags.network_security_config)
        _scan_code_and_secrets(zf, names, insecure_webviews, extracted_secrets)
        signature_schemes = _signature_schemes(names)

    exported_components = tuple(
        {"type": c.kind, "name": c.name, "exported": True} for c in components if c.exported
    )

    draft = ApkStaticReport(
        package_name=package_name,
        version_name=version_name,
        version_code=version_code,
        min_sdk=min_sdk,
        target_sdk=target_sdk,
        compile_sdk=compile_sdk,
        permissions=permissions,
        exported_components=exported_components,
        components=components,
        deep_links=tuple(sorted(set(deep_links))),
        insecure_webviews=tuple(insecure_webviews),
        extracted_secrets=tuple(extracted_secrets),
        network_security_config=netsec,
        flags=flags,
        risk_signals=(),
        signature_schemes=signature_schemes,
        sha256=sha256,
        size_bytes=len(raw),
        manifest_parsed=manifest is not None,
        notes=tuple(notes),
    )
    signals = _rule_signals(draft, custom_permissions)
    return replace(draft, risk_signals=signals)
