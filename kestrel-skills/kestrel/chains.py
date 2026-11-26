"""Chain construction: turn component facts into ranked, falsifiable hypotheses.

A finding is one fact. A bug bounty payout is a *path*: boundary → sink → asset,
with the preconditions spelled out. This module builds those paths from the
manifest/reachability facts the mobile track already produces, so an advisor
session starts from data instead of recollection.

Three rules make the output usable rather than impressive:

* **Ranked by (impact * likelihood) / cost.** The order is the deliverable; a
  list of ten chains nobody can triage is worse than three with an order.
* **Every chain carries a cheapest discriminating probe.** One command that
  separates "true" from "false", not a plan.
* **Every chain carries kill criteria, written before the probe.** A hypothesis
  that cannot fail is not a hypothesis; it is a hope that ends up as an N/A.

Desktop support is deliberately input-shaped rather than analyzer-shaped: a
caller (today a human, tomorrow an Electron analyzer) supplies the same
:class:`Surface` records and gets the same ranking, probes, and kill criteria.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterable

    from kestrel.mobile.apk_static import ApkStaticReport
    from kestrel.mobile.reachability import ReachabilityResult
    from kestrel.shapes import ShapePriors


# Impact of the *asset* behind the boundary, not of the boundary itself.
ASSET_VALUE: dict[str, int] = {
    "signing_secret": 5,
    "wallet_seed": 5,
    "payment": 5,
    "credential": 4,
    "session_token": 4,
    "private_user_data": 3,
    "config": 2,
    "binary_content": 2,
    "unknown": 1,
}

# How much of the exploit the primitive already gives you.
SINK_POWER: dict[str, int] = {
    "command_execution_from_external_input": 5,
    "intent_redirection": 4,
    "webview_load_from_external_input": 4,
    "provider_read": 4,
    "file_path_from_external_input": 4,
    "raw_sql_from_external_input": 3,
    "service_action": 3,
    "receiver_action": 2,
    "deeplink_entry": 2,
    "weak_crypto": 1,
}

_SEVERITY_BY_SCORE = (
    (20, "critical"),
    (14, "high"),
    (8, "medium"),
    (0, "low"),
)

_PROVIDER_ASSET_HINTS: tuple[tuple[str, str], ...] = (
    ("key", "signing_secret"),
    ("seed", "wallet_seed"),
    ("vault", "wallet_seed"),
    ("wallet", "wallet_seed"),
    ("token", "session_token"),
    ("auth", "session_token"),
    ("prefs", "private_user_data"),
    ("cache", "binary_content"),
    ("file", "binary_content"),
    ("media", "binary_content"),
    ("image", "binary_content"),
)

_PATH_ASSET_HINTS: tuple[tuple[str, str], ...] = (
    ("shared_prefs", "session_token"),
    ("databases", "private_user_data"),
    ("files", "private_user_data"),
    ("no_backup", "private_user_data"),
    ("cache", "binary_content"),
    ("code_cache", "binary_content"),
)


@dataclass(frozen=True)
class Surface:
    """One attacker-reachable boundary and what sits behind it."""

    boundary: str
    """Human name of the entry point, e.g. ``exported activity .RelayActivity``."""

    sink: str
    """A key of :data:`SINK_POWER`, e.g. ``provider_read``."""

    asset: str
    """A key of :data:`ASSET_VALUE`, e.g. ``wallet_seed``."""

    platform: str = "android"
    component: str | None = None
    evidence: tuple[str, ...] = ()
    preconditions: tuple[str, ...] = ()
    """What the attacker must already have (an account, a victim click, root)."""

    control: str = "external"
    """How much input the attacker controls: ``external``, ``partial``, ``none``."""

    def as_dict(self) -> dict[str, Any]:
        return {
            "boundary": self.boundary,
            "sink": self.sink,
            "asset": self.asset,
            "platform": self.platform,
            "component": self.component,
            "evidence": list(self.evidence),
            "preconditions": list(self.preconditions),
            "control": self.control,
        }


@dataclass(frozen=True)
class Chain:
    """A ranked hypothesis: boundary → sink → asset, with its falsification."""

    chain_id: str
    steps: tuple[str, ...]
    boundary: str
    sink: str
    asset: str
    impact_score: int
    likelihood: int
    cost_minutes: int
    severity: str
    rationale: str
    cheapest_probe: str
    kill_criteria: tuple[str, ...]
    evidence: tuple[str, ...] = ()
    platform: str = "android"
    control: str = "external"
    """How much of the input the attacker controls; kept so a chain's shape is exact."""

    prior_weight: float = 1.0
    """Bounded multiplier from shape priors; 1.0 means "no evidence either way"."""

    @property
    def priority(self) -> float:
        """(impact * likelihood * prior_weight) / cost — the ordering key, higher first."""
        cost = max(self.cost_minutes, 1)
        return round((self.impact_score * self.likelihood * self.prior_weight) / cost, 3)

    def as_dict(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "platform": self.platform,
            "steps": list(self.steps),
            "boundary": self.boundary,
            "sink": self.sink,
            "asset": self.asset,
            "severity": self.severity,
            "impact_score": self.impact_score,
            "likelihood": self.likelihood,
            "cost_minutes": self.cost_minutes,
            "priority": self.priority,
            "rationale": self.rationale,
            "control": self.control,
            "prior_weight": round(self.prior_weight, 4),
            "cheapest_probe": self.cheapest_probe,
            "kill_criteria": list(self.kill_criteria),
            "evidence": list(self.evidence),
        }


@dataclass(frozen=True)
class ChainPlan:
    """The advisor's opening board: what to do first, and what would end it."""

    target: str
    chains: tuple[Chain, ...]
    assets: tuple[str, ...]
    unproven: tuple[str, ...] = ()
    notes: tuple[str, ...] = field(default=())

    def as_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "assets": list(self.assets),
            "chains": [c.as_dict() for c in self.chains],
            "unproven": list(self.unproven),
            "notes": list(self.notes),
        }

    def first(self) -> Chain | None:
        return self.chains[0] if self.chains else None


def _severity(score: int) -> str:
    for threshold, label in _SEVERITY_BY_SCORE:
        if score >= threshold:
            return label
    return "low"


def _asset_from_name(*names: str) -> str:
    haystack = " ".join(n.lower() for n in names if n)
    for hint, asset in _PROVIDER_ASSET_HINTS:
        if hint in haystack:
            return asset
    return "unknown"


def _asset_from_paths(paths: Iterable[str]) -> str | None:
    joined = " ".join(paths).lower()
    for hint, asset in _PATH_ASSET_HINTS:
        if hint in joined:
            return asset
    return None


def _sub_score(asset: str, sink: str, control: str) -> int:
    value = ASSET_VALUE.get(asset, 1)
    power = SINK_POWER.get(sink, 1)
    control_factor = {"external": 1.0, "partial": 0.8, "none": 0.4}.get(control, 0.8)
    return max(1, round(value * power * control_factor))


def _chain_from_surface(surface: Surface, index: int, priors: ShapePriors | None = None) -> Chain:
    score = _sub_score(surface.asset, surface.sink, surface.control)
    cost = {
        "provider_read": 10,
        "deeplink_entry": 10,
        "receiver_action": 12,
        "service_action": 15,
        "webview_load_from_external_input": 25,
        "intent_redirection": 35,
        "file_path_from_external_input": 30,
        "raw_sql_from_external_input": 30,
        "command_execution_from_external_input": 40,
        "weak_crypto": 60,
    }.get(surface.sink, 30)
    # A precondition the attacker does not already satisfy lowers likelihood.
    likelihood = max(20, 90 - 25 * len(surface.preconditions))
    if surface.control == "partial":
        likelihood = max(20, likelihood - 15)
    elif surface.control == "none":
        likelihood = max(10, likelihood - 40)
    return Chain(
        chain_id=f"CH{index:02d}",
        steps=(
            surface.boundary,
            f"sink: {surface.sink}",
            f"asset: {surface.asset}",
        ),
        boundary=surface.boundary,
        sink=surface.sink,
        asset=surface.asset,
        impact_score=ASSET_VALUE.get(surface.asset, 1) * SINK_POWER.get(surface.sink, 1),
        likelihood=likelihood,
        cost_minutes=cost,
        severity=_severity(score),
        rationale=(
            f"{surface.boundary} reaches {surface.sink} and exposes {surface.asset} "
            f"(control={surface.control}"
            + (f", preconditions={len(surface.preconditions)}" if surface.preconditions else "")
            + ")."
        ),
        cheapest_probe="",  # filled by the surface builders, which know the syntax
        kill_criteria=(),
        evidence=surface.evidence,
        platform=surface.platform,
        control=surface.control,
        prior_weight=priors.weight_for_surface(surface) if priors and priors.available else 1.0,
    )


def _with_probe(chain: Chain, probe: str, kill: tuple[str, ...]) -> Chain:
    return Chain(
        chain_id=chain.chain_id,
        steps=chain.steps,
        boundary=chain.boundary,
        sink=chain.sink,
        asset=chain.asset,
        impact_score=chain.impact_score,
        likelihood=chain.likelihood,
        cost_minutes=chain.cost_minutes,
        severity=chain.severity,
        rationale=chain.rationale,
        cheapest_probe=probe,
        kill_criteria=kill,
        evidence=chain.evidence,
        platform=chain.platform,
        control=chain.control,
        prior_weight=chain.prior_weight,
    )


# ------------------------------------------------------------------ android
def _provider_surfaces(
    report: ApkStaticReport, reachability: ReachabilityResult | None
) -> list[tuple[Surface, str, tuple[str, ...]]]:
    """Exported providers, with the data class guessed from name and paths."""
    sinks_by_component: dict[str, set[str]] = {}
    if reachability is not None:
        for signal in reachability.signals:
            sinks_by_component.setdefault(signal.component, set()).add(signal.sink)

    surfaces: list[tuple[Surface, str, tuple[str, ...]]] = []
    for component in report.components:
        if component.kind != "provider" or not component.exported:
            continue
        if component.permission or component.read_permission or component.write_permission:
            continue
        for authority in component.authorities:
            asset = _asset_from_name(component.name, authority)
            paths = [str(p.get("path") or "") for p in component.path_permissions]
            asset = _asset_from_paths(paths) or asset
            surface = Surface(
                boundary=f"exported ContentProvider {authority}",
                sink="provider_read",
                asset=asset,
                component=component.name,
                evidence=(
                    f"authorities={authority}",
                    f"grantUriPermissions={component.grant_uri_permissions}",
                    f"path_permissions={len(component.path_permissions)}",
                ),
            )
            granted = component.grant_uri_permissions is True
            probe = f"adb shell content query --uri content://{authority}/"
            kill: tuple[str, ...] = (
                "SecurityException / permission denial returned",
                "rows returned belong only to the calling app (no cross-app data)",
                "provider is a FileProvider rooted at a public cache directory",
            )
            if granted:
                kill = (*kill, "URI grant requires a signature-level permission")
            surfaces.append((surface, probe, kill))
    return surfaces


def _redirection_surfaces(
    report: ApkStaticReport, reachability: ReachabilityResult | None
) -> list[tuple[Surface, str, tuple[str, ...]]]:
    """Exported components that re-dispatch attacker-supplied intents."""
    if reachability is None:
        return []
    providers = [c for c in report.components if c.kind == "provider" and c.exported]
    target_hint = providers[0].authorities[0] if providers else None
    surfaces: list[tuple[Surface, str, tuple[str, ...]]] = []
    for signal in reachability.signals:
        if signal.sink != "intent_redirection":
            continue
        asset = _asset_from_name(target_hint or "", signal.component)
        boundary = f"exported {signal.component_kind} {signal.component}"
        surface = Surface(
            boundary=boundary,
            sink="intent_redirection",
            asset=asset,
            component=signal.component,
            evidence=signal.evidence[:3],
            preconditions=("a protected component must exist in-app to pivot into",),
        )
        probe = (
            f"adb shell am start -n {report.package_name}/{signal.component} "
            '--es android.intent.extra.INTENT "..."'
        )
        kill = (
            "the forwarded Intent is rebuilt from scratch instead of passed through",
            "the target component is itself exported (no privilege gained)",
            "the activity requires a permission the attacker cannot hold",
        )
        if target_hint:
            probe = (
                f"adb shell am start -n {report.package_name}/{signal.component} "
                f"-d 'content://{target_hint}/'"
            )
        surfaces.append((surface, probe, kill))
    return surfaces


def _webview_surfaces(
    report: ApkStaticReport, reachability: ReachabilityResult | None
) -> list[tuple[Surface, str, tuple[str, ...]]]:
    if reachability is None:
        return []
    surfaces: list[tuple[Surface, str, tuple[str, ...]]] = []
    for signal in reachability.signals:
        if signal.sink != "webview_load_from_external_input":
            continue
        surface = Surface(
            boundary=f"exported {signal.component_kind} {signal.component}",
            sink="webview_load_from_external_input",
            asset="session_token",
            component=signal.component,
            evidence=signal.evidence[:2],
        )
        probe = (
            f"adb shell am start -n {report.package_name}/{signal.component} "
            '--es url "javascript:document.title=document.domain"'
        )
        kill = (
            "the URL is validated against an allow-list before loadUrl",
            "the WebView has JavaScript disabled",
            "the loaded page cannot reach an authenticated API (no session cookie)",
        )
        surfaces.append((surface, probe, kill))
    return surfaces


def _deeplink_surfaces(report: ApkStaticReport) -> list[tuple[Surface, str, tuple[str, ...]]]:
    surfaces: list[tuple[Surface, str, tuple[str, ...]]] = []
    for component in report.components:
        if not component.exported:
            continue
        for intent_filter in component.intent_filters:
            if "android.intent.action.VIEW" not in intent_filter.actions:
                continue
            for uri in intent_filter.deeplink_uris:
                if not uri.startswith(("http://", "https://", "app://")):
                    continue
                asset = _asset_from_name(component.name, uri)
                surface = Surface(
                    boundary=f"deep link {uri} → {component.name}",
                    sink="deeplink_entry",
                    asset=asset,
                    component=component.name,
                    evidence=(f"autoVerify={intent_filter.auto_verify}",),
                    control="partial",
                )
                probe = f"adb shell am start -W -a android.intent.action.VIEW -d '{uri}'"
                kill = (
                    "the link only opens a static screen with no state change",
                    "the activity requires an authenticated session for the victim",
                    "the flow re-authenticates the user before any sensitive action",
                )
                surfaces.append((surface, probe, kill))
    return surfaces


def _receiver_surfaces(report: ApkStaticReport) -> list[tuple[Surface, str, tuple[str, ...]]]:
    surfaces: list[tuple[Surface, str, tuple[str, ...]]] = []
    for component in report.components:
        if component.kind not in ("receiver", "service") or not component.exported:
            continue
        if component.permission:
            continue
        sink = "receiver_action" if component.kind == "receiver" else "service_action"
        asset = _asset_from_name(component.name)
        surface = Surface(
            boundary=f"exported {component.kind} {component.name}",
            sink=sink,
            asset=asset,
            component=component.name,
            evidence=(f"permission={component.permission or 'none'}",),
            control="partial",
        )
        command = "broadcast" if component.kind == "receiver" else "startservice"
        probe = f"adb shell am {command} -n {report.package_name}/{component.name}"
        kill = (
            "the component rejects the caller via getCallingUid/PackageManager check",
            "the action only refreshes non-sensitive cached state",
            "the component is disabled outside a signed build",
        )
        surfaces.append((surface, probe, kill))
    return surfaces


_DESKTOP_PROBES: dict[str, tuple[str, tuple[str, ...]]] = {
    "command_execution_from_external_input": (
        "Open the packaged app, find the Window that carries the weakness, and drive the same "
        "input from the renderer DevTools console (`require('child_process').execSync('id')`, or "
        "the exposed bridge call) with no local file involved.",
        (
            "the window only ever loads bundled local files and no navigation to remote or "
            "attacker-influenced content is possible",
            "the privileged flag is set on a window whose renderer cannot be reached by attacker "
            "content",
        ),
    ),
    "service_action": (
        "From a renderer that the app itself can be made to load, call one sender-unchecked IPC "
        "channel and observe whether the main process performs the privileged action.",
        (
            "every handler independently validates its arguments against an allow-list",
            "the handler exists but performs no privileged operation",
        ),
    ),
    "receiver_action": (
        "From a page on a different origin, issue a simple POST to the loopback port while the "
        "app runs, and check whether the app acts on it without a token.",
        (
            "the server requires a per-session bearer token or an Origin it validates",
            "the server only serves static assets and mutates nothing",
        ),
    ),
    "deeplink_entry": (
        "Launch `scheme://payload` from a terminal with an argument shaped like a flag injection "
        "and observe how argv is parsed.",
        (
            "argv is length- and charset-validated before reaching a privileged call",
            "the handler only opens a fixed local window",
        ),
    ),
}

_DEFAULT_DESKTOP_PROBE = (
    "Reproduce the boundary from the running app, not from the bundle: the static finding only "
    "names a capability, and the probe must show attacker input reaching it.",
    (
        "no attacker-controlled input reaches the boundary",
        "the capability is documented behaviour that the user already authorised",
    ),
)


def build_chain_plan(
    report: ApkStaticReport | None = None,
    reachability: ReachabilityResult | None = None,
    *,
    extra_surfaces: Iterable[Surface] = (),
    target: str | None = None,
    limit: int = 8,
    priors: ShapePriors | None = None,
) -> ChainPlan:
    """Build and rank the hypothesis board for one Android target.

    ``extra_surfaces`` lets a desktop (or any other) analyzer contribute to the
    same ranking without this module knowing about Electron. Pass ``report=None``
    for a desktop-only plan.
    """
    builders = (
        (
            _provider_surfaces(report, reachability),
            _redirection_surfaces(report, reachability),
            _webview_surfaces(report, reachability),
            _deeplink_surfaces(report),
            _receiver_surfaces(report),
        )
        if report is not None
        else ()
    )
    ranked: list[Chain] = []
    index = 0
    for group in builders:
        for surface, probe, kill in group:
            index += 1
            ranked.append(_with_probe(_chain_from_surface(surface, index, priors), probe, kill))
    for surface in extra_surfaces:
        index += 1
        chain = _chain_from_surface(surface, index, priors)
        probe, kill = _DESKTOP_PROBES.get(surface.sink, _DEFAULT_DESKTOP_PROBE)
        ranked.append(
            _with_probe(
                chain,
                f"# {surface.platform} probe for {surface.boundary}\n{probe}",
                kill,
            )
        )

    ranked.sort(key=lambda c: (-c.priority, -c.impact_score, c.cost_minutes))

    assets = sorted({c.asset for c in ranked}, key=lambda a: -ASSET_VALUE.get(a, 1))
    unproven: list[str] = []
    if report is None:
        unproven.append(
            "desktop-only plan: surfaces come from the Electron bundle, so every chain still "
            "needs a runtime probe before it may be written into a report."
        )
    elif reachability is None:
        unproven.append(
            "reachability not analysed: chains rely on manifest facts only. Run "
            "mobile_reachability (needs jadx) before trusting sink-level chains."
        )
    elif not reachability.available:
        unproven.append(f"reachability unavailable: {reachability.reason}")
    elif reachability.unresolved_components:
        unproven.append(
            "no decompiled source for: " + ", ".join(reachability.unresolved_components[:5])
        )
    notes = []
    if priors is not None:
        notes.append(
            f"shape priors: {priors.reason}"
            if priors.available
            else f"shape priors unavailable, ranking is pure heuristic: {priors.reason}"
        )
    if not ranked:
        notes.append(
            "no chain survived the static pass. Either the app has no exported surface "
            "worth a report, or the surface hides in native/Flutter code — say which, "
            "and move to a different target rather than widening the scan."
        )
    return ChainPlan(
        target=target or (report.package_name if report is not None else "desktop target"),
        chains=tuple(ranked[:limit]),
        assets=tuple(assets),
        unproven=tuple(unproven),
        notes=tuple(notes),
    )


def summarise_plan(plan: ChainPlan) -> dict[str, Any]:
    """Compact counts for coverage entries and report preambles."""
    by_severity: dict[str, int] = {}
    for chain in plan.chains:
        by_severity[chain.severity] = by_severity.get(chain.severity, 0) + 1
    return {
        "target": plan.target,
        "chains": len(plan.chains),
        "by_severity": by_severity,
        "top_priority": plan.chains[0].priority if plan.chains else None,
        "assets": list(plan.assets),
    }
