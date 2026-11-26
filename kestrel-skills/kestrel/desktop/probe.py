"""Desktop runtime probes: turn an observation into a verdict, or refuse to.

The static pass in :mod:`kestrel.desktop.electron_app` produces *configuration
facts*. This module produces the one thing a report needs: an observation made
inside the running application, quoted, repeatable.

Verdict semantics mirror :mod:`kestrel.mobile.evidence` on purpose — a
``CONFIRMED`` from either platform means the same thing to the advisor:

* ``CONFIRMED``   the capability was exercised and the output is quoted.
* ``REFUTED``     the check ran and the capability was absent.
* ``NEEDS_MORE_EVIDENCE`` the probe could not reach a state that answers the question.
* ``UNAVAILABLE`` nothing was attempted (no build, no permission, flag unset).

Two guards keep this from becoming a false-positive factory:

* **The execute flag is mandatory.** Without ``KESTREL_DESKTOP_EXECUTE=1`` this
  module returns ``UNAVAILABLE`` and a reason. Running an untrusted binary is a
  decision the operator makes, not something a scan does quietly.
* **A capability is shown by using it, not by naming it.** ``typeof require`` is
  a hint; ``require('os').platform()`` returning a real platform string is proof
  that the renderer holds Node, because a shim cannot answer with the host's
  kernel name.
"""

from __future__ import annotations

import contextlib
import json
import os
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from kestrel.desktop.cdp import CdpError, CdpSession, pick_page, wait_for_targets
from kestrel.env import flag

ProbeStatus = Literal["CONFIRMED", "REFUTED", "NEEDS_MORE_EVIDENCE", "UNAVAILABLE"]

EXECUTE_ENV = "KESTREL_DESKTOP_EXECUTE"
LEGACY_EXECUTE_ENV = "STRYX_DESKTOP_EXECUTE"

#: Side-effect-free expressions used to prove real Node access in a renderer.
_NODE_WITNESS = (
    "JSON.stringify({"
    "require: typeof require,"
    "process: typeof process,"
    "platform: (function(){try{return require('os').platform()}catch(e){return 'ERR'}})(),"
    "uid: (function(){try{return require('fs').statSync('/proc/self').uid}catch(e){return null}})()"
    "})"
)

_BRIDGE_WITNESS = (
    "JSON.stringify(Object.keys(window).filter(function(k){"
    "var v=window[k];return v&&(typeof v==='object'||typeof v==='function')"
    "&&(typeof v.invoke==='function'||typeof v.send==='function')}))"
)


@dataclass(frozen=True)
class ProbeObservation:
    """One probe's outcome, with everything a reviewer needs to re-run it."""

    probe_id: str
    status: ProbeStatus
    question: str
    expression: str = ""
    observation: str = ""
    target_url: str = ""
    port: int | None = None
    reason: str = ""
    checked_at: str = ""

    @property
    def confirmed(self) -> bool:
        return self.status == "CONFIRMED"

    def as_dict(self) -> dict[str, Any]:
        return {
            "probe_id": self.probe_id,
            "status": self.status,
            "question": self.question,
            "expression": self.expression,
            "observation": self.observation,
            "target_url": self.target_url,
            "port": self.port,
            "reason": self.reason,
            "checked_at": self.checked_at,
        }


def execution_enabled() -> bool:
    """True only when the operator explicitly allowed running the target."""
    return flag("DESKTOP_EXECUTE") or os.environ.get(LEGACY_EXECUTE_ENV, "").strip() == "1"


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _unavailable(probe_id: str, question: str, reason: str) -> ProbeObservation:
    return ProbeObservation(
        probe_id=probe_id,
        status="UNAVAILABLE",
        question=question,
        reason=reason,
        checked_at=_now(),
    )


def probe_renderer_node(
    port: int,
    *,
    url_contains: str | None = None,
    deadline_seconds: float = 20.0,
    require_execute_flag: bool = True,
) -> ProbeObservation:
    """Does the renderer of the running app hold Node.js?

    ``CONFIRMED`` requires both ``typeof require === 'function'`` and a real
    answer from ``require('os').platform()``; either alone is a hint, not proof.
    """
    question = "Can page content in this window reach Node.js (require/process)?"
    if require_execute_flag and not execution_enabled():
        return _unavailable(
            "desktop_renderer_node",
            question,
            f"running the target is opt-in: set {EXECUTE_ENV}=1 to allow it",
        )
    try:
        targets = wait_for_targets(port, deadline_seconds=deadline_seconds)
        target = pick_page(targets, url_contains)
    except CdpError as exc:
        return ProbeObservation(
            probe_id="desktop_renderer_node",
            status="NEEDS_MORE_EVIDENCE",
            question=question,
            port=port,
            reason=str(exc),
            checked_at=_now(),
        )
    try:
        with CdpSession(target.ws_url) as session:
            raw = session.evaluate(_NODE_WITNESS)
    except CdpError as exc:
        return ProbeObservation(
            probe_id="desktop_renderer_node",
            status="NEEDS_MORE_EVIDENCE",
            question=question,
            expression=_NODE_WITNESS,
            target_url=target.url,
            port=port,
            reason=str(exc),
            checked_at=_now(),
        )
    try:
        observed = json.loads(raw) if isinstance(raw, str) else {}
    except json.JSONDecodeError:
        observed = {}
    has_require = observed.get("require") == "function"
    platform = observed.get("platform")
    real_node = has_require and isinstance(platform, str) and platform not in ("ERR", "")
    return ProbeObservation(
        probe_id="desktop_renderer_node",
        status="CONFIRMED" if real_node else "REFUTED",
        question=question,
        expression=_NODE_WITNESS,
        observation=(raw if isinstance(raw, str) else str(raw))[:400],
        target_url=target.url,
        port=port,
        reason=(
            f"require={observed.get('require')} platform={platform!r}" if not real_node else ""
        ),
        checked_at=_now(),
    )


def probe_preload_bridge(
    port: int,
    *,
    url_contains: str | None = None,
    deadline_seconds: float = 20.0,
    require_execute_flag: bool = True,
) -> ProbeObservation:
    """Does the page see a bridge object that forwards to IPC?"""
    question = "Does the page hold a bridge object exposing invoke/send (IPC reach)?"
    if require_execute_flag and not execution_enabled():
        return _unavailable(
            "desktop_preload_bridge",
            question,
            f"running the target is opt-in: set {EXECUTE_ENV}=1 to allow it",
        )
    try:
        targets = wait_for_targets(port, deadline_seconds=deadline_seconds)
        target = pick_page(targets, url_contains)
        with CdpSession(target.ws_url) as session:
            raw = session.evaluate(_BRIDGE_WITNESS)
    except CdpError as exc:
        return ProbeObservation(
            probe_id="desktop_preload_bridge",
            status="NEEDS_MORE_EVIDENCE",
            question=question,
            expression=_BRIDGE_WITNESS,
            port=port,
            reason=str(exc),
            checked_at=_now(),
        )
    bridges: list[str] = []
    if isinstance(raw, str):
        with contextlib.suppress(json.JSONDecodeError):
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                bridges = [str(item) for item in parsed]
    return ProbeObservation(
        probe_id="desktop_preload_bridge",
        status="CONFIRMED" if bridges else "REFUTED",
        question=question,
        expression=_BRIDGE_WITNESS,
        observation=(raw if isinstance(raw, str) else str(raw))[:400],
        target_url=target.url,
        port=port,
        reason="" if bridges else "no window property forwards invoke/send",
        checked_at=_now(),
    )


def retry_probe(
    probe: Any,
    *,
    attempts: int = 2,
    delay_seconds: float = 1.0,
    **kwargs: Any,
) -> ProbeObservation:
    """Run a probe until it stops returning ``NEEDS_MORE_EVIDENCE``.

    A single miss is not a refutation: electron windows load asynchronously, so a
    probe that races the load must be retried before any verdict is recorded.
    """
    result: ProbeObservation | None = None
    for attempt in range(max(1, attempts)):
        result = probe(**kwargs)
        if result.status != "NEEDS_MORE_EVIDENCE":
            return result
        if attempt + 1 < attempts:
            time.sleep(delay_seconds)
    assert result is not None
    return result


__all__ = [
    "EXECUTE_ENV",
    "ProbeObservation",
    "ProbeStatus",
    "execution_enabled",
    "probe_preload_bridge",
    "probe_renderer_node",
    "retry_probe",
]
