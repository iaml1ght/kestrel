"""Environment flags, with a compatibility lane for the old ``STRYX_*`` names.

Every destructive or observing capability in this bundle is opt-in through an
environment variable. That is deliberate: an agent that can run probes on a
physical device or a packaged desktop app must be told to, by a human, in a
place that survives a prompt injection. Flags are read here so the same policy
is applied by the CLI, the library, and the vendored analyzers.
"""

from __future__ import annotations

import os

_LEGACY_PREFIX = "STRYX_"


def value(name: str, default: str = "") -> str:
    """Read ``KESTREL_<name>`` then the legacy ``STRYX_<name>``, then default."""
    for key in (f"KESTREL_{name}", f"{_LEGACY_PREFIX}{name}"):
        raw = os.environ.get(key, "").strip()
        if raw:
            return raw
    return default


def flag(name: str, *, default: bool = False) -> bool:
    """True only for an explicit ``1``/``true``/``yes``/``on``."""
    raw = value(name).lower()
    if not raw:
        return default
    return raw in {"1", "true", "yes", "on"}


def describe(name: str) -> str:
    """One-line human phrasing used in refusal messages."""
    return f"{name}=1"
