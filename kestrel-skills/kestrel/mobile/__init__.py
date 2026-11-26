"""Android static and runtime analysis (vendored from the Strix/Kestrel engine).

Nothing here executes the target app. Static analysis states what the manifest
declares and marks every code-flow claim ``needs_reachability``; runtime analysis
requires ``KESTREL_MOBILE_EXECUTE=1`` and a real device.
"""

from __future__ import annotations

from kestrel.mobile.apk_static import (
    ApkStaticReport,
    Component,
    RiskSignal,
    analyze_apk,
)
from kestrel.mobile.axml import AxmlError, AxmlNode, parse_manifest_bytes
from kestrel.mobile.dex import DexLookupError, decompile_class
from kestrel.mobile.intent_fuzz import ProbeCase, build_probe_cases, write_probe_script

__all__ = [
    "ApkStaticReport",
    "AxmlError",
    "AxmlNode",
    "Component",
    "DexLookupError",
    "ProbeCase",
    "RiskSignal",
    "analyze_apk",
    "build_probe_cases",
    "decompile_class",
    "parse_manifest_bytes",
    "write_probe_script",
]
