"""Electron/desktop static triage and runtime proof (vendored from Strix/Kestrel)."""

from __future__ import annotations

from kestrel.desktop.asar import AsarArchive, AsarError, find_app_asar
from kestrel.desktop.electron_app import DesktopFinding, DesktopReport, analyze_electron

__all__ = [
    "AsarArchive",
    "AsarError",
    "DesktopFinding",
    "DesktopReport",
    "analyze_electron",
    "find_app_asar",
]
