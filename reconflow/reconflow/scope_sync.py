"""Sync scope.toml to Kestrel, Caido, Burp Suite, and Gatekeeper scope files."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .core import Config, Pattern, utcnow


def _kestrel_pattern(pattern: Pattern) -> str:
    if pattern.kind == "wildcard":
        return f"*.{pattern.value}"
    return pattern.value


def _caido_pattern(pattern: Pattern) -> str:
    if pattern.kind == "wildcard":
        return f"*.{pattern.value}"
    return pattern.value


def _burp_rule(pattern: Pattern) -> dict[str, Any]:
    escaped = re.escape(pattern.value)
    if pattern.kind == "wildcard":
        host_regex = rf"^.+\.{escaped}$"
    else:
        host_regex = rf"^{escaped}$"
    return {
        "enabled": True,
        "host": host_regex,
        "protocol": "any",
    }


def build_kestrel_scope(config: Config) -> dict[str, Any]:
    return {
        "program": config.scope.program,
        "in_scope": [_kestrel_pattern(p) for p in config.scope.include],
        "out_of_scope": [_kestrel_pattern(p) for p in config.scope.exclude],
        "note": f"synced from {config.source_path}" if config.source_path else "synced from scope.toml",
        "written_at": utcnow(),
    }


def build_caido_scope(config: Config) -> dict[str, Any]:
    return {
        "name": config.scope.program,
        "allowlist": [_caido_pattern(p) for p in config.scope.include],
        "denylist": [_caido_pattern(p) for p in config.scope.exclude],
    }


def build_burp_scope(config: Config) -> dict[str, Any]:
    return {
        "target": {
            "scope": {
                "advanced_mode": True,
                "include": [_burp_rule(p) for p in config.scope.include],
                "exclude": [_burp_rule(p) for p in config.scope.exclude],
            }
        }
    }


def build_gatekeeper_scope(config: Config) -> dict[str, Any]:
    return {
        "program": config.scope.program,
        "authorized": config.scope.authorized,
        "allow_private": config.scope.allow_private,
        "enforce_ips": config.scope.enforce_ips,
        "include": [
            {"raw": p.raw, "kind": p.kind, "value": p.value}
            for p in config.scope.include
        ],
        "exclude": [
            {"raw": p.raw, "kind": p.kind, "value": p.value}
            for p in config.scope.exclude
        ],
        "identity": {
            "user_agent": config.identity.user_agent or config.run.user_agent,
            "headers": config.identity.header_dict(config.run.user_agent),
        },
        "rate_limit": {
            "requests_per_second": config.rate_limit.requests_per_second,
            "burst": config.rate_limit.burst,
        },
        "generated_at": utcnow(),
    }


def sync_scope(config: Config, out_dir: str | Path) -> dict[str, Path]:
    """Write kestrel, caido, burp, and gatekeeper scope files into out_dir."""
    target = Path(out_dir).expanduser().resolve()
    target.mkdir(parents=True, exist_ok=True)
    outputs = {
        "kestrel": (target / "kestrel-scope.json", build_kestrel_scope(config)),
        "caido": (target / "caido-scope.json", build_caido_scope(config)),
        "burp": (target / "burp-scope.json", build_burp_scope(config)),
        "gatekeeper": (target / "gatekeeper-scope.json", build_gatekeeper_scope(config)),
    }
    written: dict[str, Path] = {}
    for key, (path, payload) in outputs.items():
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        written[key] = path
    return written
