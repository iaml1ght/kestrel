"""CSV scope importer for bug bounty platforms (HackerOne, Bugcrowd, Intigriti, YesWeHack, generic).

Generates a fail-closed draft ``scope.toml`` (always ``authorized = false``) and surfaces
free-text instruction warnings, path restrictions, and non-web assets for operator review.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .core import ConfigError, load_config, normalize_host, parse_pattern, utcnow
from .scope_sync import sync_scope

_TRUE_TOKENS = {"true", "yes", "1", "y", "in_scope", "in-scope", "in scope", "eligible", "active"}
_FALSE_TOKENS = {"false", "no", "0", "n", "out_of_scope", "out-of-scope", "out of scope", "excluded", "ineligible"}

_NON_WEB_TYPES = {
    "google_play_app_id",
    "apple_store_app_id",
    "android",
    "ios",
    "mobile",
    "source_code",
    "executable",
    "hardware",
    "smart_contract",
    "downloadable_executables",
    "other",
}

_WARNING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("prohibition", re.compile(r"\b(do not|don't|never|avoid|prohibited|forbidden|not allowed)\b", re.I)),
    ("automation_rule", re.compile(r"\b(no automated|automated scan|scanner|rate[- ]?limit|requests? per|rps|throttle)\b", re.I)),
    ("identity_header", re.compile(r"\b(header|user-agent|x-bug-bounty|wearehackerone|bugcrowdninja|email)\b", re.I)),
    ("sensitive_surface", re.compile(r"\b(billing|payment|checkout|production|prod only|staging|vpn|delete|dos|ddos|brute)\b", re.I)),
)


@dataclass(slots=True)
class ImportedScope:
    program: str
    platform: str
    include: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    non_web: list[dict[str, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    rows_total: int = 0
    rows_in_scope: int = 0
    rows_out_of_scope: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "program": self.program,
            "platform": self.platform,
            "include": list(self.include),
            "exclude": list(self.exclude),
            "non_web": list(self.non_web),
            "warnings": list(self.warnings),
            "rows_total": self.rows_total,
            "rows_in_scope": self.rows_in_scope,
            "rows_out_of_scope": self.rows_out_of_scope,
        }


def _pick_col(row: dict[str, str], candidates: tuple[str, ...]) -> str:
    for key in candidates:
        if key in row and row[key] is not None:
            val = str(row[key]).strip()
            if val:
                return val
    return ""


def _parse_bool(raw: str) -> bool | None:
    low = (raw or "").strip().lower()
    if not low:
        return None
    if low in _TRUE_TOKENS:
        return True
    if low in _FALSE_TOKENS:
        return False
    return None


def _detect_platform(headers: set[str], explicit: str = "") -> str:
    if explicit and explicit != "auto":
        return explicit.strip().lower()
    if {"identifier", "eligible_for_submission"}.issubset(headers):
        return "hackerone"
    if {"target", "category"}.issubset(headers) or {"target", "in_scope"}.issubset(headers):
        return "bugcrowd"
    if "endpoint" in headers and ("impact" in headers or "bounty" in headers):
        return "intigriti"
    if "scope" in headers and "type" in headers:
        return "yeswehack"
    return "generic"


def _normalise_target_entry(raw: str) -> tuple[str | None, list[str]]:
    """Extract a reconflow-compatible host/wildcard/IP entry from a CSV identifier."""
    notes: list[str] = []
    text = (raw or "").strip()
    if not text:
        return None, notes

    # Strip trailing wildcard path like https://api.example.com/v1/* or example.com/app/*
    if "://" in text:
        parts = urlsplit(text)
        host = (parts.hostname or "").strip().lower()
        if parts.path and parts.path not in ("/", "/*"):
            notes.append(f"path-scoped entry {text!r} normalised to host {host!r}; verify path boundaries manually")
        text = host
    else:
        if "/" in text:
            # Check if it's a CIDR block first
            try:
                net = ipaddress.ip_network(text, strict=False)
                if net.prefixlen == net.max_prefixlen:
                    return str(net.network_address), notes
                notes.append(f"CIDR block {text!r} skipped from host allowlist (review separately for IP/nmap scope)")
                return None, notes
            except ValueError:
                host_part, path_part = text.split("/", 1)
                if path_part and path_part != "*":
                    notes.append(f"path-scoped entry {text!r} normalised to host {host_part!r}; verify path boundaries manually")
                text = host_part.strip()

    # Strip port if present (host:port)
    if text.count(":") == 1 and not text.startswith("["):
        host_only, port_part = text.split(":", 1)
        if port_part.isdigit():
            text = host_only

    # Reject non-host identifiers (mobile bundle IDs without scheme, glob inside label, spaces)
    if any(ch.isspace() for ch in text):
        notes.append(f"skipped entry with whitespace: {raw!r}")
        return None, notes

    if text.startswith("*."):
        base = normalize_host(text[2:])
        if not base or "." not in base or "*" in base:
            notes.append(f"skipped invalid wildcard entry: {raw!r}")
            return None, notes
        entry = f"*.{base}"
    else:
        if "*" in text:
            notes.append(f"skipped unsupported mid-label wildcard {raw!r}; expand manually")
            return None, notes
        host = normalize_host(text)
        if not host:
            notes.append(f"skipped unparseable entry: {raw!r}")
            return None, notes
        try:
            ipaddress.ip_address(host)
            entry = host
        except ValueError:
            if "." not in host:
                notes.append(f"skipped non-FQDN identifier: {raw!r}")
                return None, notes
            entry = host

    # Final validation through reconflow's own pattern parser
    try:
        parse_pattern(entry)
    except ConfigError as exc:
        notes.append(f"skipped invalid scope pattern {raw!r}: {exc}")
        return None, notes
    return entry, notes


def parse_scope_csv(
    csv_text: str,
    *,
    program: str,
    platform: str = "auto",
    include_non_bounty: bool = False,
) -> ImportedScope:
    """Parse a bug bounty CSV scope export into an ``ImportedScope`` summary."""
    cleaned = csv_text.lstrip("\ufeff")
    reader = csv.DictReader(io.StringIO(cleaned))
    if not reader.fieldnames:
        raise ConfigError("CSV has no header row")

    header_map = {h.strip().lower(): h for h in reader.fieldnames if h}
    detected = _detect_platform(set(header_map.keys()), explicit=platform)
    result = ImportedScope(program=program.strip() or "imported-program", platform=detected)

    seen_include: set[str] = set()
    seen_exclude: set[str] = set()

    for raw_row in reader:
        row = {k.strip().lower(): (v or "").strip() for k, v in raw_row.items() if k}
        identifier = _pick_col(
            row,
            ("identifier", "asset_identifier", "target", "endpoint", "domain", "host", "url", "asset", "scope"),
        )
        if not identifier:
            continue
        result.rows_total += 1

        asset_type = _pick_col(row, ("asset_type", "type", "category", "asset_category")).lower()
        instruction = _pick_col(row, ("instruction", "instructions", "notes", "description", "details", "comment"))

        elig_sub = _parse_bool(_pick_col(row, ("eligible_for_submission", "in_scope", "in-scope", "eligible", "status")))
        elig_bounty = _parse_bool(_pick_col(row, ("eligible_for_bounty", "bounty", "paid")))

        # Check instruction text for operator-review warnings
        if instruction:
            matched_tags = [tag for tag, pat in _WARNING_PATTERNS if pat.search(instruction)]
            if matched_tags:
                snippet = instruction.replace("\n", " ")[:180]
                result.warnings.append(f"[{','.join(matched_tags)}] {identifier}: {snippet}")

        # Explicitly out-of-scope row
        is_excluded = (elig_sub is False) or ("out_of_scope" in asset_type) or ("out-of-scope" in asset_type)
        if not is_excluded and elig_bounty is False and not include_non_bounty:
            result.warnings.append(
                f"[non_bounty] {identifier}: eligible_for_bounty=false (excluded by default; pass --include-non-bounty to include)"
            )
            is_excluded = True

        # Non-web asset types (mobile, source code, hardware, etc.)
        if asset_type in _NON_WEB_TYPES:
            result.non_web.append({
                "identifier": identifier,
                "asset_type": asset_type,
                "in_scope": "false" if is_excluded else "true",
                "instruction": instruction[:160],
            })
            if is_excluded:
                result.rows_out_of_scope += 1
            else:
                result.rows_in_scope += 1
            continue

        entry, notes = _normalise_target_entry(identifier)
        result.warnings.extend(notes)
        if not entry:
            result.non_web.append({
                "identifier": identifier,
                "asset_type": asset_type or "unparsed",
                "in_scope": "false" if is_excluded else "true",
                "instruction": instruction[:160],
            })
            if is_excluded:
                result.rows_out_of_scope += 1
            else:
                result.rows_in_scope += 1
            continue

        if is_excluded:
            result.rows_out_of_scope += 1
            if entry not in seen_exclude:
                seen_exclude.add(entry)
                result.exclude.append(entry)
        else:
            result.rows_in_scope += 1
            if entry not in seen_include:
                seen_include.add(entry)
                result.include.append(entry)

    # Exclude always wins: drop any entry from include that also appears in exclude
    if seen_exclude:
        result.include = [h for h in result.include if h not in seen_exclude]

    return result


def _toml_quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")
    return f'"{escaped}"'


def render_scope_toml(
    imported: ImportedScope,
    *,
    authorized_by: str = "REVIEW_REQUIRED: verify program policy before flipping authorized=true",
    requests_per_second: float = 3.0,
    user_agent: str = "reconflow/1.0 (+authorized-security-research)",
) -> str:
    """Render a fail-closed draft ``scope.toml`` (always ``authorized = false``)."""
    if not imported.include:
        raise ConfigError(
            f"CSV import for {imported.program!r} produced 0 in-scope web/IP entries "
            f"(non_web={len(imported.non_web)}, excluded={len(imported.exclude)})"
        )

    lines = [
        f"# Draft scope imported from {imported.platform} CSV at {utcnow()}",
        "# Review every warning below and verify against the live program page before setting authorized = true.",
    ]
    if imported.warnings:
        lines.append("#")
        lines.append("# IMPORT WARNINGS (HUMAN REVIEW REQUIRED):")
        for warn in imported.warnings[:30]:
            lines.append(f"#   - {warn.replace(chr(10), ' ')}")
    if imported.non_web:
        lines.append("#")
        lines.append("# NON-WEB / SKIPPED ASSETS (not placed in HTTP include):")
        for item in imported.non_web[:20]:
            lines.append(f"#   - [{item['asset_type']}] {item['identifier']} (in_scope={item['in_scope']})")

    include_list = ", ".join(_toml_quote(item) for item in imported.include)
    exclude_list = ", ".join(_toml_quote(item) for item in imported.exclude)

    lines.extend([
        "",
        "[program]",
        f"name = {_toml_quote(imported.program)}",
        f"platform = {_toml_quote(imported.platform)}",
        "# Fail-closed: stays false until explicitly approved by the operator.",
        "authorized = false",
        f"authorized_by = {_toml_quote(authorized_by)}",
        "",
        "[scope]",
        f"include = [{include_list}]",
        f"exclude = [{exclude_list}]",
        "allow_private = false",
        "enforce_ips = false",
        "",
        "[identity]",
        f"user_agent = {_toml_quote(user_agent)}",
        "headers = []",
        "",
        "[rate_limit]",
        f"requests_per_second = {float(requests_per_second):.1f}",
        "",
        "[run]",
        "workers = 12",
        "timeout = 12.0",
        f"requests_per_second = {float(requests_per_second):.1f}",
        "max_body_bytes = 262144",
        "max_probe_assets = 400",
        'db = "state.db"',
        'out = "recon-out"',
        "verify_tls = true",
        "",
        "[external]",
        "enabled = true",
        "crtsh = true",
        "subfinder = true",
        "httpx = true",
        "katana = true",
        "nuclei = true",
        "gau = false",
        'nuclei_tags = ["tech", "exposure", "misconfig"]',
        'nuclei_exclude_tags = ["intrusive", "fuzz", "brute-force", "dos", "default-login"]',
        "timeout = 300.0",
        "",
        "[chain]",
        "enabled = true",
        "max_requests = 40",
        'replay_headers = ["Authorization", "X-Api-Key"]',
        "",
    ])
    return "\n".join(lines)


def import_csv_to_session(
    csv_source: str | Path,
    *,
    program: str,
    out_dir: str | Path,
    platform: str = "auto",
    include_non_bounty: bool = False,
    requests_per_second: float = 3.0,
    is_raw_csv: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Parse CSV scope and scaffold a target session directory with a draft ``scope.toml``."""
    csv_text = str(csv_source) if is_raw_csv else Path(csv_source).expanduser().read_text(encoding="utf-8-sig")
    imported = parse_scope_csv(
        csv_text,
        program=program,
        platform=platform,
        include_non_bounty=include_non_bounty,
    )
    target_dir = Path(out_dir).expanduser()
    scope_path = target_dir / "scope.toml"
    if scope_path.exists() and not force:
        raise ConfigError(f"refusing to overwrite existing {scope_path}; pass force=True")

    toml_text = render_scope_toml(imported, requests_per_second=requests_per_second)
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / "packets").mkdir(exist_ok=True)
    (target_dir / "recon-out").mkdir(exist_ok=True)
    scope_path.write_text(toml_text, encoding="utf-8")

    # Validate generated TOML via reconflow's strict loader
    cfg = load_config(scope_path)
    summary = imported.to_dict()
    summary.update({
        "session_dir": str(target_dir.resolve()),
        "scope_path": str(scope_path.resolve()),
        "authorized": cfg.scope.authorized,
        "scope_hash": cfg.scope.fingerprint(),
        "imported_at": utcnow(),
    })
    summary_path = target_dir / "import-summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    summary["summary_path"] = str(summary_path.resolve())
    return summary


def approve_scope_file(
    config_path: str | Path,
    *,
    authorized_by: str,
    sync: bool = True,
) -> dict[str, Any]:
    """Explicitly flip ``authorized = true`` on a scope.toml and regenerate derived scope files."""
    if not (authorized_by or "").strip():
        raise ConfigError("authorized_by is required when approving a scope")
    path = Path(config_path).expanduser()
    if not path.is_file():
        raise ConfigError(f"scope file not found: {path}")

    raw = path.read_text(encoding="utf-8")
    if re.search(r"^\s*authorized\s*=\s*(true|false)\s*$", raw, re.M):
        updated = re.sub(r"^\s*authorized\s*=\s*(true|false)\s*$", "authorized = true", raw, count=1, flags=re.M)
    else:
        raise ConfigError(f"could not locate authorized = ... field in {path}")

    quoted_by = _toml_quote(authorized_by.strip())
    if re.search(r"^\s*authorized_by\s*=\s*.*$", updated, re.M):
        updated = re.sub(r"^\s*authorized_by\s*=\s*.*$", f"authorized_by = {quoted_by}", updated, count=1, flags=re.M)

    path.write_text(updated, encoding="utf-8")
    cfg = load_config(path)
    cfg.scope.check_authorised()

    synced: dict[str, str] = {}
    if sync:
        written = sync_scope(cfg, path.parent)
        synced = {k: str(v) for k, v in written.items()}

    return {
        "program": cfg.scope.program,
        "authorized": cfg.scope.authorized,
        "authorized_by": authorized_by.strip(),
        "scope_hash": cfg.scope.fingerprint(),
        "scope_path": str(path.resolve()),
        "synced_files": synced,
    }
