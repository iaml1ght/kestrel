"""Pure operational helpers for the full-lifecycle reconflow web UI.

All validation, redaction, TOML serialization, diffing, Markdown export,
instrument checks, and multi-pair triangle evaluation live here so they are
100% deterministic, stdlib-only, and unit-testable.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import tempfile
import tomllib
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .bridge import API_HINTS, load_jsonl
from .core import Config, ConfigError, load_config, normalize_host, parse_pattern
from .gatekeeper import SENSITIVE_HEADER_NAMES, redact_for_llm, redact_headers

VALID_METHODS = ("GET", "POST", "PUT")
LEDGER_STATUSES = ("NOT_TESTED", "CLEAN", "KILLED", "BLOCKED", "PROVEN", "OUT_OF_SCOPE")
WORKED_STATUSES = ("PROVEN", "KILLED", "CLEAN")


def parse_extra_headers(raw: str | dict[str, Any] | list[str] | None) -> dict[str, str]:
    """Parse extra HTTP headers from newline-delimited 'Name: Value' text, list, or dict."""
    if raw is None or raw == "":
        return {}
    out: dict[str, str] = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            name = str(k).strip()
            val = str(v).strip()
            if not name:
                raise ValueError("tên header không được để trống")
            if any(ch in name or ch in val for ch in ("\r", "\n")):
                raise ValueError(f"header {name!r} chứa ký tự xuống dòng không hợp lệ")
            out[name] = val
        return out
    lines = raw.splitlines() if isinstance(raw, str) else list(raw)
    for line in lines:
        item = str(line).strip()
        if not item:
            continue
        if ":" not in item:
            raise ValueError(f"header phải có dạng 'Name: Value', nhận: {item!r}")
        name, val = item.split(":", 1)
        name = name.strip()
        val = val.strip()
        if not name:
            raise ValueError(f"header thiếu tên: {item!r}")
        if any(ch in name or ch in val for ch in ("\r", "\n")):
            raise ValueError(f"header {name!r} chứa ký tự xuống dòng không hợp lệ")
        out[name] = val
    return out


def redact_headers_dict(headers: dict[str, Any] | None) -> dict[str, str]:
    """Redact Authorization, Cookie, and secret-shaped header values."""
    return redact_headers(headers or {})


def redact_exchange_row(row: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of an exchange log row safe for browser/LLM viewing."""
    body = str(row.get("response_body") or "")
    return {
        **row,
        "request_headers": redact_headers_dict(row.get("request_headers")),
        "response_headers": redact_headers_dict(row.get("response_headers")),
        "response_body": redact_for_llm(body),
    }


def _toml_str(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "")
    return f'"{escaped}"'


def _toml_list(items: list[str] | tuple[str, ...]) -> str:
    return "[" + ", ".join(_toml_str(str(x)) for x in items) + "]"


def config_to_dict(config: Config) -> dict[str, Any]:
    """Serialize Config into a structured JSON-safe dict for the Scope/Config UI."""
    raw_text = ""
    if config.source_path and config.source_path.is_file():
        raw_text = config.source_path.read_text(encoding="utf-8", errors="replace")
    platform = "local"
    authorized_by = ""
    if raw_text:
        try:
            parsed = tomllib.loads(raw_text)
            prog = parsed.get("program", {})
            if isinstance(prog, dict):
                platform = str(prog.get("platform", "local"))
                authorized_by = str(prog.get("authorized_by", ""))
        except tomllib.TOMLDecodeError:
            pass
    return {
        "source_path": str(config.source_path) if config.source_path else "",
        "scope_hash": config.scope.fingerprint(),
        "program": {
            "name": config.scope.program,
            "platform": platform,
            "authorized": config.scope.authorized,
            "authorized_by": authorized_by,
        },
        "scope": {
            "include": [p.raw for p in config.scope.include],
            "exclude": [p.raw for p in config.scope.exclude],
            "allow_private": config.scope.allow_private,
            "enforce_ips": config.scope.enforce_ips,
            "seed_domains": config.scope.seed_domains(),
            "seed_hosts": config.scope.seed_hosts(),
        },
        "identity": {
            "user_agent": config.identity.user_agent or config.run.user_agent,
            "headers": [f"{k}: {v}" for k, v in config.identity.headers.items()],
        },
        "rate_limit": {
            "requests_per_second": config.rate_limit.requests_per_second,
            "burst": config.rate_limit.burst,
        },
        "run": {
            "workers": config.run.workers,
            "timeout": config.run.timeout,
            "max_body_bytes": config.run.max_body_bytes,
            "max_probe_assets": config.run.max_probe_assets,
            "db": config.run.db,
            "out": config.run.out,
            "verify_tls": config.run.verify_tls,
        },
        "external": {
            "enabled": config.external.enabled,
            "timeout": config.external.timeout,
        },
        "chain": {
            "enabled": config.chain.enabled,
            "max_requests": config.chain.max_requests,
        },
        "waf": {
            "enabled": config.waf.enabled,
            "failure_threshold": config.waf.failure_threshold,
            "window_seconds": config.waf.window_seconds,
            "cooldown_seconds": config.waf.cooldown_seconds,
            "trip_on_429": config.waf.trip_on_429,
        },
        "raw_toml": raw_text,
    }


def _clean_list(raw: Any, label: str) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        items = [line.strip() for line in re.split(r"[\n,]+", raw) if line.strip()]
    elif isinstance(raw, list):
        items = [str(item).strip() for item in raw if str(item).strip()]
    else:
        raise ConfigError(f"{label} phải là danh sách chuỗi")
    return items


def validate_and_write_scope_toml(source_path: Path, payload: dict[str, Any]) -> Config:
    """Validate config form values, preserve on-disk authorized flag, and write scope.toml.

    Never enables program.authorized automatically: if authorized is currently false
    on disk and the payload tries to set authorized=true, raise ConfigError.
    """
    if not isinstance(payload, dict):
        raise ConfigError("payload cấu hình phải là JSON object")

    existing_raw: dict[str, Any] = {}
    existing_authorized = False
    if source_path.is_file():
        try:
            existing_raw = tomllib.loads(source_path.read_text(encoding="utf-8"))
            existing_authorized = bool((existing_raw.get("program") or {}).get("authorized", False))
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"scope.toml hiện tại bị lỗi cú pháp: {exc}") from exc

    prog_in = payload.get("program") if isinstance(payload.get("program"), dict) else {}
    scope_in = payload.get("scope") if isinstance(payload.get("scope"), dict) else {}
    id_in = payload.get("identity") if isinstance(payload.get("identity"), dict) else {}
    rl_in = payload.get("rate_limit") if isinstance(payload.get("rate_limit"), dict) else {}
    run_in = payload.get("run") if isinstance(payload.get("run"), dict) else {}
    ext_in = payload.get("external") if isinstance(payload.get("external"), dict) else {}
    chain_in = payload.get("chain") if isinstance(payload.get("chain"), dict) else {}
    waf_in = payload.get("waf") if isinstance(payload.get("waf"), dict) else {}

    requested_auth = prog_in.get("authorized")
    if requested_auth is True and not existing_authorized:
        raise ConfigError(
            "không được tự bật program.authorized qua form UI; hãy kiểm tra scope và sửa tay trong scope.toml"
        )

    existing_prog = existing_raw.get("program") or {}
    existing_scope = existing_raw.get("scope") or {}
    existing_id = existing_raw.get("identity") or {}
    existing_rl = existing_raw.get("rate_limit") or {}
    existing_run = existing_raw.get("run") or {}
    existing_ext = existing_raw.get("external") or {}
    existing_chain = existing_raw.get("chain") or {}
    existing_waf = existing_raw.get("waf") or {}

    name = str(prog_in.get("name", existing_prog.get("name", "")) or "").strip()
    if not name:
        raise ConfigError("program.name không được để trống")
    platform = str(prog_in.get("platform", existing_prog.get("platform", "local")) or "local").strip()
    authorized_by = str(prog_in.get("authorized_by", existing_prog.get("authorized_by", "")) or "").strip()

    include = _clean_list(
        scope_in.get("include") if "include" in scope_in else existing_scope.get("include"),
        "scope.include",
    )
    if not include:
        raise ConfigError("scope.include không được rỗng")
    for item in include:
        parse_pattern(item)

    exclude = _clean_list(
        scope_in.get("exclude") if "exclude" in scope_in else existing_scope.get("exclude"),
        "scope.exclude",
    )
    for item in exclude:
        parse_pattern(item)

    allow_private = bool(scope_in.get("allow_private", existing_scope.get("allow_private", False)))
    enforce_ips = bool(scope_in.get("enforce_ips", existing_scope.get("enforce_ips", False)))

    try:
        rps = float(
            rl_in.get(
                "requests_per_second",
                existing_rl.get("requests_per_second", existing_run.get("requests_per_second", 5.0)),
            )
        )
    except (TypeError, ValueError) as exc:
        raise ConfigError("rate_limit.requests_per_second phải là số") from exc
    if not 0.2 <= rps <= 100.0:
        raise ConfigError("rate_limit.requests_per_second phải nằm trong [0.2, 100.0]")

    burst_raw = rl_in.get("burst", existing_rl.get("burst"))
    burst: float | None = None
    if burst_raw not in (None, ""):
        try:
            burst = float(burst_raw)
        except (TypeError, ValueError) as exc:
            raise ConfigError("rate_limit.burst phải là số") from exc
        if not 1.0 <= burst <= 500.0:
            raise ConfigError("rate_limit.burst phải nằm trong [1.0, 500.0]")

    user_agent = str(id_in.get("user_agent", existing_id.get("user_agent", "")) or "").strip()
    raw_headers = id_in.get("headers") if "headers" in id_in else existing_id.get("headers", [])
    if isinstance(raw_headers, str):
        header_lines = [line.strip() for line in raw_headers.splitlines() if line.strip()]
    elif isinstance(raw_headers, dict):
        header_lines = [f"{k}: {v}" for k, v in raw_headers.items()]
    elif isinstance(raw_headers, list):
        header_lines = [str(item).strip() for item in raw_headers if str(item).strip()]
    else:
        raise ConfigError("identity.headers phải là danh sách 'Header: Value'")
    try:
        parsed_headers = parse_extra_headers(header_lines)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    header_list = [f"{k}: {v}" for k, v in parsed_headers.items()]

    try:
        timeout = float(run_in.get("timeout", existing_run.get("timeout", 12.0)))
    except (TypeError, ValueError) as exc:
        raise ConfigError("run.timeout phải là số") from exc
    if not 0.5 <= timeout <= 120.0:
        raise ConfigError("run.timeout phải nằm trong [0.5, 120.0]")

    try:
        workers = int(run_in.get("workers", existing_run.get("workers", 16)))
    except (TypeError, ValueError) as exc:
        raise ConfigError("run.workers phải là số nguyên") from exc
    if not 1 <= workers <= 128:
        raise ConfigError("run.workers phải nằm trong [1, 128]")

    try:
        max_body_bytes = int(run_in.get("max_body_bytes", existing_run.get("max_body_bytes", 262144)))
    except (TypeError, ValueError) as exc:
        raise ConfigError("run.max_body_bytes phải là số nguyên") from exc
    if not 1024 <= max_body_bytes <= 8388608:
        raise ConfigError("run.max_body_bytes phải nằm trong [1024, 8388608]")

    try:
        max_probe_assets = int(run_in.get("max_probe_assets", existing_run.get("max_probe_assets", 400)))
    except (TypeError, ValueError) as exc:
        raise ConfigError("run.max_probe_assets phải là số nguyên") from exc
    if not 1 <= max_probe_assets <= 20000:
        raise ConfigError("run.max_probe_assets phải nằm trong [1, 20000]")

    verify_tls = bool(run_in.get("verify_tls", existing_run.get("verify_tls", True)))
    db_name = str(run_in.get("db", existing_run.get("db", "state.db")) or "state.db").strip()
    out_name = str(run_in.get("out", existing_run.get("out", "recon-out")) or "recon-out").strip()

    ext_enabled = bool(ext_in.get("enabled", existing_ext.get("enabled", True)))
    try:
        ext_timeout = float(ext_in.get("timeout", existing_ext.get("timeout", 300.0)))
    except (TypeError, ValueError) as exc:
        raise ConfigError("external.timeout phải là số") from exc
    if not 10.0 <= ext_timeout <= 3600.0:
        raise ConfigError("external.timeout phải nằm trong [10.0, 3600.0]")

    chain_enabled = bool(chain_in.get("enabled", existing_chain.get("enabled", True)))
    try:
        chain_max = int(chain_in.get("max_requests", existing_chain.get("max_requests", 40)))
    except (TypeError, ValueError) as exc:
        raise ConfigError("chain.max_requests phải là số nguyên") from exc
    if not 0 <= chain_max <= 500:
        raise ConfigError("chain.max_requests phải nằm trong [0, 500]")

    waf_enabled = bool(waf_in.get("enabled", existing_waf.get("enabled", True)))
    try:
        waf_threshold = int(waf_in.get("failure_threshold", existing_waf.get("failure_threshold", 3)))
    except (TypeError, ValueError) as exc:
        raise ConfigError("waf.failure_threshold phải là số nguyên") from exc
    if not 1 <= waf_threshold <= 100:
        raise ConfigError("waf.failure_threshold phải nằm trong [1, 100]")
    try:
        waf_window = float(waf_in.get("window_seconds", existing_waf.get("window_seconds", 120.0)))
    except (TypeError, ValueError) as exc:
        raise ConfigError("waf.window_seconds phải là số") from exc
    if not 1.0 <= waf_window <= 86400.0:
        raise ConfigError("waf.window_seconds phải nằm trong [1.0, 86400.0]")
    try:
        waf_cooldown = float(waf_in.get("cooldown_seconds", existing_waf.get("cooldown_seconds", 60.0)))
    except (TypeError, ValueError) as exc:
        raise ConfigError("waf.cooldown_seconds phải là số") from exc
    if not 0.0 <= waf_cooldown <= 86400.0:
        raise ConfigError("waf.cooldown_seconds phải nằm trong [0.0, 86400.0]")
    waf_trip_429 = bool(waf_in.get("trip_on_429", existing_waf.get("trip_on_429", True)))

    lines = [
        "# reconflow engagement config (saved via UI config validator)",
        "",
        "[program]",
        f"name = {_toml_str(name)}",
        f"platform = {_toml_str(platform)}",
        f"authorized = {'true' if existing_authorized else 'false'}",
        f"authorized_by = {_toml_str(authorized_by)}",
        "",
        "[scope]",
        f"include = {_toml_list(include)}",
        f"exclude = {_toml_list(exclude)}",
        f"allow_private = {'true' if allow_private else 'false'}",
        f"enforce_ips = {'true' if enforce_ips else 'false'}",
        "",
        "[identity]",
        f"user_agent = {_toml_str(user_agent)}",
        f"headers = {_toml_list(header_list)}",
        "",
        "[rate_limit]",
        f"requests_per_second = {rps}",
    ]
    if burst is not None:
        lines.append(f"burst = {burst}")
    lines.extend(
        [
            "",
            "[run]",
            f"workers = {workers}",
            f"timeout = {timeout}",
            f"requests_per_second = {rps}",
            f"max_body_bytes = {max_body_bytes}",
            f"max_probe_assets = {max_probe_assets}",
            f"db = {_toml_str(db_name)}",
            f"out = {_toml_str(out_name)}",
            f"verify_tls = {'true' if verify_tls else 'false'}",
            "",
            "[external]",
            f"enabled = {'true' if ext_enabled else 'false'}",
            f"timeout = {ext_timeout}",
            "",
            "[chain]",
            f"enabled = {'true' if chain_enabled else 'false'}",
            f"max_requests = {chain_max}",
            "",
            "[waf]",
            f"enabled = {'true' if waf_enabled else 'false'}",
            f"failure_threshold = {waf_threshold}",
            f"window_seconds = {waf_window}",
            f"cooldown_seconds = {waf_cooldown}",
            f"trip_on_429 = {'true' if waf_trip_429 else 'false'}",
            "",
        ]
    )
    rendered = "\n".join(lines)

    # Validate the serialized TOML before touching the real file.
    source_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", suffix=".toml", dir=source_path.parent, delete=False, encoding="utf-8") as tmp:
        tmp.write(rendered)
        tmp_path = Path(tmp.name)
    try:
        load_config(tmp_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    os.replace(tmp_path, source_path)
    return load_config(source_path)


def ranking_reasons(row: dict[str, Any]) -> list[str]:
    """Explain the deterministic priority score breakdown for a ranked surface."""
    url = str(row.get("url") or "")
    method = str(row.get("method") or "GET").upper()
    status = row.get("status")
    has_auth_diff = bool(row.get("has_auth_diff"))
    reasons = ["+10 base"]
    lower = url.lower()
    if any(h in lower for h in API_HINTS):
        reasons.append("+25 API/sensitive path")
    if method in ("POST", "PUT", "PATCH", "DELETE"):
        reasons.append(f"+15 write method ({method})")
    if status in (200, 201, 401, 403):
        reasons.append(f"+10 active HTTP {status}")
    if status in (401, 403):
        reasons.append(f"+10 auth-gated ({status})")
    if has_auth_diff:
        reasons.append("+35 auth differential")
    if "?" in url:
        reasons.append("+8 query params")
    return reasons


def build_packet_diff(
    packet: dict[str, Any], exchange_log: Path | None
) -> list[dict[str, Any]]:
    """Compare every evidence request in a packet against recorded proxy exchanges."""
    exchanges: dict[str, dict[str, Any]] = {}
    if exchange_log and exchange_log.is_file():
        for row in load_jsonl(exchange_log):
            if row.get("id"):
                exchanges[str(row["id"])] = row
    reqs = ((packet.get("evidence") or {}).get("requests") or [])
    diffs: list[dict[str, Any]] = []
    for idx, req in enumerate(reqs):
        ex_id = str(req.get("http_exchange_id") or "")
        recorded = exchanges.get(ex_id)
        pkt_excerpt = str(req.get("response_excerpt") or "")
        pkt_sha = str(req.get("response_sha256") or "")
        if recorded is None:
            diffs.append(
                {
                    "index": idx,
                    "role": req.get("role", ""),
                    "method": req.get("method", ""),
                    "url": req.get("url", ""),
                    "http_exchange_id": ex_id,
                    "found": False,
                    "excerpt_match": False,
                    "sha256_match": False,
                    "status_match": False,
                    "packet_status": req.get("status"),
                    "recorded_status": None,
                    "packet_excerpt": pkt_excerpt,
                    "recorded_excerpt": "",
                    "packet_sha256": pkt_sha,
                    "recorded_sha256": "",
                    "request_headers": {},
                    "response_headers": {},
                }
            )
            continue
        rec_body = str(recorded.get("response_body") or "")
        rec_sha = str(
            recorded.get("response_sha256") or hashlib.sha256(rec_body.encode("utf-8")).hexdigest()
        )
        excerpt_match = bool(pkt_excerpt) and (pkt_excerpt in rec_body)
        sha_match = (not pkt_sha) or (pkt_sha == rec_sha)
        diffs.append(
            {
                "index": idx,
                "role": req.get("role", ""),
                "method": req.get("method", ""),
                "url": req.get("url", ""),
                "http_exchange_id": ex_id,
                "found": True,
                "excerpt_match": excerpt_match,
                "sha256_match": sha_match,
                "status_match": req.get("status") == recorded.get("status"),
                "packet_status": req.get("status"),
                "recorded_status": recorded.get("status"),
                "packet_excerpt": pkt_excerpt,
                "recorded_excerpt": redact_for_llm(rec_body[:500]),
                "packet_sha256": pkt_sha,
                "recorded_sha256": rec_sha,
                "request_headers": redact_headers_dict(recorded.get("request_headers")),
                "response_headers": redact_headers_dict(recorded.get("response_headers")),
            }
        )
    return diffs


def packet_to_markdown(packet: dict[str, Any]) -> str:
    """Render a finding packet into redacted Markdown ready for a bug bounty report."""
    asset = packet.get("asset") or {}
    impact = packet.get("impact") or {}
    repro = packet.get("reproduction") or {}
    scope = packet.get("scope") or {}
    claims = packet.get("claims") or []
    controls = packet.get("controls") or []
    reqs = ((packet.get("evidence") or {}).get("requests") or [])
    kill = packet.get("kill_criteria") or []

    lines = [
        f"# {packet.get('title', 'Untitled Finding')}",
        "",
        f"- **Packet ID**: `{packet.get('id', '?')}`",
        f"- **Verdict**: `{packet.get('verdict', 'UNKNOWN')}`",
        f"- **Program**: `{scope.get('program', '')}`",
        f"- **Target**: `{asset.get('target', '')}`",
        f"- **Endpoint / Component**: `{asset.get('component', '')}`",
        f"- **CWE / CVSS**: `{impact.get('cwe', '')}` / `{impact.get('cvss', '')}`",
        f"- **Packet SHA256**: `{packet.get('packet_sha256', '')}`",
        "",
        "## Impact",
        "",
        f"- **Data exposed / altered**: {impact.get('data', '')}",
        f"- **Who can trigger**: {impact.get('who', '')}",
        "",
    ]
    if claims:
        lines.extend(["## Claims & Observations", ""])
        for c in claims:
            lines.append(f"- **{c.get('claim', '')}**: `{redact_for_llm(str(c.get('observed', '')))}`")
        lines.append("")
    if controls:
        lines.extend(["## Negative Controls", ""])
        for ctl in controls:
            lines.append(
                f"- **{ctl.get('name', '')}**: expected `{ctl.get('expected', '')}`, observed `{ctl.get('observed', '')}`"
            )
        lines.append("")
    if reqs:
        lines.extend(["## Recorded Proxy Evidence", ""])
        for req in reqs:
            lines.append(
                f"### Arm `{req.get('role', '')}` — `{req.get('method', 'GET')} {req.get('url', '')}`"
            )
            lines.append(f"- Status: `{req.get('status', '')}`")
            lines.append(f"- Exchange ID: `{req.get('http_exchange_id', '')}`")
            lines.append(f"- Response SHA256: `{req.get('response_sha256', '')}`")
            excerpt = redact_for_llm(str(req.get("response_excerpt") or ""))
            lines.extend(["```text", excerpt, "```", ""])
    lines.extend(["## Reproduction", ""])
    if repro.get("command"):
        lines.extend(["```bash", redact_for_llm(str(repro["command"])), "```", ""])
    for step in repro.get("steps") or []:
        lines.append(f"1. {redact_for_llm(str(step))}")
    if kill:
        lines.extend(["", "## Kill Criteria", ""])
        for k in kill:
            lines.append(f"- {k}")
    return "\n".join(lines).rstrip() + "\n"


def detect_instruments(
    *,
    proxy_up: bool,
    kestrel_bin: str | None,
    oob_listener_url: str | None = None,
) -> dict[str, Any]:
    """Fail-closed instrument availability report."""
    kestrel_ok = bool(kestrel_bin and Path(kestrel_bin).is_file())
    browser_ok = importlib.util.find_spec("playwright") is not None
    oob_ok = bool(oob_listener_url and oob_listener_url.strip())
    return {
        "proxy": {"ok": proxy_up, "detail": "gatekeeper running" if proxy_up else "proxy DOWN (network blocked)"},
        "kestrel": {"ok": kestrel_ok, "detail": kestrel_bin or "missing --kestrel-bin"},
        "browser": {
            "ok": browser_ok,
            "detail": "playwright installed" if browser_ok else "no browser (XSS = INCONCLUSIVE)",
        },
        "oob_listener": {
            "ok": oob_ok,
            "detail": oob_listener_url if oob_ok else "no listener configured (OOB = INCONCLUSIVE)",
        },
    }


def validate_ledger_record(status: str, reason: str) -> tuple[bool, str]:
    """Enforce valid status and mandatory non-empty human reason before writing ledger."""
    st = str(status or "").strip().upper()
    if st not in LEDGER_STATUSES:
        return False, f"status phải là một trong {LEDGER_STATUSES}"
    if not str(reason or "").strip():
        return False, "lý do (reason) bắt buộc phải nhập, không được để trống"
    return True, ""


def load_ledger_data(ledger_path: Path | None) -> dict[str, Any]:
    """Read coverage.json cleanly using stdlib JSON."""
    if ledger_path is None:
        return {"configured": False, "path": "", "target": "", "program": "", "entries": [], "counts": {}}
    counts = dict.fromkeys(LEDGER_STATUSES, 0)
    if not ledger_path.is_file():
        return {
            "configured": True,
            "exists": False,
            "path": str(ledger_path),
            "target": "",
            "program": "",
            "entries": [],
            "counts": counts,
            "worked": 0,
        }
    try:
        data = json.loads(ledger_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        raise ValueError(f"không đọc được ledger {ledger_path}: {exc}") from exc
    entries = [e for e in (data.get("entries") or []) if isinstance(e, dict)]
    for e in entries:
        st = str(e.get("status") or "NOT_TESTED")
        counts[st] = counts.get(st, 0) + 1
    worked = sum(1 for e in entries if e.get("status") in WORKED_STATUSES)
    return {
        "configured": True,
        "exists": True,
        "path": str(ledger_path),
        "target": str(data.get("target") or ""),
        "program": str(data.get("program") or ""),
        "written_at": str(data.get("written_at") or ""),
        "entries": entries,
        "counts": counts,
        "worked": worked,
    }


def load_queue_data(work_dir: Path, ledger_path: Path | None) -> dict[str, Any]:
    """Combine priority-ranking.json and coverage.json into one ranked queue."""
    ranking_path = work_dir / "priority-ranking.json"
    ranked: list[dict[str, Any]] = []
    if ranking_path.is_file():
        try:
            raw = json.loads(ranking_path.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                ranked = [r for r in raw if isinstance(r, dict)]
        except (json.JSONDecodeError, OSError):
            ranked = []

    ledger = load_ledger_data(ledger_path)
    status_by_surface: dict[str, dict[str, Any]] = {}
    for entry in ledger.get("entries", []):
        status_by_surface[str(entry.get("surface") or "")] = entry

    items: list[dict[str, Any]] = []
    seen_surfaces: set[str] = set()
    for row in ranked:
        method = str(row.get("method") or "GET").upper()
        surface = str(row.get("surface") or urlsplit(str(row.get("url") or "")).path or "/")
        key = f"{method} {surface}"
        seen_surfaces.add(key)
        led = status_by_surface.get(key) or status_by_surface.get(surface) or {}
        items.append(
            {
                "key": key,
                "surface": surface,
                "url": str(row.get("url") or ""),
                "method": method,
                "http_status": row.get("status"),
                "score": int(row.get("score") or 0),
                "skill": str(row.get("skill") or ""),
                "source": str(row.get("source") or ""),
                "http_exchange_id": str(row.get("http_exchange_id") or ""),
                "reasons": ranking_reasons(row),
                "status": str(led.get("status") or "NOT_TESTED"),
                "ledger_reason": str(led.get("reason") or ""),
                "evidence": str(led.get("evidence") or ""),
            }
        )

    for entry in ledger.get("entries", []):
        surf = str(entry.get("surface") or "")
        if not surf or surf in seen_surfaces:
            continue
        parts = surf.split(" ", 1)
        if len(parts) == 2 and parts[0].upper() in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD"):
            method, path = parts[0].upper(), parts[1]
        else:
            method, path = "GET", surf
        items.append(
            {
                "key": surf,
                "surface": path,
                "url": path if path.startswith("http") else "",
                "method": method,
                "http_status": None,
                "score": 0,
                "skill": "",
                "source": "ledger",
                "http_exchange_id": "",
                "reasons": [str(entry.get("reason") or "from coverage.json")],
                "status": str(entry.get("status") or "NOT_TESTED"),
                "ledger_reason": str(entry.get("reason") or ""),
                "evidence": str(entry.get("evidence") or ""),
            }
        )

    counts = dict.fromkeys(LEDGER_STATUSES, 0)
    for item in items:
        st = item["status"]
        counts[st] = counts.get(st, 0) + 1
    return {
        "ranking_path": str(ranking_path) if ranking_path.is_file() else "",
        "items": items,
        "counts": counts,
        "total": len(items),
    }


def evaluate_pairs(
    pair_results: list[dict[str, Any]],
    *,
    kestrel_available: bool = True,
) -> dict[str, Any]:
    """Aggregate verdicts across one or more (owner, attacker) pairs, failing closed."""
    if not pair_results:
        return {
            "verdict": "INCONCLUSIVE",
            "checks": [{"name": "at least one pair ran", "ok": False, "detail": "chưa chạy cặp tài khoản nào"}],
            "why": ["at least one pair ran"],
            "pair_results": [],
        }

    # Check if any pair missed a logging/instrument check
    instrument_fail = False
    confirmed_pairs = 0
    for pr in pair_results:
        v = pr.get("verdict_obj") or {}
        if v.get("verdict") == "CONFIRMED":
            confirmed_pairs += 1
        for chk in v.get("checks", []):
            if not chk.get("ok") and chk.get("name") in (
                "every arm carries an exchange id",
                "a control was configured",
                "all requests returned",
            ):
                instrument_fail = True

    first = pair_results[0]["verdict_obj"]
    checks = list(first.get("checks", []))
    if len(pair_results) > 1:
        checks.append(
            {
                "name": "multi-pair coverage",
                "ok": confirmed_pairs > 0 and not instrument_fail,
                "detail": f"{confirmed_pairs}/{len(pair_results)} cặp CONFIRMED",
            }
        )
    if not kestrel_available:
        checks.append({"name": "cổng packet khả dụng", "ok": False, "detail": "thiếu --kestrel-bin"})
        instrument_fail = True

    if not instrument_fail and confirmed_pairs > 0 and kestrel_available:
        # Note: if pair 1 is CONFIRMED (or all pairs confirmed), ensure checks reflect overall result.
        return {
            "verdict": "CONFIRMED",
            "checks": checks,
            "why": [],
            "pair_results": pair_results,
            "suggested_ledger_status": "PROVEN",
        }

    why = [c["name"] for c in checks if not c.get("ok")]
    if not why:
        why = ["no pair confirmed"]
    return {
        "verdict": "INCONCLUSIVE",
        "checks": checks,
        "why": why,
        "pair_results": pair_results,
        "suggested_ledger_status": "NOT_TESTED",
    }
