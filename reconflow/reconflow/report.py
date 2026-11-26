"""Markdown and JSONL reporting."""
from __future__ import annotations

import json
from pathlib import Path

from .pipeline import RunResult
from .techdb import redact

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _cell(value) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "/").replace("\n", " ")[:120]


def _tech(asset) -> str:
    return _cell(", ".join(asset.tech[:6])) if asset.tech else "-"


def render_markdown(result: RunResult) -> str:
    lines: list[str] = []
    add = lines.append
    add(f"# Recon report - {result.program}")
    add("")
    add(f"- run id: `{result.run_id}`")
    add(f"- started: {result.started_at}")
    add(f"- finished: {result.finished_at}")
    add(f"- scope hash: `{result.scope_hash}`")
    add(f"- assets: {len(result.assets)} - urls: {len(result.urls)} "
        f"- findings: {len(result.findings)}")
    add("")

    add("## Stage summary")
    add("")
    add("| Stage | OK | Items | Seconds | Note |")
    add("|---|---|---|---|---|")
    for name, data in result.stages.items():
        if not isinstance(data, dict) or "ok" not in data:
            continue
        add(f"| {name} | {data.get('ok')} | {data.get('count')} | "
            f"{data.get('elapsed')} | {_cell(data.get('note'))} |")
    add("")

    diff = result.diff or {}
    new_assets = set(diff.get("new_assets", []))
    changed_assets = set(diff.get("changed_assets", []))
    add("## Delta")
    add("")
    add(f"- new assets: **{len(new_assets)}**")
    add(f"- changed assets: **{len(changed_assets)}**")
    add(f"- new urls: **{len(diff.get('new_urls', []))}**")
    add("")

    add("## Priority assets")
    add("")
    add("Ranked by newness, exposure and technology signal.")
    add("")
    add("| Score | Host | Status | Title | Tech | Delta |")
    add("|---|---|---|---|---|---|")
    for asset in result.assets[:40]:
        delta = "new" if asset.host in new_assets else ("changed" if asset.host in changed_assets else "")
        add(f"| {asset.score} | `{_cell(asset.host)}` | {asset.status or '-'} | "
            f"{_cell(asset.title)} | {_tech(asset)} | {delta} |")
    add("")

    interesting = [item for item in result.urls if "?" in item.url][:40]
    if interesting:
        add("## Parameterised urls")
        add("")
        add("| New | Source | Url |")
        add("|---|---|---|")
        for item in interesting:
            add(f"| {'yes' if item.is_new else ''} | {item.source} | `{_cell(item.url)}` |")
        add("")

    if result.js_paths:
        add("## JavaScript endpoints")
        add("")
        for path in result.js_paths[:80]:
            add(f"- `{_cell(path)}`")
        add("")

    if result.secrets:
        add("## Secret-shaped strings (redacted)")
        add("")
        add("Review each one by hand before reporting; most client-side keys are public by design.")
        add("")
        add("| Kind | Host | Value |")
        add("|---|---|---|")
        for kind, value, host in result.secrets[:60]:
            add(f"| {kind} | `{_cell(host)}` | `{_cell(redact(value))}` |")
        add("")

    if result.auth_diffs:
        add("## Auth differentials (read-only)")
        add("")
        add("Anonymous request denied, same request with a client-side credential accepted.")
        add("A human must confirm the resource behind the endpoint before reporting.")
        add("")
        add("| Baseline | With credential | Header | Credential | Endpoint |")
        add("|---|---|---|---|---|")
        for diff in result.auth_diffs[:40]:
            add(f"| {diff.get('baseline_status')} | {diff.get('with_credential_status')} | "
                f"{_cell(diff.get('header'))} | {_cell(diff.get('credential'))} | "
                f"`{_cell(diff.get('url'))}` |")
        add("")

    scanner = [
        finding for finding in result.findings if finding.template != "auth-differential"
    ]
    if scanner:
        add("## Scanner findings")
        add("")
        add("| Severity | Template | Host | Matched at |")
        add("|---|---|---|---|")
        ordered = sorted(
            scanner,
            key=lambda item: SEVERITY_ORDER.get(item.severity.lower(), 9),
        )
        for finding in ordered[:80]:
            add(f"| {finding.severity} | {_cell(finding.template)} | "
                f"`{_cell(finding.host)}` | `{_cell(finding.matched_at)}` |")
        add("")

    add("## Next moves")
    add("")
    add("1. Open every new asset first; newness is the highest-signal delta in recon.")
    add("2. For each high-value tech, test authentication and authorisation before injection.")
    add("3. Turn parameterised urls into a manual checklist; do not fuzz blindly.")
    add("4. Re-run weekly and diff; a changed title or status on an admin panel is a lead.")
    add("")
    return "\n".join(lines) + "\n"


def write_reports(result: RunResult, out_dir: str | Path) -> tuple[Path, Path]:
    directory = Path(out_dir).expanduser()
    directory.mkdir(parents=True, exist_ok=True)
    stamp = result.finished_at.replace(":", "").replace("-", "")
    markdown_path = directory / f"report-{result.run_id}-{stamp}.md"
    jsonl_path = directory / f"report-{result.run_id}-{stamp}.jsonl"

    markdown_path.write_text(render_markdown(result), encoding="utf-8")
    with jsonl_path.open("w", encoding="utf-8") as handle:
        for asset in result.assets:
            handle.write(json.dumps({
                "type": "asset",
                "host": asset.host,
                "ip": asset.ip,
                "url": asset.url,
                "status": asset.status,
                "title": asset.title,
                "server": asset.server,
                "tech": asset.tech,
                "score": asset.score,
                "new": asset.is_new,
                "changed": asset.changed,
            }) + "\n")
        for item in result.urls:
            handle.write(json.dumps({
                "type": "url",
                "url": item.url,
                "host": item.host,
                "source": item.source,
                "new": item.is_new,
            }) + "\n")
        for finding in result.findings:
            handle.write(json.dumps({
                "type": "finding",
                "template": finding.template,
                "host": finding.host,
                "matched_at": finding.matched_at,
                "severity": finding.severity,
                "name": finding.name,
            }) + "\n")
        for diff in result.auth_diffs:
            handle.write(json.dumps({"type": "auth_differential", **diff}) + "\n")
        for kind, value, host in result.secrets:
            handle.write(json.dumps({
                "type": "secret",
                "kind": kind,
                "host": host,
                "value": redact(value),
            }) + "\n")
    return markdown_path, jsonl_path
