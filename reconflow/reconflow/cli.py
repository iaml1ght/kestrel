"""Command line interface for reconflow."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .core import ConfigError, ScopeError, load_config
from .log import Logger
from .pipeline import STAGE_ORDER, Pipeline, RunResult
from .report import write_reports
from .scope_sync import sync_scope

TEMPLATE = """# reconflow engagement config. Keep this file inside your engagement folder.

[program]
name = "REPLACE_ME program name"
platform = "hackerone"
# Leave this false until you have read the program scope page yourself.
authorized = false
authorized_by = "REPLACE_ME scope url or engagement letter id"

[scope]
# example.com    -> exact host only (bare host is never wildcard)
# *.example.com  -> subdomains only
# exact:host     -> exact host only
# 203.0.113.10   -> a single address
include = ["example.com"]
exclude = ["status.example.com", "blog.example.com"]
# Only enable for a lab you own.
allow_private = false
# Require resolved addresses to fall inside an included IP entry.
enforce_ips = false

[identity]
user_agent = "reconflow/1.0 (+authorized-security-research)"
headers = []

[rate_limit]
requests_per_second = 5.0

[run]
workers = 16
timeout = 12.0
requests_per_second = 5.0
max_body_bytes = 262144
max_probe_assets = 400
db = "state.db"
out = "recon-out"
verify_tls = true

[external]
enabled = true
crtsh = true
subfinder = true
httpx = true
katana = true
nuclei = true
gau = false
nuclei_tags = ["tech", "exposure", "misconfig"]
nuclei_exclude_tags = ["intrusive", "fuzz", "brute-force", "dos", "default-login"]
timeout = 300.0

[chain]
# Read-only credential replay: GET only, never POST, capped by max_requests.
enabled = true
max_requests = 40
replay_headers = ["Authorization", "X-Api-Key"]
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reconflow",
        description="Scope-gated recon pipeline for authorised security work.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    init = subparsers.add_parser("init", help="write a starter config file")
    init.add_argument("--path", default="scope.toml", help="target path (default: scope.toml)")
    init.add_argument("--force", action="store_true", help="overwrite an existing file")
    init.set_defaults(handler=cmd_init)

    run = subparsers.add_parser("run", help="run the pipeline")
    run.add_argument("--config", required=True, help="path to the engagement TOML")
    run.add_argument("--stages", nargs="+", choices=list(STAGE_ORDER), help="subset of stages")
    run.add_argument("--passive-only", action="store_true", help="passive sources only, then persist")
    run.add_argument("--out", help="override run.out")
    run.add_argument("--quiet", action="store_true", help="suppress progress lines")
    run.set_defaults(handler=cmd_run)

    scope = subparsers.add_parser("scope", help="print the parsed scope and test a host")
    scope.add_argument("--config", required=True, help="path to the engagement TOML")
    scope.add_argument("--host", help="host to check against the allow list")
    scope.set_defaults(handler=cmd_scope)

    sync = subparsers.add_parser(
        "scope-sync",
        help="generate kestrel-scope.json, caido-scope.json, burp-scope.json, gatekeeper-scope.json",
    )
    sync.add_argument("--config", required=True, help="path to the engagement TOML")
    sync.add_argument("--out", default=".", help="output directory (default: current directory)")
    sync.set_defaults(handler=cmd_scope_sync)

    gk = subparsers.add_parser("gatekeeper", help="run local scope-enforcing HTTP/CONNECT proxy")
    gk.add_argument("--config", required=True, help="path to the engagement TOML")
    gk.add_argument("--host", default="127.0.0.1", help="bind host (default: 127.0.0.1)")
    gk.add_argument("--port", type=int, default=8081, help="bind port (default: 8081)")
    gk.add_argument("--log", help="optional JSONL exchange log path")
    gk.set_defaults(handler=cmd_gatekeeper)

    bridge = subparsers.add_parser(
        "recon-to-kestrel",
        help="seed kestrel coverage.json and a ranked hunt queue from report-*.jsonl + proxy history",
    )
    bridge.add_argument("--report", required=True, help="report-*.jsonl from a recon run")
    bridge.add_argument("--exchanges", help="optional JSONL proxy exchange log")
    bridge.add_argument("--out", required=True, help="directory for coverage.json and priority-ranking.json")
    bridge.add_argument("--target", default="", help="target label (default: inferred from the top URL)")
    bridge.add_argument("--kestrel-bin", help="path to the kestrel CLI for skill routing")
    bridge.add_argument("--quiet", action="store_true", help="write files without printing the queue")
    bridge.set_defaults(handler=cmd_recon_to_kestrel)

    verify = subparsers.add_parser(
        "verify-packet",
        help="check a kestrel packet against recorded proxy exchanges (and optionally replay it)",
    )
    verify.add_argument("--packet", required=True, help="packet JSON file")
    verify.add_argument("--exchanges", help="optional JSONL proxy exchange log")
    verify.add_argument("--config", help="engagement TOML; required only with --replay")
    verify.add_argument("--replay", action="store_true", help="re-issue the first request twice against the live host")
    verify.set_defaults(handler=cmd_verify_packet)

    ui = subparsers.add_parser("ui", help="local web UI: 3-arm triangle + packet gates")
    ui.add_argument("--config", required=True, help="path to the engagement TOML")
    ui.add_argument("--target", required=True, help="target base URL, e.g. http://127.0.0.1:8888")
    ui.add_argument("--proxy", required=True, help="gatekeeper proxy URL, e.g. http://127.0.0.1:8081")
    ui.add_argument("--exchanges", required=True, help="gatekeeper JSONL exchange log")
    ui.add_argument("--packets", default="packets", help="packet output directory")
    ui.add_argument("--ledger", help="optional coverage.json to write PROVEN rows into")
    ui.add_argument("--kestrel-bin", help="path to the kestrel CLI (gates are skipped without it)")
    ui.add_argument("--host", default="127.0.0.1", help="bind host (default: 127.0.0.1)")
    ui.add_argument("--port", type=int, default=8090, help="bind port (default: 8090)")
    ui.set_defaults(handler=cmd_ui)

    s_imp = subparsers.add_parser(
        "scope-import",
        help="import a HackerOne/Bugcrowd/Intigriti/YesWeHack/generic scope CSV into a fail-closed draft scope.toml",
    )
    s_imp.add_argument("--csv", required=True, help="path to downloaded scope CSV")
    s_imp.add_argument("--program", required=True, help="program name")
    s_imp.add_argument("--out", required=True, help="target session directory, e.g. targets/<program>")
    s_imp.add_argument("--platform", default="auto", choices=["auto", "hackerone", "bugcrowd", "intigriti", "yeswehack", "generic"])
    s_imp.add_argument("--include-non-bounty", action="store_true", help="include rows with eligible_for_bounty=false")
    s_imp.add_argument("--rps", type=float, default=3.0, help="rate limit requests_per_second (default: 3.0)")
    s_imp.add_argument("--force", action="store_true", help="overwrite existing scope.toml")
    s_imp.set_defaults(handler=cmd_scope_import)

    dig = subparsers.add_parser(
        "digest",
        help="generate Morning Report (CONFIRMED by severity, SUSPECT, HYPOTHESIS, BLOCKED, KILLED)",
    )
    dig.add_argument("--session", required=True, help="path to target session directory, e.g. targets/crapi")
    dig.add_argument("--kestrel-bin", help="optional path to kestrel CLI for packet check gate")
    dig.add_argument("--hive-url", help="optional hive daemon URL, e.g. http://127.0.0.1:8787")
    dig.add_argument("--hive-token", default="", help="optional x-hive-token header")
    dig.add_argument("--json", action="store_true", dest="as_json", help="print JSON instead of Markdown")
    dig.add_argument("--out", help="optional output path to write the report")
    dig.set_defaults(handler=cmd_digest)

    mcp = subparsers.add_parser(
        "mcp-server",
        help="run JSON-RPC 2.0 MCP server over stdio bridging kestrel-hunt and hive",
    )
    mcp.add_argument("--root", default=".", help="kestrel-hunt root directory containing targets/ and kestrel-skills/")
    mcp.add_argument("--kestrel-bin", help="optional path to kestrel CLI")
    mcp.add_argument("--hive-url", default="http://127.0.0.1:8787", help="hive HTTP API base URL")
    mcp.add_argument("--hive-token", default="", help="optional hive API token")
    mcp.set_defaults(handler=cmd_mcp_server)

    return parser


def cmd_init(args: argparse.Namespace) -> int:
    path = Path(args.path).expanduser()
    if path.exists() and not args.force:
        print(f"refusing to overwrite {path}: pass --force", file=sys.stderr)
        return 1
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(TEMPLATE, encoding="utf-8")
    print(f"wrote {path}")
    print("set [program] authorized = true only after reading the program scope")
    return 0


def cmd_scope(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    scope = config.scope
    print(f"program       : {scope.program}")
    print(f"authorized    : {scope.authorized}")
    print(f"scope hash    : {scope.fingerprint()}")
    print(f"allow_private : {scope.allow_private}")
    print(f"enforce_ips   : {scope.enforce_ips}")
    print("include:")
    for pattern in scope.include:
        print(f"  - {pattern.raw:<32} -> {pattern.kind} ({pattern.value})")
    if scope.exclude:
        print("exclude:")
        for pattern in scope.exclude:
            print(f"  - {pattern.raw:<32} -> {pattern.kind} ({pattern.value})")
    print(f"seed domains  : {scope.seed_domains() or 'none'}")
    print(f"seed hosts    : {scope.seed_hosts() or 'none'}")
    if args.host:
        normalised = args.host
        if scope.allows_host(normalised):
            print(f"ALLOWED: {normalised}")
            return 0
        print(f"DENIED: {normalised}")
        return 3
    return 0


def cmd_scope_sync(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    written = sync_scope(config, args.out)
    for name, path in written.items():
        print(f"{name:<12}: {path}")
    return 0


def cmd_gatekeeper(args: argparse.Namespace) -> int:
    from .gatekeeper import serve_gatekeeper

    config = load_config(args.config)
    config.scope.check_authorised()
    log_path = Path(args.log).expanduser() if args.log else None
    server = serve_gatekeeper(config, host=args.host, port=args.port, exchange_log=log_path)
    print(f"gatekeeper listening on http://{args.host}:{args.port} (program={config.scope.program})")
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


def cmd_recon_to_kestrel(args: argparse.Namespace) -> int:
    from .bridge import recon_to_kestrel

    report = Path(args.report).expanduser()
    if not report.is_file():
        print(f"report not found: {report}", file=sys.stderr)
        return 2
    result = recon_to_kestrel(
        report,
        exchange_log=Path(args.exchanges).expanduser() if args.exchanges else None,
        out_dir=Path(args.out).expanduser(),
        target=args.target,
        kestrel_bin=args.kestrel_bin,
    )
    print(f"surfaces: {result['count']}")
    print(f"coverage: {result['coverage_path']}")
    print(f"ranking : {result['ranking_path']}")
    if not args.quiet:
        print("")
        print("hunt queue:")
        for row in result["ranked"][:15]:
            print(f"  {row['score']:>4}  {row['method']:<6} {row['url']:<60} -> {row['skill']}")
    return 0


def cmd_verify_packet(args: argparse.Namespace) -> int:
    import json

    from .bridge import replay_2x2, verify_exchange_evidence

    packet_path = Path(args.packet).expanduser()
    if not packet_path.is_file():
        print(f"packet not found: {packet_path}", file=sys.stderr)
        return 2
    try:
        packet = json.loads(packet_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"packet is not valid JSON: {exc}", file=sys.stderr)
        return 2
    ok, problems = verify_exchange_evidence(
        packet,
        exchange_log=Path(args.exchanges).expanduser() if args.exchanges else None,
    )
    for problem in problems:
        print(problem, file=sys.stderr)
    if not ok:
        print("FAIL: packet evidence does not match proxy history", file=sys.stderr)
        return 1
    print("PASS: evidence matches proxy history")
    if not args.replay:
        return 0
    if not args.config:
        print("--replay needs --config", file=sys.stderr)
        return 2
    config = load_config(args.config)
    requests = (packet.get("evidence") or {}).get("requests") or []
    target = str(requests[0].get("url") or "") if requests else ""
    if not target:
        print("FAIL: first evidence request has no url to replay", file=sys.stderr)
        return 1
    expected_status = int(requests[0].get("status") or 200)
    expected_substring = str(requests[0].get("response_excerpt") or "")
    ok, stability, runs = replay_2x2(
        target,
        config.scope,
        expected_status=expected_status,
        expected_substring=expected_substring,
        headers=config.identity.header_dict(config.run.user_agent),
    )
    for run in runs:
        print(f"replay {run['status']} ok={run['ok']} sha256={run['sha256'][:16]}")
    print(f"stability: {stability}")
    if not ok:
        print("FAIL: replay did not reproduce twice", file=sys.stderr)
        return 1
    print("PASS: replay reproduced with stability 2/2")
    return 0


def _print_summary(result: RunResult, markdown: Path, jsonl: Path) -> None:
    new_assets = set(result.diff.get("new_assets", []))
    changed_assets = set(result.diff.get("changed_assets", []))
    print("")
    print(f"run {result.run_id}: {len(result.assets)} assets, {len(result.urls)} urls, "
          f"{len(result.findings)} findings, {len(result.secrets)} secret-shaped strings")
    print(f"delta: {len(new_assets)} new assets, {len(changed_assets)} changed, "
          f"{len(result.diff.get('new_urls', []))} new urls")
    if result.auth_diffs:
        print(f"auth differentials: {len(result.auth_diffs)} "
              f"(anonymous request denied, credential accepted)")
    print("")
    print("top assets:")
    for asset in result.assets[:10]:
        marker = "*" if asset.host in new_assets else " "
        title = (asset.title or "")[:38]
        print(f" {marker} {asset.score:>4}  {asset.host:<44} {str(asset.status or '-'):>4}  {title}")
    print("")
    print(f"report: {markdown}")
    print(f"jsonl : {jsonl}")


def cmd_ui(args: argparse.Namespace) -> int:
    from .ui import serve_ui

    config = load_config(args.config)
    server = serve_ui(
        config,
        target_base=args.target,
        proxy=args.proxy,
        exchanges=Path(args.exchanges).expanduser(),
        packets_dir=Path(args.packets).expanduser(),
        ledger=Path(args.ledger).expanduser() if args.ledger else None,
        kestrel_bin=args.kestrel_bin,
        host=args.host,
        port=args.port,
    )
    print(f"ui on http://{args.host}:{args.port} (program={config.scope.program}, proxy={args.proxy})")
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    scope = config.scope
    if not scope.authorized:
        print("refusing to run: [program] authorized is false.", file=sys.stderr)
        print("Only set it to true when you are inside an authorised program scope.", file=sys.stderr)
        return 2
    out_dir = Path(args.out or config.run.out).expanduser()
    logger = Logger(out_dir / "reconflow.log", quiet=args.quiet)
    try:
        pipeline = Pipeline(config, logger)
        result = pipeline.run(stages=args.stages, passive_only=args.passive_only)
    finally:
        logger.close()
    markdown, jsonl = write_reports(result, out_dir)
    _print_summary(result, markdown, jsonl)
    return 0


def cmd_scope_import(args: argparse.Namespace) -> int:
    from .scope_import import import_csv_to_session

    summary = import_csv_to_session(
        args.csv,
        program=args.program,
        out_dir=args.out,
        platform=args.platform,
        include_non_bounty=args.include_non_bounty,
        requests_per_second=args.rps,
        force=args.force,
    )
    print(f"program    : {summary['program']} ({summary['platform']})")
    print(f"scope file : {summary['scope_path']}")
    print(f"authorized : {summary['authorized']} (review warnings before flipping to true)")
    print(f"include    : {len(summary['include'])}  exclude: {len(summary['exclude'])}  non_web: {len(summary['non_web'])}")
    if summary["warnings"]:
        print(f"warnings   : {len(summary['warnings'])}")
        for warn in summary["warnings"][:10]:
            print(f"  ! {warn}")
    return 0


def cmd_digest(args: argparse.Namespace) -> int:
    import json

    from .digest import build_morning_digest, render_morning_markdown

    digest = build_morning_digest(
        args.session,
        kestrel_bin=args.kestrel_bin,
        hive_url=args.hive_url,
        hive_token=args.hive_token,
    )
    rendered = json.dumps(digest, indent=2, ensure_ascii=False) if args.as_json else render_morning_markdown(digest)
    if args.out:
        out_path = Path(args.out).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
        print(f"wrote {out_path}")
    else:
        print(rendered)
    return 0


def cmd_mcp_server(args: argparse.Namespace) -> int:
    import os

    from .mcp_server import serve_stdio

    token = args.hive_token or os.environ.get("HIVE_TOKEN", "")
    return serve_stdio(
        args.root,
        kestrel_bin=args.kestrel_bin,
        hive_url=args.hive_url,
        hive_token=token,
    )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    except ScopeError as exc:
        print(f"scope error: {exc}", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
