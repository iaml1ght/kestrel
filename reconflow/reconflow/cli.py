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

[waf]
# Circuit breaker: stop talking to a host once the WAF blocks it repeatedly.
enabled = true
failure_threshold = 3
window_seconds = 120.0
cooldown_seconds = 60.0
trip_on_429 = true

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

    accounts = subparsers.add_parser("accounts", help="inspect or seed the 0600 account vault")
    accounts_sub = accounts.add_subparsers(dest="action", required=True)
    acc_list = accounts_sub.add_parser("list", help="list accounts with secrets redacted")
    acc_list.add_argument("--store", default="~/.kestrel/accounts.json")
    acc_list.add_argument("--json", action="store_true")
    acc_list.set_defaults(handler=cmd_accounts)
    acc_add = accounts_sub.add_parser("add", help="seed an account (prefer --password-stdin)")
    acc_add.add_argument("--store", default="~/.kestrel/accounts.json")
    acc_add.add_argument("--slot", required=True)
    acc_add.add_argument("--email", required=True)
    acc_add.add_argument("--password", default="")
    acc_add.add_argument("--password-stdin", action="store_true")
    acc_add.add_argument("--identifier", default="")
    acc_add.set_defaults(handler=cmd_accounts)
    acc_rm = accounts_sub.add_parser("remove", help="delete one account slot")
    acc_rm.add_argument("--store", default="~/.kestrel/accounts.json")
    acc_rm.add_argument("--slot", required=True)
    acc_rm.set_defaults(handler=cmd_accounts)

    canary = subparsers.add_parser("canary", help="detect expired sessions/401s without logging secrets")
    canary.add_argument("--config", required=True, help="engagement TOML")
    canary.add_argument("--store", default="~/.kestrel/accounts.json")
    canary.add_argument("--proxy", help="gatekeeper proxy URL")
    canary.add_argument("--url", action="append", default=[], help="slot=url (use *=url as a default)")
    canary.add_argument("--slot", action="append", default=[], help="limit to these slots")
    canary.add_argument("--alive-marker", default="", help="body marker that proves the session is alive")
    canary.add_argument("--expired-marker", default="", help="body marker that proves the session expired")
    canary.add_argument("--event-log", help="JSONL event log path")
    canary.add_argument("--watch", action="store_true", help="poll forever")
    canary.add_argument("--interval", type=float, default=300.0, help="watch interval seconds")
    canary.add_argument("--json", action="store_true")
    canary.set_defaults(handler=cmd_canary)

    mailbox = subparsers.add_parser("mailbox", help="deterministic read-only mail verification poller")
    mailbox.add_argument("--file-dir", help="read .eml files from this directory (offline)")
    mailbox.add_argument("--imap-host", help="IMAP server host")
    mailbox.add_argument("--imap-port", type=int, default=993)
    mailbox.add_argument("--imap-user", help="IMAP user")
    mailbox.add_argument("--imap-password-env", default="IMAP_PASSWORD", help="environment variable holding the IMAP password")
    mailbox.add_argument("--imap-mailbox", default="INBOX")
    mailbox.add_argument("--imap-plaintext-localhost", action="store_true", help="allow non-TLS IMAP to localhost only")
    mailbox.add_argument("--expected-host", action="append", default=[], help="only accept links on this host")
    mailbox.add_argument("--recipient", default="", help="only accept mail sent to this address")
    mailbox.add_argument("--prefer", choices=["link", "code"], default="link")
    mailbox.add_argument("--start-uid", type=int, help="only inspect mail after this UID")
    mailbox.add_argument("--interval", type=float, default=5.0)
    mailbox.add_argument("--timeout", type=float, default=180.0)
    mailbox.add_argument("--json", action="store_true")
    mailbox.add_argument("--redact", action="store_true", help="hide the extracted token value")
    mailbox.set_defaults(handler=cmd_mailbox)

    auth = subparsers.add_parser("auth", help="auto-register/login accounts through a JSON profile")
    auth.add_argument("--config", required=True, help="engagement TOML")
    auth.add_argument("--profile", required=True, help="auth profile JSON")
    auth.add_argument("--base-url", required=True, help="target base URL")
    auth.add_argument("--action", choices=["run", "register", "login", "ensure", "resume"], default="run")
    auth.add_argument("--slot", default="primary")
    auth.add_argument("--slots", nargs="+", help="slots for --action ensure")
    auth.add_argument("--request-id", help="HITL request id for --action resume")
    auth.add_argument("--answer", default="", help="CAPTCHA answer for --action resume")
    auth.add_argument("--captcha-answer", default="", help="optional CAPTCHA answer for register/login")
    auth.add_argument("--store", default="~/.kestrel/accounts.json")
    auth.add_argument("--hitl-queue", default="~/.kestrel/hitl-queue.json")
    auth.add_argument("--proxy", help="gatekeeper proxy URL")
    auth.add_argument("--mail-file-dir", help="offline .eml directory for verification mail")
    auth.add_argument("--imap-host", help="IMAP host for verification mail")
    auth.add_argument("--imap-user", help="IMAP user")
    auth.add_argument("--imap-password-env", default="IMAP_PASSWORD")
    auth.add_argument("--json", action="store_true")
    auth.set_defaults(handler=cmd_auth)

    hitl = subparsers.add_parser("hitl", help="list and resolve human-in-the-loop CAPTCHA requests")
    hitl_sub = hitl.add_subparsers(dest="action", required=True)
    hitl_list = hitl_sub.add_parser("list", help="list requests")
    hitl_list.add_argument("--queue", default="~/.kestrel/hitl-queue.json")
    hitl_list.add_argument("--status", choices=["pending", "approved", "rejected"], help="filter by status")
    hitl_list.add_argument("--json", action="store_true")
    hitl_list.set_defaults(handler=cmd_hitl)
    hitl_ok = hitl_sub.add_parser("approve", help="approve a pending request with an answer")
    hitl_ok.add_argument("--queue", default="~/.kestrel/hitl-queue.json")
    hitl_ok.add_argument("--id", required=True)
    hitl_ok.add_argument("--answer", required=True)
    hitl_ok.add_argument("--note", default="")
    hitl_ok.set_defaults(handler=cmd_hitl)
    hitl_no = hitl_sub.add_parser("reject", help="reject a pending request")
    hitl_no.add_argument("--queue", default="~/.kestrel/hitl-queue.json")
    hitl_no.add_argument("--id", required=True)
    hitl_no.add_argument("--note", default="")
    hitl_no.set_defaults(handler=cmd_hitl)

    oob = subparsers.add_parser("oob", help="Interactsh client and loopback OOB listener")
    oob_sub = oob.add_subparsers(dest="action", required=True)
    oob_serve = oob_sub.add_parser("serve", help="run a loopback callback listener")
    oob_serve.add_argument("--host", default="127.0.0.1")
    oob_serve.add_argument("--port", type=int, default=0)
    oob_serve.add_argument("--log", help="JSONL callback log path")
    oob_serve.set_defaults(handler=cmd_oob)
    oob_reg = oob_sub.add_parser("register", help="register with Interactsh, save state and print a payload")
    oob_reg.add_argument("--server", default="https://oast.pro")
    oob_reg.add_argument("--token", help="fixed token (default: random)")
    oob_reg.add_argument("--state", default="~/.config/reconflow/oob-state.json", help="0600 state file used by oob poll")
    oob_reg.set_defaults(handler=cmd_oob)
    oob_poll = oob_sub.add_parser("poll", help="poll and decrypt Interactsh callbacks using saved state")
    oob_poll.add_argument("--server", default="https://oast.pro")
    oob_poll.add_argument("--token", help="match this token instead of the saved one")
    oob_poll.add_argument("--state", default="~/.config/reconflow/oob-state.json", help="state written by oob register")
    oob_poll.add_argument("--timeout", type=float, default=30.0)
    oob_poll.add_argument("--interval", type=float, default=3.0)
    oob_poll.add_argument("--deregister", action="store_true", help="deregister the Interactsh id after polling")
    oob_poll.add_argument("--json", action="store_true")
    oob_poll.set_defaults(handler=cmd_oob)

    confirm = subparsers.add_parser("confirm", help="run a registered fail-closed confirmer from an arms JSON file")
    confirm.add_argument("--input", required=True, help="JSON with confirmer, arms and kwargs")
    confirm.add_argument("--json", action="store_true", help="pretty-print the result")
    confirm.set_defaults(handler=cmd_confirm)

    scoped = subparsers.add_parser("scoped-tool", help="validated nmap/ffuf/Burp/Caido scope adapters")
    scoped.add_argument("--config", required=True, help="engagement TOML")
    scoped.add_argument("--out", default="tool-evidence", help="evidence directory (default: tool-evidence)")
    scoped_sub = scoped.add_subparsers(dest="tool", required=True)
    nmap = scoped_sub.add_parser("nmap", help="build (and optionally run) a scoped nmap command")
    nmap.add_argument("--target", required=True)
    nmap.add_argument("--ports", default="top-1000")
    nmap.add_argument("--service-detection", action="store_true")
    nmap.add_argument("--script", action="append", default=[])
    nmap.add_argument("--timing", type=int, default=3)
    nmap.add_argument("--output", default="nmap.xml")
    nmap.add_argument("--proxy", help="gatekeeper proxy URL")
    nmap.add_argument("--allow-direct", action="store_true", help="explicitly accept a direct scan when proxychains is absent")
    nmap.add_argument("--run", action="store_true", help="execute the validated command")
    nmap.set_defaults(handler=cmd_scoped_tool)
    ffuf = scoped_sub.add_parser("ffuf", help="build (and optionally run) a scoped ffuf command")
    ffuf.add_argument("--url", required=True, help="URL containing FUZZ")
    ffuf.add_argument("--wordlist", required=True)
    ffuf.add_argument("--method", default="GET")
    ffuf.add_argument("--body", default="")
    ffuf.add_argument("--rate", type=int, default=50)
    ffuf.add_argument("--threads", type=int, default=10)
    ffuf.add_argument("--timeout", type=int, default=10)
    ffuf.add_argument("--match-codes", default="")
    ffuf.add_argument("--output", default="ffuf.json")
    ffuf.add_argument("--proxy", required=True, help="gatekeeper proxy URL")
    ffuf.add_argument("--run", action="store_true", help="execute the validated command")
    ffuf.set_defaults(handler=cmd_scoped_tool)
    check = scoped_sub.add_parser("validate", help="validate a Burp/Caido/MCP request against scope")
    check.add_argument("--method", default="GET")
    check.add_argument("--url", required=True)
    check.add_argument("--proxy", help="gatekeeper proxy URL")
    check.add_argument("--no-require-proxy", action="store_true")
    check.set_defaults(handler=cmd_scoped_tool)

    imp = subparsers.add_parser("import-recon", help="merge nmap/ffuf output into a session's ranked surfaces")
    imp.add_argument("--session", required=True, help="target session directory")
    imp.add_argument("--config", help="optional engagement TOML; every surface is scope-checked")
    imp.add_argument("--nmap", help="nmap XML file")
    imp.add_argument("--ffuf", help="ffuf JSON file")
    imp.add_argument("--kestrel-bin", help="optional kestrel CLI for skill routing")
    imp.add_argument("--json", action="store_true")
    imp.set_defaults(handler=cmd_import_recon)

    inter = subparsers.add_parser("intercept", help="pull Burp/Caido history and import captures")
    inter_sub = inter.add_subparsers(dest="action", required=True)
    itools = inter_sub.add_parser("tools", help="list MCP tools that can read proxy history")
    itools.add_argument("--command", nargs="+", help="MCP stdio server command")
    itools.add_argument("--url", default="", help="MCP HTTP endpoint")
    itools.add_argument("--header", action="append", default=[], help="HTTP header Name: value (repeatable)")
    itools.add_argument("--framing", choices=["line", "content-length"], default="line")
    itools.add_argument("--timeout", type=float, default=20.0)
    itools.add_argument("--json", action="store_true")
    itools.set_defaults(handler=cmd_intercept)
    ipull = inter_sub.add_parser("pull", help="pull proxy history through an MCP server and persist it")
    ipull.add_argument("--command", nargs="+", help="MCP stdio server command")
    ipull.add_argument("--url", default="", help="MCP HTTP endpoint")
    ipull.add_argument("--header", action="append", default=[], help="HTTP header Name: value (repeatable)")
    ipull.add_argument("--framing", choices=["line", "content-length"], default="line")
    ipull.add_argument("--timeout", type=float, default=20.0)
    ipull.add_argument("--tool", help="history tool name (auto-detected when omitted)")
    ipull.add_argument("--arg", action="append", default=[], help="tool argument KEY=JSON (repeatable)")
    ipull.add_argument("--cursor-arg", default="cursor")
    ipull.add_argument("--max-records", type=int, default=5000)
    ipull.add_argument("--max-pages", type=int, default=20)
    ipull.add_argument("--session", help="session directory; exchanges go to <session>/exchanges.jsonl")
    ipull.add_argument("--out", help="explicit JSONL output path")
    ipull.add_argument("--replace", action="store_true", help="truncate the output before writing")
    ipull.add_argument("--json", action="store_true")
    ipull.set_defaults(handler=cmd_intercept)
    iimp = inter_sub.add_parser("import", help="import Burp XML, HAR, generic JSON, or raw HTTP")
    iimp.add_argument("--input", required=True, help="capture file (or - for stdin)")
    iimp.add_argument("--session", required=True, help="target session directory")
    iimp.add_argument("--out", help="explicit JSONL output path (default: <session>/exchanges.jsonl)")
    iimp.add_argument("--replace", action="store_true", help="truncate the output before writing")
    iimp.add_argument("--json", action="store_true")
    iimp.set_defaults(handler=cmd_intercept)

    report = subparsers.add_parser("report", help="SARIF and CVSS exports")
    report_sub = report.add_subparsers(dest="action", required=True)
    rsarif = report_sub.add_parser("sarif", help="export session packets as SARIF 2.1.0")
    rsarif.add_argument("--session", required=True)
    rsarif.add_argument("--out", help="output path (default: <session>/sarif.json)")
    rsarif.add_argument("--include-refuted", action="store_true")
    rsarif.add_argument("--verify", action="store_true", help="verify packet evidence against exchanges")
    rsarif.add_argument("--exchange-log", help="exchanges JSONL used by --verify")
    rsarif.add_argument("--json", action="store_true")
    rsarif.set_defaults(handler=cmd_report)
    rcvss = report_sub.add_parser("cvss", help="score one or more CVSS v3.1 vectors")
    rcvss.add_argument("vectors", nargs="+", help="CVSS:3.1/AV:... vectors")
    rcvss.add_argument("--json", action="store_true")
    rcvss.set_defaults(handler=cmd_report)

    totp_cmd = subparsers.add_parser("totp", help="generate a TOTP code without logging the secret")
    totp_cmd.add_argument("--secret", default="", help="base32 shared secret")
    totp_cmd.add_argument("--otpauth", default="", help="otpauth:// provisioning URI")
    totp_cmd.add_argument("--at", type=float, help="epoch seconds (default: now)")
    totp_cmd.add_argument("--digits", type=int, default=6, help="code length for --secret (6..8)")
    totp_cmd.add_argument("--period", type=int, default=30, help="time step for --secret (default: 30)")
    totp_cmd.add_argument("--algorithm", default="SHA1", help="HMAC algorithm for --secret (SHA1|SHA256|SHA512)")
    totp_cmd.add_argument("--json", action="store_true")
    totp_cmd.set_defaults(handler=cmd_totp)

    refresh = subparsers.add_parser("auth-refresh", help="redeem refresh tokens for one or all account slots")
    refresh.add_argument("--config", required=True)
    refresh.add_argument("--store", default="~/.kestrel/accounts.json")
    refresh.add_argument("--slot", action="append", default=[])
    refresh.add_argument("--all", action="store_true", help="refresh every slot that has a refresh_token")
    refresh.add_argument("--force", action="store_true", help="refresh even when the access token is not near expiry")
    refresh.add_argument("--proxy", help="gatekeeper proxy URL")
    refresh.add_argument("--json", action="store_true")
    refresh.set_defaults(handler=cmd_auth_refresh)

    hunt = subparsers.add_parser("hunt-plan", help="rank low-cost web chain hypotheses from a session")
    hunt.add_argument("--session", required=True)
    hunt.add_argument("--config", help="optional engagement TOML; every surface is scope-checked")
    hunt.add_argument("--top", type=int, default=12)
    hunt.add_argument("--no-write", action="store_true", help="print only; do not write hunt-plan.json/.md")
    hunt.add_argument("--json", action="store_true")
    hunt.set_defaults(handler=cmd_hunt_plan)

    dash = subparsers.add_parser("dashboard", help="unified local web console (sessions, approvals, Morning Report)")
    dash.add_argument("--sessions-root", default="targets", help="directory containing target sessions (default: targets)")
    dash.add_argument("--host", default="127.0.0.1")
    dash.add_argument("--port", type=int, default=8095)
    dash.add_argument("--token", default="", help="dashboard token (prefer --token-env)")
    dash.add_argument("--token-env", default="RECONFLOW_DASHBOARD_TOKEN", help="environment variable holding the token")
    dash.add_argument("--require-token", action="store_true", help="refuse to start without a token")
    dash.add_argument("--hive-url", default="http://127.0.0.1:8787")
    dash.add_argument("--hive-token", default="", help="hive x-hive-token (prefer --hive-token-env)")
    dash.add_argument("--hive-token-env", default="HIVE_TOKEN")
    dash.add_argument("--kestrel-bin", help="kestrel CLI used by the Morning Report packet gate")
    dash.add_argument("--actor", default="dashboard")
    dash.set_defaults(handler=cmd_dashboard)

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
    print(
        f"waf-breaker enabled={config.waf.enabled} threshold={config.waf.failure_threshold} "
        f"cooldown={config.waf.cooldown_seconds}s"
        + (f" events={server.waf_log}" if server.waf_log else "")
    )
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




def _mcp_client_kwargs(args: argparse.Namespace) -> dict[str, object]:
    from .core import ConfigError

    if bool(args.command) == bool(args.url):
        raise ConfigError("pass exactly one of --command (stdio) or --url (HTTP)")
    headers: dict[str, str] = {}
    for raw in args.header:
        name, sep, value = raw.partition(":")
        if not sep or not name.strip() or "\r" in raw or "\n" in raw:
            raise ConfigError(f"--header must be 'Name: value', got {raw!r}")
        headers[name.strip()] = value.strip()
    return {
        "command": args.command,
        "url": args.url,
        "headers": headers,
        "timeout": args.timeout,
        "framing": args.framing,
    }


def _tool_arguments(raw: list[str]) -> dict[str, object]:
    import json

    from .core import ConfigError

    arguments: dict[str, object] = {}
    for item in raw:
        key, sep, value = item.partition("=")
        if not sep or not key.strip():
            raise ConfigError(f"--arg must be KEY=JSON, got {item!r}")
        try:
            arguments[key.strip()] = json.loads(value)
        except json.JSONDecodeError:
            arguments[key.strip()] = value
    return arguments


def cmd_intercept(args: argparse.Namespace) -> int:
    import json

    from .core import ConfigError
    from .intercept import (
        InterceptError,
        discover_history_tools,
        import_to_session,
        pull_history,
        write_exchanges,
    )
    from .mcp_client import MCPError, open_client

    if args.action == "import":
        try:
            if args.input == "-":
                payload = sys.stdin.buffer.read()
            else:
                payload = Path(args.input).expanduser().read_bytes()
            result = import_to_session(
                args.session,
                payload,
                exchange_log=args.out,
                append=not args.replace,
            )
        except (InterceptError, OSError) as exc:
            print(f"import failed: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            print(
                f"imported {result['records']} records from {result['source']} "
                f"(skipped {result['skipped']}); wrote {result['written']} "
                f"(duplicates {result['duplicates']}) to {result['path']}"
            )
            for warning in result.get("warnings") or []:
                print(f"warning: {warning}", file=sys.stderr)
        return 0

    try:
        with open_client(**_mcp_client_kwargs(args)) as client:  # type: ignore[arg-type]
            if args.action == "tools":
                ranked = discover_history_tools(client)
                if args.json:
                    print(json.dumps([tool.as_dict() for tool in ranked], indent=2))
                else:
                    if not ranked:
                        print("no history-reading tool found; pass --tool explicitly")
                    for tool in ranked:
                        print(f"{tool.score:>3}  {tool.name}  {tool.description[:100]}")
                return 0
            result = pull_history(
                client,
                tool=args.tool or "",
                arguments=_tool_arguments(args.arg),
                cursor_arg=args.cursor_arg,
                max_records=args.max_records,
                max_pages=args.max_pages,
            )
    except (ConfigError, MCPError, InterceptError, OSError) as exc:
        print(f"intercept failed: {exc}", file=sys.stderr)
        return 2
    destination = args.out or (str(Path(args.session).expanduser() / "exchanges.jsonl") if args.session else "")
    if not destination:
        print("pass --session or --out to persist the pulled history", file=sys.stderr)
        return 2
    try:
        written = write_exchanges(destination, result.records, append=not args.replace)
    except (InterceptError, OSError) as exc:
        print(f"write failed: {exc}", file=sys.stderr)
        return 2
    report = {**result.as_dict(), **written}
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(
            f"pulled {report['records']} records in {report['pages']} pages from {report['tool']}; "
            f"wrote {written['written']} (duplicates {written['duplicates']}) to {written['path']}"
        )
        for warning in result.warnings:
            print(f"warning: {warning}", file=sys.stderr)
    return 0


def cmd_import_recon(args: argparse.Namespace) -> int:
    import json

    from .recon_import import ReconImportError, import_recon

    if not args.nmap and not args.ffuf:
        print("pass at least one of --nmap or --ffuf", file=sys.stderr)
        return 2
    try:
        config = load_config(args.config) if args.config else None
        summary = import_recon(
            args.session,
            config=config,
            nmap=args.nmap,
            ffuf=args.ffuf,
            kestrel_bin=args.kestrel_bin,
        )
    except (ConfigError, ScopeError, ReconImportError, OSError) as exc:
        print(f"recon import failed: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print(
            f"parsed {summary['parsed']} surfaces, kept {summary['kept']} in scope "
            f"(+{summary['ranked_added']} ranked, {summary['ranked_updated']} updated, "
            f"{summary['coverage_seeded']} coverage entries seeded)"
        )
        if summary["out_of_scope"]:
            print(f"dropped {summary['out_of_scope']} out-of-scope surfaces", file=sys.stderr)
        for warning in summary.get("warnings") or []:
            print(f"warning: {warning}", file=sys.stderr)
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    import json

    from .sarif import SarifError, export_session_sarif
    from .scoring import CvssError, score_vector

    if args.action == "cvss":
        try:
            scores = [score_vector(vector) for vector in args.vectors]
        except CvssError as exc:
            print(f"invalid CVSS vector: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps([score.as_dict() for score in scores], indent=2, ensure_ascii=False))
        else:
            for score in scores:
                print(
                    f"{score.base_score} {score.base_severity}  {score.vector}"
                    + (
                        f"  (temporal {score.temporal_score} {score.temporal_severity})"
                        if score.temporal_score is not None
                        else ""
                    )
                )
        return 0
    session = Path(args.session).expanduser()
    destination = Path(args.out).expanduser() if args.out else session / "sarif.json"
    exchange_log = args.exchange_log or (str(session / "exchanges.jsonl") if args.verify else None)
    try:
        result = export_session_sarif(
            session,
            destination,
            include_refuted=args.include_refuted,
            verify=args.verify,
            exchange_log=exchange_log,
        )
    except (SarifError, OSError, ValueError) as exc:
        print(f"sarif export failed: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result.as_dict(), indent=2, ensure_ascii=False))
    else:
        print(
            f"exported {result.exported} results, skipped {result.skipped}, "
            f"{len(result.notifications)} notifications to {destination}"
        )
        for notification in result.notifications[:20]:
            print(f"notice: {notification.get('message', {}).get('text', '')}", file=sys.stderr)
    return 0


def cmd_totp(args: argparse.Namespace) -> int:
    import json
    import time

    from .totp import TotpError, parse_otpauth, totp

    if bool(args.secret) == bool(args.otpauth):
        print("pass exactly one of --secret or --otpauth", file=sys.stderr)
        return 2
    try:
        if args.otpauth:
            auth = parse_otpauth(args.otpauth)
            payload = {
                "code": auth.code(args.at),
                "remaining": auth.remaining(args.at),
                **auth.public(),
            }
        else:
            code = totp(
                args.secret,
                args.at,
                digits=args.digits,
                period=args.period,
                algorithm=args.algorithm,
            )
            moment = time.time() if args.at is None else float(args.at)
            payload = {
                "code": code,
                "remaining": args.period - int(moment) % args.period,
                "digits": len(code),
                "period": args.period,
                "algorithm": args.algorithm.upper(),
            }
    except TotpError as exc:
        print(f"totp failed: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"{payload['code']}  ({payload['remaining']}s remaining)")
    return 0


def cmd_auth_refresh(args: argparse.Namespace) -> int:
    import json

    from .accounts import AccountStore
    from .net import RateLimiter
    from .oauth import TokenRefresher

    config = load_config(args.config)
    store = AccountStore(args.store)
    slots: list[str] = list(args.slot)
    if args.all:
        slots.extend(
            slot for slot, account in store.load().items()
            if account.refresh_token
        )
    seen: set[str] = set()
    unique = [slot for slot in slots if not (slot in seen or seen.add(slot))]
    if not unique:
        print("pass --slot or --all (and ensure the account has a refresh_token)", file=sys.stderr)
        return 2
    refresher = TokenRefresher(
        config.scope,
        store,
        proxy=args.proxy,
        limiter=RateLimiter(config.rate_limit.requests_per_second),
        timeout=config.run.timeout,
        user_agent=config.run.user_agent,
    )
    results = [refresher.refresh(slot, force=args.force) for slot in unique]
    if args.json:
        print(json.dumps([result.as_dict() for result in results], indent=2, ensure_ascii=False))
    else:
        for result in results:
            state = "ok" if result.ok else "failed"
            print(f"{result.slot:<16} {state:<8} {result.reason}")
    return 0 if all(result.ok for result in results) else 1


def cmd_hunt_plan(args: argparse.Namespace) -> int:
    import json

    from .chains import plan_from_session, render_hunt_markdown

    try:
        config = load_config(args.config) if args.config else None
        plan = plan_from_session(
            args.session,
            config=config,
            top=args.top,
            write=not args.no_write,
        )
    except (ConfigError, ScopeError, OSError, ValueError) as exc:
        print(f"hunt plan failed: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(plan, indent=2, ensure_ascii=False))
    else:
        print(render_hunt_markdown(plan), end="")
    return 0


def cmd_accounts(args: argparse.Namespace) -> int:
    import getpass
    import json

    from .accounts import Account, AccountStore

    store = AccountStore(args.store)
    if args.action == "list":
        rows = store.list(public=True)
        if args.json:
            print(json.dumps(rows, indent=2, ensure_ascii=False))
        else:
            if not rows:
                print("no accounts in the vault")
            for row in rows:
                print(f"{row.get('slot', ''):<16} {row.get('email', ''):<32} {row.get('status', ''):<12} {row.get('last_verdict', '') or '-'}")
        return 0
    if args.action == "remove":
        removed = store.remove(args.slot)
        print("removed" if removed else "not found")
        return 0 if removed else 1
    password = args.password
    if args.password_stdin:
        password = getpass.getpass("account password: ")
    if not password:
        print("password is required (use --password-stdin)", file=sys.stderr)
        return 2
    try:
        account = Account(slot=args.slot, email=args.email, password=password, identifier=args.identifier or args.email)
    except ValueError as exc:
        print(f"invalid account: {exc}", file=sys.stderr)
        return 2
    store.upsert(account)
    print(f"stored slot {account.slot} ({account.email}) in {store.path}")
    return 0


def _parse_canary_urls(raw: list[str], config) -> dict[str, str]:
    urls: dict[str, str] = {}
    for item in raw:
        slot, sep, url = item.partition("=")
        if not sep or not slot or not url:
            raise ConfigError(f"--url must be slot=url, got {item!r}")
        config.scope.check_url(url)
        urls[slot] = url
    return urls


def cmd_canary(args: argparse.Namespace) -> int:
    import json
    import threading

    from .accounts import AccountStore, AuthCanary, CanaryService
    from .net import RateLimiter

    config = load_config(args.config)
    store = AccountStore(args.store)
    urls = _parse_canary_urls(args.url, config)
    if not urls:
        print("at least one --url slot=url is required", file=sys.stderr)
        return 2
    canary = AuthCanary(
        config.scope,
        proxy=args.proxy,
        limiter=RateLimiter(config.rate_limit.requests_per_second),
        timeout=config.run.timeout,
        user_agent=config.run.user_agent,
        alive_marker=args.alive_marker,
        expired_marker=args.expired_marker,
    )
    service = CanaryService(store, canary, urls, event_log=args.event_log)
    if args.watch:
        stop = threading.Event()
        try:
            results = service.watch(interval=args.interval, stop_event=stop)
        except KeyboardInterrupt:
            stop.set()
            results = []
    else:
        results = service.run_once(args.slot or None)
    bad = [r for r in results if r.verdict in ("EXPIRED", "ERROR", "DENIED")]
    if args.json:
        print(json.dumps([r.as_dict() for r in results], indent=2, ensure_ascii=False))
    else:
        for row in results:
            print(f"{row.slot:<16} {row.verdict:<10} status={row.status} {row.reason}")
    return 1 if bad else 0


def cmd_mailbox(args: argparse.Namespace) -> int:
    import json
    import os

    from .mailbox import FileMailSource, ImapMailSource, MailPoller

    if bool(args.file_dir) == bool(args.imap_host):
        print("choose exactly one of --file-dir or --imap-host", file=sys.stderr)
        return 2
    source = None
    if args.file_dir:
        source = FileMailSource(args.file_dir)
    else:
        password = os.environ.get(args.imap_password_env, "")
        if not password:
            print(f"set {args.imap_password_env} to the IMAP password", file=sys.stderr)
            return 2
        if not args.imap_user:
            print("--imap-user is required with --imap-host", file=sys.stderr)
            return 2
        source = ImapMailSource(
            args.imap_host,
            port=args.imap_port,
            user=args.imap_user,
            password=password,
            mailbox=args.imap_mailbox,
            ssl=not args.imap_plaintext_localhost,
            allow_plaintext_localhost=args.imap_plaintext_localhost,
        )
    try:
        poller = MailPoller(source, poll_interval=args.interval, timeout=args.timeout)
        start_uid = args.start_uid
        if start_uid is None and args.file_dir:
            start_uid = 0
        found = poller.wait_for(
            expected_hosts=tuple(args.expected_host),
            recipient=args.recipient,
            start_uid=start_uid,
            prefer=args.prefer,
        )
    finally:
        try:
            source.close()
        except Exception:
            pass
    if found is None:
        print("no verification message found", file=sys.stderr)
        return 1
    payload = found.public() if args.redact else found.as_dict()
    print(json.dumps(payload, indent=2, ensure_ascii=False) if args.json else f"{payload['kind']}: {payload['value']} (uid {payload['uid']})")
    return 0


def cmd_auth(args: argparse.Namespace) -> int:
    import json
    import os

    from .accounts import AccountStore
    from .authflow import AuthProfile, AuthRunner, HitlQueue
    from .mailbox import FileMailSource, ImapMailSource, MailPoller
    from .net import RateLimiter

    config = load_config(args.config)
    config.scope.check_url(args.base_url)
    profile = AuthProfile.load(args.profile)
    store = AccountStore(args.store)
    hitl = HitlQueue(args.hitl_queue)
    mail = None
    mail_source = None
    if args.mail_file_dir:
        mail_source = FileMailSource(args.mail_file_dir)
        mail = MailPoller(mail_source, timeout=180.0)
    elif args.imap_host:
        password = os.environ.get(args.imap_password_env, "")
        if not password:
            print(f"set {args.imap_password_env} to the IMAP password", file=sys.stderr)
            return 2
        if not args.imap_user:
            print("--imap-user is required with --imap-host", file=sys.stderr)
            return 2
        mail_source = ImapMailSource(args.imap_host, user=args.imap_user, password=password)
        mail = MailPoller(mail_source, timeout=180.0)
    runner = AuthRunner(
        profile,
        config.scope,
        store,
        proxy=args.proxy,
        limiter=RateLimiter(config.rate_limit.requests_per_second),
        hitl=hitl,
        mail=mail,
        timeout=config.run.timeout,
        user_agent=config.run.user_agent,
    )
    try:
        if args.action == "run":
            outcome = runner.run(args.slot, args.base_url, captcha_answer=args.captcha_answer)
        elif args.action == "register":
            outcome = runner.register(args.slot, args.base_url, captcha_answer=args.captcha_answer)
        elif args.action == "login":
            outcome = runner.login(args.slot, args.base_url, captcha_answer=args.captcha_answer)
        elif args.action == "ensure":
            outcomes = runner.ensure(args.slots or [args.slot], args.base_url)
            print(json.dumps([row.as_dict() for row in outcomes], indent=2, ensure_ascii=False))
            return 0 if all(row.ok for row in outcomes) else 1
        else:
            if not args.request_id:
                print("--request-id is required for --action resume", file=sys.stderr)
                return 2
            outcome = runner.resume(args.request_id, args.base_url, answer=args.answer)
    finally:
        if mail_source is not None:
            try:
                mail_source.close()
            except Exception:
                pass
    print(json.dumps(outcome.as_dict(), indent=2, ensure_ascii=False))
    return 0 if outcome.ok else 1


def cmd_hitl(args: argparse.Namespace) -> int:
    import json

    from .authflow import HitlQueue

    queue = HitlQueue(args.queue)
    if args.action == "list":
        rows = queue.list(status=args.status or "pending")
        if args.json:
            print(json.dumps([row.as_dict() for row in rows], indent=2, ensure_ascii=False))
        else:
            if not rows:
                print("no requests")
            for row in rows:
                print(f"{row.id}  {row.status:<9} {row.slot:<12} {row.kind:<10} {row.stage:<10} {row.url}")
        return 0
    approved = args.action == "approve"
    row = queue.resolve(args.id, approved=approved, answer=getattr(args, "answer", ""), note=getattr(args, "note", ""))
    if row is None:
        print(f"request not found: {args.id}", file=sys.stderr)
        return 1
    print(json.dumps(row.as_dict(), indent=2, ensure_ascii=False))
    return 0


def cmd_oob(args: argparse.Namespace) -> int:
    import json
    import time

    from .oob import InteractshClient, LocalOobListener, OobError, new_token

    if args.action == "serve":
        try:
            listener = LocalOobListener(host=args.host, port=args.port, log_path=args.log)
            listener.start()
        except (OobError, OSError) as exc:
            print(f"oob listener error: {exc}", file=sys.stderr)
            return 2
        print(f"oob listener on {listener.url}", flush=True)
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass
        finally:
            listener.stop()
        return 0
    state_path = Path(str(getattr(args, "state", "") or "~/.config/reconflow/oob-state.json")).expanduser()
    client = None
    deregister = bool(getattr(args, "deregister", False))
    try:
        token = str(getattr(args, "token", "") or "")
        if args.action == "poll":
            if not state_path.is_file():
                print(f"no OOB state at {state_path}; run oob register first", file=sys.stderr)
                return 2
            client, saved_token = InteractshClient.load_state(state_path)
            token = token or saved_token or new_token()
            print(f"domain: {client.domain}")
            print(f"payload: {client.payload(token)}")
        else:
            client = InteractshClient(args.server)
            client.register()
            token = token or new_token()
            client.save_state(state_path, token=token)
            deregister = False
            print(f"domain: {client.domain}")
            print(f"payload: {client.payload(token)}")
            print(f"state: {state_path}")
            return 0
        deadline = time.monotonic() + max(0.0, args.timeout)
        while True:
            events = client.poll()
            if events:
                print(json.dumps(events, indent=2, ensure_ascii=False) if args.json else json.dumps(events, ensure_ascii=False))
                if any(token in json.dumps(event, default=str) for event in events):
                    return 0
            if time.monotonic() >= deadline:
                print("no callback received", file=sys.stderr)
                return 1
            time.sleep(max(0.5, args.interval))
    except (OobError, OSError, ValueError) as exc:
        print(f"oob error: {exc}", file=sys.stderr)
        return 2
    finally:
        if client is not None:
            try:
                client.close(deregister=deregister)
            except Exception:
                pass


def cmd_confirm(args: argparse.Namespace) -> int:
    import json

    from .confirmers import FAIL, INCONCLUSIVE, PASS, Arm, confirm

    raw = Path(args.input).expanduser().read_text(encoding="utf-8")
    payload = json.loads(raw)
    if not isinstance(payload, dict):
        print("input must be a JSON object", file=sys.stderr)
        return 2
    name = str(payload.get("confirmer") or "")
    arms = payload.get("arms") or {}
    kwargs = payload.get("kwargs") or {}
    if not name or not isinstance(arms, dict) or not isinstance(kwargs, dict):
        print("input needs confirmer, arms object and kwargs object", file=sys.stderr)
        return 2
    try:
        result = confirm(name, {key: Arm.from_dict(value) for key, value in arms.items()}, **kwargs)
    except (KeyError, TypeError, ValueError) as exc:
        print(f"confirmer error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result.as_dict(), indent=2, ensure_ascii=False))
    return 0 if result.verdict == PASS else (1 if result.verdict == FAIL else 3)


def cmd_scoped_tool(args: argparse.Namespace) -> int:
    import json

    from .scope_tools import (
        FfufOptions,
        NmapOptions,
        ToolScopeError,
        build_ffuf,
        build_nmap,
        run_tool,
        validate_request,
    )

    config = load_config(args.config)
    try:
        if args.tool == "nmap":
            command = build_nmap(
                config,
                NmapOptions(
                    target=args.target,
                    ports=args.ports,
                    service_detection=args.service_detection,
                    scripts=tuple(args.script),
                    timing=args.timing,
                    output=args.output,
                    allow_direct=args.allow_direct,
                ),
                proxy=args.proxy,
                evidence_dir=args.out,
            )
        elif args.tool == "ffuf":
            command = build_ffuf(
                config,
                FfufOptions(
                    url=args.url,
                    wordlist=args.wordlist,
                    method=args.method,
                    body=args.body,
                    rate=args.rate,
                    threads=args.threads,
                    timeout=args.timeout,
                    match_codes=args.match_codes,
                    output=args.output,
                ),
                proxy=args.proxy,
                evidence_dir=args.out,
            )
        else:
            decision = validate_request(
                config,
                args.method,
                args.url,
                proxy=args.proxy,
                require_proxy=not args.no_require_proxy,
            )
            print(json.dumps(decision.as_dict(), indent=2, ensure_ascii=False))
            return 0 if decision.allowed else 1
    except ToolScopeError as exc:
        print(f"scope tool error: {exc}", file=sys.stderr)
        return 3
    print(json.dumps(command.as_dict(), indent=2, ensure_ascii=False))
    if not args.run:
        return 0
    result = run_tool(command, evidence_dir=args.out)
    if result.stdout:
        print(result.stdout)
    if result.stderr:
        print(result.stderr, file=sys.stderr)
    return int(result.exit_code)


def cmd_dashboard(args: argparse.Namespace) -> int:
    import os

    from .dashboard import run_dashboard

    token = args.token or os.environ.get(args.token_env, "")
    hive_token = args.hive_token or os.environ.get(args.hive_token_env, "")
    if args.require_token and not token:
        print(f"refusing to start without a token (set {args.token_env})", file=sys.stderr)
        return 2
    try:
        run_dashboard(
            host=args.host,
            port=args.port,
            sessions_root=args.sessions_root,
            token=token,
            hive_url=args.hive_url,
            hive_token=hive_token,
            kestrel_bin=args.kestrel_bin,
            actor=args.actor,
        )
    except (ValueError, OSError) as exc:
        print(f"dashboard error: {exc}", file=sys.stderr)
        return 2
    return 0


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


if __name__ == "__main__":  # pragma: no cover - module entry point
    raise SystemExit(main())
