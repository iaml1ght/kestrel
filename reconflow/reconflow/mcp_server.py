"""Zero-dependency JSON-RPC 2.0 MCP Server bridging kestrel-hunt + hive.

Allows any local MCP client (Antigravity, DeepAI, Claude Desktop, Cursor, etc.) to:
- manage multi-target sessions and import CSV scopes (fail-closed, authorized=false)
- explicitly approve scopes and sync to Kestrel/Burp/Caido/Gatekeeper
- generate fail-closed Morning Reports grouped by severity and 5 coverage buckets
- verify findings through both `kestrel packet check` and `reconflow verify-packet`
- route playbooks from the 151 kestrel skills
- dispatch async overnight missions, schedule cron routines, and decide approvals in `hive`
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, BinaryIO

from .bridge import verify_exchange_evidence
from .core import ConfigError, ScopeError, load_config
from .digest import _run_kestrel_packet_check, build_morning_digest, render_morning_markdown
from .scope_import import approve_scope_file, import_csv_to_session

SERVER_NAME = "kestrel-mcp"
SERVER_VERSION = "1.0.0"
DEFAULT_PROTOCOL = "2024-11-05"
_SUPPORTED_PROTOCOLS = {"2024-11-05", "2025-03-26", "2025-06-18"}
MAX_RPC_BYTES = 16 * 1024 * 1024


def _safe_session_name(name: str) -> str:
    cleaned = (name or "").strip()
    if not cleaned or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", cleaned) or ".." in cleaned:
        raise ValueError(f"invalid session name: {name!r}")
    return cleaned


class HiveClient:
    """Thin HTTP client for a running hive daemon (e.g. http://127.0.0.1:8787)."""

    def __init__(self, base_url: str = "http://127.0.0.1:8787", token: str = "", timeout: float = 8.0):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _req(self, method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
        url = f"{self.base_url}{path}"
        headers = {"Accept": "application/json"}
        if self.token:
            headers["x-hive-token"] = self.token
        data: bytes | None = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
            raise RuntimeError(f"hive HTTP {exc.code} on {method} {path}: {detail}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise RuntimeError(f"hive unreachable at {self.base_url}: {exc}") from exc

    def overview(self) -> dict[str, Any]:
        return self._req("GET", "/api/overview")

    def tasks(self, limit: int = 30) -> list[dict[str, Any]]:
        return self._req("GET", f"/api/tasks?limit={int(limit)}")

    def task_detail(self, task_id: str) -> dict[str, Any]:
        safe_id = _safe_session_name(task_id)
        return self._req("GET", f"/api/tasks/{safe_id}")

    def create_task(self, prompt: str, *, bot: str = "hunter", channel: str = "main", acceptance: str = "") -> dict[str, Any]:
        return self._req("POST", "/api/tasks", {
            "prompt": prompt,
            "bot": bot,
            "channel": channel,
            "acceptance": acceptance,
        })

    def send_chat(self, text: str, *, bot: str = "boss", channel: str = "main") -> dict[str, Any]:
        return self._req("POST", "/api/chat", {"text": text, "bot": bot, "channel": channel})

    def approvals(self) -> list[dict[str, Any]]:
        return self._req("GET", "/api/approvals")

    def decide_approval(self, approval_id: str, ok: bool, note: str = "") -> dict[str, Any]:
        safe_id = _safe_session_name(approval_id)
        return self._req("POST", f"/api/approvals/{safe_id}", {"ok": bool(ok), "note": note})

    def routines(self) -> list[dict[str, Any]]:
        return self._req("GET", "/api/routines")

    def add_routine(self, name: str, cron: str, prompt: str, *, bot: str = "hunter", channel: str = "main") -> dict[str, Any]:
        return self._req("POST", "/api/routines", {
            "name": name,
            "cron": cron,
            "prompt": prompt,
            "bot": bot,
            "channel": channel,
        })

    def delete_routine(self, routine_id: str) -> dict[str, Any]:
        safe_id = _safe_session_name(routine_id)
        return self._req("DELETE", f"/api/routines/{safe_id}")

    def toggle_routine(self, routine_id: str) -> dict[str, Any]:
        safe_id = _safe_session_name(routine_id)
        return self._req("POST", f"/api/routines/{safe_id}/toggle", {})


class KestrelMCPServer:
    """Stateful MCP request handler for kestrel-hunt + hive."""

    def __init__(
        self,
        root_dir: str | Path,
        *,
        kestrel_bin: str | Path | None = None,
        hive_url: str = "http://127.0.0.1:8787",
        hive_token: str = "",
    ):
        self.root_dir = Path(root_dir).expanduser().resolve()
        self.targets_dir = self.root_dir / "targets"
        if kestrel_bin is not None:
            self.kestrel_bin: Path | None = Path(kestrel_bin).expanduser().resolve()
        else:
            candidate = self.root_dir / "kestrel-skills" / "bin" / "kestrel"
            self.kestrel_bin = candidate if candidate.is_file() else None
        self.hive_url = hive_url
        self.hive_token = hive_token
        self.hive = HiveClient(hive_url, token=hive_token)

    def resolve_session_dir(self, session: str) -> Path:
        safe = _safe_session_name(session)
        if safe == "lab" and (self.root_dir / "lab").is_dir():
            return (self.root_dir / "lab").resolve()
        return (self.targets_dir / safe).resolve()

    def tool_definitions(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "list_sessions",
                "description": "List all bug bounty target sessions under targets/ (and lab/) with scope authorization status, packet counts, and exchange log counts.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            },
            {
                "name": "import_scope_csv",
                "description": "Import a HackerOne/Bugcrowd/Intigriti/YesWeHack/generic scope CSV (by file path or raw CSV text) into targets/<session>/scope.toml. Always creates a fail-closed draft with authorized=false and returns operator warnings.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": {"type": "string", "description": "Target session directory name, e.g. acme-bounty"},
                        "program": {"type": "string", "description": "Program name (defaults to session)"},
                        "csv_path": {"type": "string", "description": "Path to downloaded CSV file"},
                        "csv_text": {"type": "string", "description": "Raw CSV content (alternative to csv_path)"},
                        "platform": {"type": "string", "enum": ["auto", "hackerone", "bugcrowd", "intigriti", "yeswehack", "generic"], "default": "auto"},
                        "include_non_bounty": {"type": "boolean", "default": False},
                        "requests_per_second": {"type": "number", "default": 3.0},
                        "force": {"type": "boolean", "default": False},
                    },
                    "required": ["session"],
                },
            },
            {
                "name": "approve_scope",
                "description": "Explicitly set authorized=true on targets/<session>/scope.toml after human review and regenerate kestrel/burp/caido/gatekeeper scope files.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": {"type": "string", "description": "Target session name"},
                        "authorized_by": {"type": "string", "description": "Program URL or explicit authorization attestation"},
                    },
                    "required": ["session", "authorized_by"],
                },
            },
            {
                "name": "morning_report",
                "description": "Generate a fail-closed Morning Report digest for a session: overview metrics, CONFIRMED findings sorted by severity (CRITICAL..INFO, only packets passing verification gates), SUSPECT leads, HYPOTHESIS queue, BLOCKED items, KILLED/failed attacks, and optional live hive status.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": {"type": "string", "description": "Target session name (or 'lab')"},
                        "format": {"type": "string", "enum": ["markdown", "json", "both"], "default": "markdown"},
                        "include_hive": {"type": "boolean", "default": True},
                    },
                    "required": ["session"],
                },
            },
            {
                "name": "verify_finding",
                "description": "Run both fail-closed verification gates (kestrel packet check + reconflow verify-packet against exchanges.jsonl) on a finding packet.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": {"type": "string", "description": "Target session name (or 'lab')"},
                        "packet": {"type": "string", "description": "Packet filename inside packets/ (e.g. bola-vehicle-location.json)"},
                    },
                    "required": ["session", "packet"],
                },
            },
            {
                "name": "route_playbook",
                "description": "Query kestrel's deterministic router over 151 security playbooks to select the best methodology skill for a target surface or vulnerability class.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "Surface, technology, or vulnerability hypothesis (e.g. 'GraphQL authorization IDOR')"},
                    },
                    "required": ["query"],
                },
            },
            {
                "name": "hive_status",
                "description": "Inspect the running hive background orchestrator: task counts, token budget, recent tasks, pending human approvals, and scheduled cron routines.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "task_limit": {"type": "integer", "default": 20},
                    },
                },
            },
            {
                "name": "hive_run_prompt",
                "description": "Submit an async prompt/mission to hive (returns immediately with task_id or queued status so MCP never times out). Use mode='task' for a tracked worker task or mode='boss' to delegate through the boss bot.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "prompt": {"type": "string", "description": "Mission instructions for the autonomous worker/boss"},
                        "mode": {"type": "string", "enum": ["task", "boss"], "default": "task"},
                        "bot": {"type": "string", "description": "Target bot id (default: 'hunter' for task, 'boss' for boss mode)"},
                        "channel": {"type": "string", "default": "main"},
                        "acceptance": {"type": "string", "description": "Deterministic acceptance criteria for task mode", "default": ""},
                    },
                    "required": ["prompt"],
                },
            },
            {
                "name": "hive_task_detail",
                "description": "Retrieve full runs, outputs, and QA scores for a specific hive task_id.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "task_id": {"type": "string", "description": "Hive task ID"},
                    },
                    "required": ["task_id"],
                },
            },
            {
                "name": "hive_decide_approval",
                "description": "Approve or deny a pending risky-action approval in hive (resumes exact run state on approval).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "approval_id": {"type": "string", "description": "Pending approval ID"},
                        "approve": {"type": "boolean", "description": "True to approve and resume, False to deny"},
                        "note": {"type": "string", "default": ""},
                    },
                    "required": ["approval_id", "approve"],
                },
            },
            {
                "name": "hive_manage_routine",
                "description": "List, add, toggle, or delete recurring cron routines in hive (e.g. nightly delta recon or 06:00 morning digest).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {"type": "string", "enum": ["list", "add", "toggle", "delete"]},
                        "name": {"type": "string", "description": "Routine name (for add)"},
                        "cron": {"type": "string", "description": "5-field cron expression, e.g. '0 2 * * *' (for add)"},
                        "prompt": {"type": "string", "description": "Prompt executed on schedule (for add)"},
                        "bot": {"type": "string", "default": "hunter"},
                        "channel": {"type": "string", "default": "main"},
                        "routine_id": {"type": "string", "description": "Routine ID (for toggle/delete)"},
                    },
                    "required": ["action"],
                },
            },
            {
                "name": "canary_check",
                "description": "Replay one authenticated GET with a stored account and classify whether the session is still alive (scope-gated; never logs secrets).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": {"type": "string", "description": "Target session name"},
                        "slot": {"type": "string", "description": "Account slot in the vault"},
                        "url": {"type": "string", "description": "Authenticated URL to probe"},
                        "proxy": {"type": "string", "description": "Gatekeeper proxy URL"},
                    },
                    "required": ["session", "slot", "url"],
                },
            },
            {
                "name": "auth_run",
                "description": "Run a JSON auth profile (register/login/ensure/resume) through the gatekeeper, with HITL CAPTCHA queue support.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "profile": {"type": "string", "description": "Profile filename inside the session directory"},
                        "base_url": {"type": "string"},
                        "action": {"type": "string", "enum": ["run", "register", "login", "ensure", "resume"], "default": "run"},
                        "slot": {"type": "string", "default": "primary"},
                        "slots": {"type": "array", "items": {"type": "string"}},
                        "request_id": {"type": "string"},
                        "answer": {"type": "string"},
                        "proxy": {"type": "string"},
                        "mail_file_dir": {"type": "string", "description": "Optional offline .eml directory inside the session"},
                    },
                    "required": ["session", "profile", "base_url"],
                },
            },
            {
                "name": "oob_probe",
                "description": "Register an Interactsh OAST payload and optionally poll for callbacks (SSRF/blind injection confirmation).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "server": {"type": "string", "default": "https://oast.pro"},
                        "token": {"type": "string", "description": "Optional fixed token"},
                        "poll": {"type": "boolean", "default": False},
                        "timeout": {"type": "number", "default": 30},
                    },
                },
            },
            {
                "name": "verify_candidate",
                "description": "Run a registered fail-closed confirmer (authz, BOLA write, SQLi, SSTI, LFI) over supplied arms and return PASS/FAIL/INCONCLUSIVE.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "confirmer": {"type": "string"},
                        "arms": {"type": "object", "description": "Map of arm name to {status, body, headers, error}"},
                        "kwargs": {"type": "object"},
                    },
                    "required": ["confirmer", "arms"],
                },
            },
            {
                "name": "scoped_tool_plan",
                "description": "Build a validated nmap/ffuf command or validate a Burp/Caido request against scope plus gatekeeper proxy policy. Never executes.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "adapter": {"type": "string", "enum": ["nmap", "ffuf", "validate"]},
                        "proxy": {"type": "string"},
                        "options": {"type": "object", "description": "Adapter options (target, ports, url, wordlist, method...)"},
                    },
                    "required": ["session", "adapter", "options"],
                },
            },
            {
                "name": "hunt_plan",
                "description": "Rank low-cost, in-scope web chain hypotheses (IDOR/ATO, OAuth redirect, SSRF, JWT, XSS, secrets, cache, race, takeover) from a session's ranked surfaces and proxy exchanges. Writes hunt-plan.json/.md unless write=false.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": {"type": "string", "description": "Target session name (or 'lab')"},
                        "top": {"type": "integer", "default": 12},
                        "write": {"type": "boolean", "default": True},
                    },
                    "required": ["session"],
                },
            },
            {
                "name": "report_sarif",
                "description": "Export session packets as SARIF 2.1.0 for CI code scanning. Evidence verification is on by default and refuted packets stay out unless include_refuted=true.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": {"type": "string", "description": "Target session name"},
                        "out": {"type": "string", "description": "Output path (default: <session>/sarif.json)"},
                        "include_refuted": {"type": "boolean", "default": False},
                        "verify": {"type": "boolean", "default": True},
                    },
                    "required": ["session"],
                },
            },
            {
                "name": "import_recon",
                "description": "Merge nmap XML and/or ffuf JSON output into a session's priority-ranking.json and coverage.json. Every surface is scope-checked against the session's scope.toml.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "nmap_path": {"type": "string", "description": "nmap XML path (relative paths resolve inside the session)"},
                        "ffuf_path": {"type": "string", "description": "ffuf JSON path (relative paths resolve inside the session)"},
                    },
                    "required": ["session"],
                },
            },
            {
                "name": "intercept_history",
                "description": "Import a Burp XML/HAR/generic JSON/raw HTTP capture, or connect to an operator-supplied Burp/Caido MCP server, list its history tools, and pull proxy exchanges into the session's 0600 exchanges.jsonl. The MCP command is executed locally as given.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": {"type": "string"},
                        "action": {"type": "string", "enum": ["tools", "pull", "import"], "default": "tools"},
                        "input": {"type": "string", "description": "Capture path for action=import (relative to session)"},
                        "mcp_command": {"type": "array", "items": {"type": "string"}, "description": "MCP stdio command, e.g. ['burp-mcp', '--stdio']"},
                        "mcp_url": {"type": "string", "description": "MCP HTTP endpoint (alternative to mcp_command)"},
                        "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                        "framing": {"type": "string", "enum": ["line", "content-length"], "default": "line"},
                        "timeout": {"type": "number", "default": 20},
                        "tool": {"type": "string", "description": "History tool name; auto-detected when omitted"},
                        "arguments": {"type": "object", "description": "Tool arguments (e.g. pagination/filter)"},
                        "cursor_arg": {"type": "string", "default": "cursor"},
                        "max_records": {"type": "integer", "default": 5000},
                        "max_pages": {"type": "integer", "default": 20},
                        "out": {"type": "string", "description": "Output JSONL (default: <session>/exchanges.jsonl)"},
                        "replace": {"type": "boolean", "default": False},
                    },
                    "required": ["session", "action"],
                },
            },
        ]

    # --- Tool implementations ---

    def _tool_list_sessions(self, args: dict[str, Any]) -> dict[str, Any]:
        sessions: list[dict[str, Any]] = []
        candidates: list[tuple[str, Path]] = []
        if self.targets_dir.is_dir():
            for child in sorted(self.targets_dir.iterdir()):
                if child.is_dir() and not child.name.startswith("."):
                    candidates.append((child.name, child))
        if (self.root_dir / "lab").is_dir():
            candidates.append(("lab", self.root_dir / "lab"))

        for name, path in candidates:
            info: dict[str, Any] = {
                "session": name,
                "path": str(path),
                "has_scope": (path / "scope.toml").is_file(),
                "authorized": False,
                "program": name,
                "packets": len(list((path / "packets").glob("*.json"))) if (path / "packets").is_dir() else 0,
                "has_coverage": (path / "coverage.json").is_file(),
                "has_exchanges": (path / "exchanges.jsonl").is_file(),
            }
            if info["has_scope"]:
                try:
                    cfg = load_config(path / "scope.toml")
                    info["authorized"] = cfg.scope.authorized
                    info["program"] = cfg.scope.program
                    info["include_count"] = len(cfg.scope.include)
                    info["exclude_count"] = len(cfg.scope.exclude)
                except ConfigError as exc:
                    info["scope_error"] = str(exc)
            sessions.append(info)
        return {"root": str(self.root_dir), "sessions": sessions}

    def _tool_import_scope_csv(self, args: dict[str, Any]) -> dict[str, Any]:
        session = _safe_session_name(str(args.get("session") or ""))
        program = str(args.get("program") or session).strip()
        csv_path = str(args.get("csv_path") or "").strip()
        csv_text = str(args.get("csv_text") or "")
        if not csv_path and not csv_text.strip():
            raise ValueError("either csv_path or csv_text is required")
        out_dir = self.targets_dir / session
        return import_csv_to_session(
            csv_text if csv_text.strip() else csv_path,
            program=program,
            out_dir=out_dir,
            platform=str(args.get("platform") or "auto"),
            include_non_bounty=bool(args.get("include_non_bounty", False)),
            requests_per_second=float(args.get("requests_per_second") or 3.0),
            is_raw_csv=bool(csv_text.strip()),
            force=bool(args.get("force", False)),
        )

    def _tool_approve_scope(self, args: dict[str, Any]) -> dict[str, Any]:
        session_dir = self.resolve_session_dir(str(args.get("session") or ""))
        authorized_by = str(args.get("authorized_by") or "").strip()
        return approve_scope_file(session_dir / "scope.toml", authorized_by=authorized_by, sync=True)

    def _tool_morning_report(self, args: dict[str, Any]) -> str | dict[str, Any]:
        session_dir = self.resolve_session_dir(str(args.get("session") or ""))
        fmt = str(args.get("format") or "markdown").lower()
        include_hive = bool(args.get("include_hive", True))
        digest = build_morning_digest(
            session_dir,
            kestrel_bin=self.kestrel_bin,
            hive_url=self.hive_url if include_hive else None,
            hive_token=self.hive_token,
        )
        if fmt == "json":
            return digest
        md = render_morning_markdown(digest)
        if fmt == "both":
            return {"markdown": md, "digest": digest}
        return md

    def _tool_verify_finding(self, args: dict[str, Any]) -> dict[str, Any]:
        session_dir = self.resolve_session_dir(str(args.get("session") or ""))
        raw_packet = str(args.get("packet") or "").strip()
        if not raw_packet:
            raise ValueError("packet filename is required")
        # Resolve safely inside session_dir/packets/
        packets_root = (session_dir / "packets").resolve()
        candidate = (packets_root / Path(raw_packet).name).resolve()
        if packets_root not in candidate.parents or not candidate.is_file():
            raise ValueError(f"packet not found inside {packets_root}: {raw_packet!r}")

        packet_data = json.loads(candidate.read_text(encoding="utf-8"))
        exchange_log = session_dir / "exchanges.jsonl"
        ex_ok, ex_problems = verify_exchange_evidence(
            packet_data,
            exchange_log=exchange_log if exchange_log.is_file() else None,
        )

        strict = bool(args.get("strict", False))
        kestrel_ok: bool | None = None
        kestrel_output = "kestrel binary not configured"
        kestrel_status = "SKIPPED_NO_BIN"
        if self.kestrel_bin is not None:
            kestrel_ok, kestrel_output = _run_kestrel_packet_check(
                self.kestrel_bin, candidate, packet_data=packet_data
            )
            kestrel_status = "PASS" if kestrel_ok else "FAIL"
        elif strict:
            kestrel_ok = False
            kestrel_output = "INCONCLUSIVE: kestrel validator not configured (strict=True)"
            kestrel_status = "FAIL"

        overall_pass = bool(ex_ok and (kestrel_ok is True if (strict or self.kestrel_bin is not None) else True))
        return {
            "packet": str(candidate),
            "verdict": packet_data.get("verdict"),
            "overall_pass": overall_pass,
            "verify_packet_pass": ex_ok,
            "verify_packet_problems": ex_problems,
            "kestrel_check_pass": kestrel_ok,
            "kestrel_check_status": kestrel_status,
            "kestrel_check_output": kestrel_output,
        }

    def _tool_route_playbook(self, args: dict[str, Any]) -> dict[str, Any]:
        query = str(args.get("query") or "").strip()
        if not query:
            raise ValueError("query is required")
        if not self.kestrel_bin or not self.kestrel_bin.is_file():
            raise RuntimeError("kestrel CLI binary not found")
        proc = subprocess.run(
            [str(self.kestrel_bin), "route", query],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        return {
            "query": query,
            "exit_code": proc.returncode,
            "output": (proc.stdout or proc.stderr or "").strip(),
        }

    def _tool_hive_status(self, args: dict[str, Any]) -> dict[str, Any]:
        limit = max(1, min(int(args.get("task_limit") or 20), 100))
        overview = self.hive.overview()
        tasks = self.hive.tasks(limit=limit)
        approvals = self.hive.approvals()
        routines = self.hive.routines()
        pending = [a for a in approvals if isinstance(a, dict) and a.get("status") == "pending"]
        return {
            "hive_url": self.hive_url,
            "overview": overview,
            "pending_approvals": pending,
            "routines": routines,
            "recent_tasks": tasks,
        }

    def _tool_hive_run_prompt(self, args: dict[str, Any]) -> dict[str, Any]:
        prompt = str(args.get("prompt") or "").strip()
        if not prompt:
            raise ValueError("prompt is required")
        mode = str(args.get("mode") or "task").lower()
        channel = str(args.get("channel") or "main")
        if mode == "boss":
            bot = str(args.get("bot") or "boss")
            res = self.hive.send_chat(prompt, bot=bot, channel=channel)
            return {"mode": "boss", "bot": bot, "channel": channel, "response": res}
        bot = str(args.get("bot") or "hunter")
        acceptance = str(args.get("acceptance") or "")
        res = self.hive.create_task(prompt, bot=bot, channel=channel, acceptance=acceptance)
        return {"mode": "task", "bot": bot, "channel": channel, "response": res}

    def _tool_hive_task_detail(self, args: dict[str, Any]) -> dict[str, Any]:
        task_id = str(args.get("task_id") or "").strip()
        return self.hive.task_detail(task_id)

    def _tool_hive_decide_approval(self, args: dict[str, Any]) -> dict[str, Any]:
        approval_id = str(args.get("approval_id") or "").strip()
        approve = bool(args.get("approve"))
        note = str(args.get("note") or "")
        return self.hive.decide_approval(approval_id, ok=approve, note=note)

    def _tool_hive_manage_routine(self, args: dict[str, Any]) -> Any:
        action = str(args.get("action") or "list").lower()
        if action == "list":
            return {"routines": self.hive.routines()}
        if action == "add":
            name = str(args.get("name") or "").strip()
            cron = str(args.get("cron") or "").strip()
            prompt = str(args.get("prompt") or "").strip()
            if not name or not cron or not prompt:
                raise ValueError("name, cron, and prompt are required for action='add'")
            return self.hive.add_routine(
                name,
                cron,
                prompt,
                bot=str(args.get("bot") or "hunter"),
                channel=str(args.get("channel") or "main"),
            )
        routine_id = str(args.get("routine_id") or "").strip()
        if not routine_id:
            raise ValueError(f"routine_id is required for action={action!r}")
        if action == "toggle":
            return self.hive.toggle_routine(routine_id)
        if action == "delete":
            return self.hive.delete_routine(routine_id)
        raise ValueError(f"unknown routine action: {action!r}")


    def _session_file(self, session_dir: Path, raw: str) -> Path:
        candidate = (session_dir / raw).resolve()
        if candidate != session_dir and session_dir not in candidate.parents:
            raise ValueError(f"path escapes the session directory: {raw!r}")
        return candidate

    def _tool_canary_check(self, args: dict[str, Any]) -> dict[str, Any]:
        from .accounts import AccountStore, AuthCanary

        session_dir = self.resolve_session_dir(str(args.get("session") or ""))
        cfg = load_config(session_dir / "scope.toml")
        url = str(args.get("url") or "").strip()
        if not url:
            raise ValueError("url is required")
        cfg.scope.check_url(url)
        store = AccountStore(args.get("store") or "~/.kestrel/accounts.json")
        account = store.get(str(args.get("slot") or ""))
        if account is None:
            raise ValueError("account slot not found in the vault")
        canary = AuthCanary(
            cfg.scope,
            proxy=str(args.get("proxy") or "") or None,
            timeout=cfg.run.timeout,
            user_agent=cfg.run.user_agent,
        )
        return canary.check(account, url).as_dict()

    def _tool_auth_run(self, args: dict[str, Any]) -> Any:
        from .accounts import AccountStore
        from .authflow import AuthProfile, AuthRunner, HitlQueue
        from .mailbox import FileMailSource, MailPoller

        session_dir = self.resolve_session_dir(str(args.get("session") or ""))
        cfg = load_config(session_dir / "scope.toml")
        base_url = str(args.get("base_url") or "").strip()
        if not base_url:
            raise ValueError("base_url is required")
        cfg.scope.check_url(base_url)
        profile_path = self._session_file(session_dir, str(args.get("profile") or ""))
        if not profile_path.is_file():
            raise ValueError(f"auth profile not found: {profile_path}")
        profile = AuthProfile.load(profile_path)
        store = AccountStore("~/.kestrel/accounts.json")
        hitl = HitlQueue("~/.kestrel/hitl-queue.json")
        mail = None
        mail_source = None
        raw_mail = str(args.get("mail_file_dir") or "").strip()
        if raw_mail:
            mail_dir = self._session_file(session_dir, raw_mail)
            mail_source = FileMailSource(mail_dir)
            mail = MailPoller(mail_source, timeout=180.0)
        runner = AuthRunner(
            profile,
            cfg.scope,
            store,
            proxy=str(args.get("proxy") or "") or None,
            hitl=hitl,
            mail=mail,
            timeout=cfg.run.timeout,
            user_agent=cfg.run.user_agent,
        )
        action = str(args.get("action") or "run").lower()
        try:
            if action == "ensure":
                slots = args.get("slots") or [str(args.get("slot") or "primary")]
                return [row.as_dict() for row in runner.ensure([str(s) for s in slots], base_url)]
            if action == "resume":
                request_id = str(args.get("request_id") or "")
                if not request_id:
                    raise ValueError("request_id is required for resume")
                return runner.resume(request_id, base_url, answer=str(args.get("answer") or "")).as_dict()
            slot = str(args.get("slot") or "primary")
            if action == "register":
                return runner.register(slot, base_url, captcha_answer=str(args.get("answer") or "")).as_dict()
            if action == "login":
                return runner.login(slot, base_url, captcha_answer=str(args.get("answer") or "")).as_dict()
            if action == "run":
                return runner.run(slot, base_url, captcha_answer=str(args.get("answer") or "")).as_dict()
            raise ValueError(f"unknown auth action: {action!r}")
        finally:
            if mail_source is not None:
                try:
                    mail_source.close()
                except Exception:
                    pass

    def _tool_oob_probe(self, args: dict[str, Any]) -> dict[str, Any]:
        import time

        from .oob import InteractshClient, OobError, new_token

        server = str(args.get("server") or "https://oast.pro")
        token = str(args.get("token") or "") or new_token()
        client = None
        try:
            client = InteractshClient(server)
            client.register()
            result: dict[str, Any] = {"domain": client.domain, "payload": client.payload(token), "token": token}
            if not bool(args.get("poll", False)):
                return result
            deadline = time.monotonic() + min(120.0, max(1.0, float(args.get("timeout") or 30)))
            while time.monotonic() < deadline:
                events = client.poll()
                if events:
                    result["events"] = events
                    return result
                time.sleep(2.0)
            result["events"] = []
            result["timed_out"] = True
            return result
        except OobError as exc:
            raise ValueError(f"oob error: {exc}") from exc
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass

    def _tool_verify_candidate(self, args: dict[str, Any]) -> dict[str, Any]:
        from .confirmers import Arm, confirm

        name = str(args.get("confirmer") or "").strip()
        arms = args.get("arms")
        kwargs = args.get("kwargs") or {}
        if not name or not isinstance(arms, dict) or not isinstance(kwargs, dict):
            raise ValueError("confirmer, arms and kwargs are required")
        try:
            return confirm(name, {key: Arm.from_dict(value) for key, value in arms.items()}, **kwargs).as_dict()
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"confirmer error: {exc}") from exc

    def _tool_scoped_tool_plan(self, args: dict[str, Any]) -> dict[str, Any]:
        from .scope_tools import FfufOptions, NmapOptions, build_ffuf, build_nmap, validate_request

        session_dir = self.resolve_session_dir(str(args.get("session") or ""))
        cfg = load_config(session_dir / "scope.toml")
        options = args.get("options") or {}
        if not isinstance(options, dict):
            raise ValueError("options must be an object")
        adapter = str(args.get("adapter") or "").lower()
        proxy = str(args.get("proxy") or "") or None
        evidence_dir = session_dir / "tool-evidence"
        if adapter == "nmap":
            command = build_nmap(
                cfg,
                NmapOptions(
                    target=str(options.get("target") or ""),
                    ports=str(options.get("ports") or "top-1000"),
                    service_detection=bool(options.get("service_detection", False)),
                    scripts=tuple(str(s) for s in (options.get("scripts") or [])),
                    timing=int(options.get("timing") or 3),
                    output=str(options.get("output") or "nmap.xml"),
                    allow_direct=bool(options.get("allow_direct", False)),
                ),
                proxy=proxy,
                evidence_dir=evidence_dir,
            )
            return command.as_dict()
        if adapter == "ffuf":
            if not proxy:
                raise ValueError("ffuf requires proxy")
            command = build_ffuf(
                cfg,
                FfufOptions(
                    url=str(options.get("url") or ""),
                    wordlist=str(options.get("wordlist") or ""),
                    method=str(options.get("method") or "GET"),
                    body=str(options.get("body") or ""),
                    rate=int(options.get("rate") or 50),
                    threads=int(options.get("threads") or 10),
                    timeout=int(options.get("timeout") or 10),
                    match_codes=str(options.get("match_codes") or ""),
                    output=str(options.get("output") or "ffuf.json"),
                ),
                proxy=proxy,
                evidence_dir=evidence_dir,
            )
            return command.as_dict()
        if adapter == "validate":
            decision = validate_request(
                cfg,
                str(options.get("method") or "GET"),
                str(options.get("url") or ""),
                proxy=proxy,
                require_proxy=bool(options.get("require_proxy", True)),
            )
            return decision.as_dict()
        raise ValueError(f"unknown adapter: {adapter!r}")

    def _tool_hunt_plan(self, args: dict[str, Any]) -> dict[str, Any]:
        from .chains import plan_from_session

        session_dir = self.resolve_session_dir(str(args.get("session") or ""))
        cfg = load_config(session_dir / "scope.toml") if (session_dir / "scope.toml").is_file() else None
        return plan_from_session(
            session_dir,
            config=cfg,
            top=int(args.get("top") or 12),
            write=bool(args.get("write", True)),
        )

    def _tool_report_sarif(self, args: dict[str, Any]) -> dict[str, Any]:
        from .sarif import export_session_sarif

        session_dir = self.resolve_session_dir(str(args.get("session") or ""))
        destination = Path(str(args.get("out") or session_dir / "sarif.json")).expanduser()
        result = export_session_sarif(
            session_dir,
            destination,
            include_refuted=bool(args.get("include_refuted", False)),
            verify=bool(args.get("verify", True)),
            exchange_log=session_dir / "exchanges.jsonl",
        )
        return {
            "path": str(destination),
            "exported": result.exported,
            "skipped": result.skipped,
            "notifications": result.notifications,
        }

    def _tool_import_recon(self, args: dict[str, Any]) -> dict[str, Any]:
        from .recon_import import import_recon

        session_dir = self.resolve_session_dir(str(args.get("session") or ""))
        if not args.get("nmap_path") and not args.get("ffuf_path"):
            raise ValueError("pass nmap_path and/or ffuf_path")
        cfg = load_config(session_dir / "scope.toml") if (session_dir / "scope.toml").is_file() else None
        return import_recon(
            session_dir,
            config=cfg,
            nmap=self._session_path(session_dir, args.get("nmap_path")),
            ffuf=self._session_path(session_dir, args.get("ffuf_path")),
            kestrel_bin=self.kestrel_bin,
        )

    def _tool_intercept_history(self, args: dict[str, Any]) -> dict[str, Any]:
        from .intercept import (
            discover_history_tools,
            import_to_session,
            pull_history,
            write_exchanges,
        )
        from .mcp_client import open_client

        session_dir = self.resolve_session_dir(str(args.get("session") or ""))
        action = str(args.get("action") or "tools").lower()
        if action == "import":
            source = self._session_path(session_dir, args.get("input"))
            if not source:
                raise ValueError("input is required for action=import")
            return import_to_session(session_dir, source, append=not bool(args.get("replace", False)))
        command = args.get("mcp_command") or None
        url = str(args.get("mcp_url") or "")
        if bool(command) == bool(url):
            raise ValueError("pass exactly one of mcp_command or mcp_url")
        if command is not None:
            if not isinstance(command, list) or not all(isinstance(part, str) and part for part in command):
                raise ValueError("mcp_command must be a non-empty array of strings")
            first = Path(command[0]).name.lower()
            if first in {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh"}:
                raise ValueError("mcp_command must invoke an MCP server, not a shell")
        headers = args.get("headers") or {}
        if not isinstance(headers, dict):
            raise ValueError("headers must be an object")
        kwargs: dict[str, Any] = {
            "command": command,
            "url": url,
            "headers": {str(key): str(value) for key, value in headers.items()},
            "timeout": float(args.get("timeout") or 20.0),
            "framing": str(args.get("framing") or "line"),
        }
        if kwargs["framing"] not in ("line", "content-length"):
            raise ValueError("framing must be 'line' or 'content-length'")
        with open_client(**kwargs) as client:
            if action == "tools":
                return {"tools": [tool.as_dict() for tool in discover_history_tools(client)]}
            if action != "pull":
                raise ValueError(f"unknown action: {action!r}")
            result = pull_history(
                client,
                tool=str(args.get("tool") or ""),
                arguments=args.get("arguments") if isinstance(args.get("arguments"), dict) else {},
                cursor_arg=str(args.get("cursor_arg") or "cursor"),
                max_records=int(args.get("max_records") or 5000),
                max_pages=int(args.get("max_pages") or 20),
            )
        destination = Path(str(args.get("out") or session_dir / "exchanges.jsonl")).expanduser()
        written = write_exchanges(destination, result.records, append=not bool(args.get("replace", False)))
        return {**result.as_dict(), **written, "session": str(session_dir)}

    @staticmethod
    def _session_path(session_dir: Path, raw: Any) -> str | None:
        if raw in (None, ""):
            return None
        candidate = Path(str(raw)).expanduser()
        if not candidate.is_absolute():
            candidate = session_dir / candidate
        return str(candidate)

    def call_tool(self, name: str, arguments: dict[str, Any] | None) -> tuple[str, bool]:
        dispatch = {
            "list_sessions": self._tool_list_sessions,
            "import_scope_csv": self._tool_import_scope_csv,
            "approve_scope": self._tool_approve_scope,
            "morning_report": self._tool_morning_report,
            "verify_finding": self._tool_verify_finding,
            "route_playbook": self._tool_route_playbook,
            "hive_status": self._tool_hive_status,
            "hive_run_prompt": self._tool_hive_run_prompt,
            "hive_task_detail": self._tool_hive_task_detail,
            "hive_decide_approval": self._tool_hive_decide_approval,
            "hive_manage_routine": self._tool_hive_manage_routine,
            "canary_check": self._tool_canary_check,
            "auth_run": self._tool_auth_run,
            "oob_probe": self._tool_oob_probe,
            "verify_candidate": self._tool_verify_candidate,
            "scoped_tool_plan": self._tool_scoped_tool_plan,
            "hunt_plan": self._tool_hunt_plan,
            "report_sarif": self._tool_report_sarif,
            "import_recon": self._tool_import_recon,
            "intercept_history": self._tool_intercept_history,
        }
        handler = dispatch.get(name)
        if handler is None:
            return f"unknown tool: {name}", True
        try:
            result = handler(arguments or {})
        except (ValueError, ConfigError, ScopeError, RuntimeError, OSError) as exc:
            return f"ERROR: {exc}", True
        if isinstance(result, str):
            return result, False
        return json.dumps(result, indent=2, ensure_ascii=False), False

    def handle_request(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Process a single JSON-RPC 2.0 request/notification dict."""
        method = message.get("method")
        req_id = message.get("id")
        params = message.get("params") or {}

        # Notifications have no id and expect no reply
        if req_id is None:
            return None

        if method == "initialize":
            client_proto = str(params.get("protocolVersion") or DEFAULT_PROTOCOL)
            chosen = client_proto if client_proto in _SUPPORTED_PROTOCOLS else DEFAULT_PROTOCOL
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": chosen,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self.tool_definitions()}}

        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            tool_args = params.get("arguments")
            if tool_args is not None and not isinstance(tool_args, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "arguments must be an object"},
                }
            text, is_error = self.call_tool(tool_name, tool_args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": text}],
                    "isError": is_error,
                },
            }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def _read_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, str]:
    """Read either a Content-Length framed or newline-delimited JSON-RPC message."""
    while True:
        line = stream.readline(MAX_RPC_BYTES + 1)
        if not line:
            return None, "jsonl"
        if len(line) > MAX_RPC_BYTES:
            raise ValueError(f"JSON-RPC line exceeds {MAX_RPC_BYTES} bytes")
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            try:
                length = int(stripped.split(b":", 1)[1].strip())
            except ValueError as exc:
                raise ValueError("invalid Content-Length header") from exc
            if length < 0 or length > MAX_RPC_BYTES:
                raise ValueError(f"Content-Length out of bounds: {length}")
            # Consume remaining headers until blank line
            while True:
                hdr = stream.readline(8192)
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stream.read(length)
            if len(body) < length:
                return None, "framed"
            return json.loads(body.decode("utf-8")), "framed"
        return json.loads(stripped.decode("utf-8")), "jsonl"


def _write_message(stream: BinaryIO, payload: dict[str, Any], framing: str) -> None:
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if framing == "framed":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def serve_stdio(
    root_dir: str | Path,
    *,
    kestrel_bin: str | Path | None = None,
    hive_url: str = "http://127.0.0.1:8787",
    hive_token: str = "",
    stdin: BinaryIO | None = None,
    stdout: BinaryIO | None = None,
) -> int:
    """Run the MCP JSON-RPC 2.0 stdio loop until EOF."""
    in_stream = stdin or sys.stdin.buffer
    out_stream = stdout or sys.stdout.buffer
    server = KestrelMCPServer(
        root_dir,
        kestrel_bin=kestrel_bin,
        hive_url=hive_url,
        hive_token=hive_token,
    )
    while True:
        try:
            msg, framing = _read_message(in_stream)
        except (json.JSONDecodeError, ValueError, UnicodeDecodeError) as exc:
            _write_message(
                out_stream,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}},
                "jsonl",
            )
            continue
        if msg is None:
            return 0
        response = server.handle_request(msg)
        if response is not None:
            _write_message(out_stream, response, framing)
