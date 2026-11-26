"""MCP wiring: give the agent hands, in every harness, from one table.

The gap this closes is specific. Knowledge without a client means the agent can
describe an exploit but cannot send the second request that proves it. An MCP
server (Burp, a browser, a proxy) turns "I would try X" into "here is the
response". That is the difference between a finding and a hypothesis — and it is
also what makes the packet validator useful rather than decorative, because the
evidence it demands now exists.

Three rules in this module:

* **One table, per-harness writers.** The same server definition is rendered into
  each harness's own config format (JSON, TOML, and Pi's `mcp.json`).
* **Backup, then write.** Every config is copied to `<file>.bak-<timestamp>`
  before a single byte changes, and an existing entry is never silently
  rewritten — it is reported so the operator decides.
* **No secrets on the command line.** Tokens are referenced by environment
  variable in the generated config, never inlined into a file this CLI wrote.
"""

from __future__ import annotations

import json
import os
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Server:
    """An MCP server worth wiring for hunt work."""

    key: str
    label: str
    command: str = ""
    args: tuple[str, ...] = ()
    url: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    env: dict[str, str] = field(default_factory=dict)
    description: str = ""
    why: str = ""

    def as_stdio(self) -> dict[str, Any]:
        entry: dict[str, Any] = {"command": self.command, "args": list(self.args)}
        if self.env:
            entry["env"] = dict(self.env)
        if self.description:
            entry["description"] = self.description
        return entry

    def as_json(self) -> dict[str, Any]:
        if self.url:
            entry: dict[str, Any] = {"url": self.url}
            if self.headers:
                entry["headers"] = dict(self.headers)
            if self.description:
                entry["description"] = self.description
            return entry
        return self.as_stdio()

    def as_opencode(self) -> dict[str, Any]:
        if self.url:
            entry = {"type": "remote", "url": self.url, "enabled": True}
        else:
            entry = {"type": "local", "command": [self.command, *self.args], "enabled": True}
        if self.env:
            entry["environment"] = dict(self.env)
        return entry


#: ``${VAR}`` in a header is passed through to the config, so the harness expands it
#: from its own environment. Nothing secret is written to disk by this tool.
SERVERS: dict[str, Server] = {
    "burp": Server(
        key="burp",
        label="Burp Suite",
        command="java",
        args=(
            "-jar",
            "~/.BurpSuite/mcp-proxy/mcp-proxy-all.jar",
            "--sse-url",
            "http://127.0.0.1:9876",
        ),
        description="Burp: send raw HTTP, read proxy history, generate Collaborator payloads.",
        why=(
            "Turns a payload into a recorded request/response pair, which is what "
            "`kestrel packet check` needs. Requires Burp's MCP Server extension "
            "(BApp) listening on the SSE port, plus its stdio proxy jar."
        ),
    ),
    "burp-http": Server(
        key="burp-http",
        label="Burp Suite (direct HTTP MCP)",
        url="http://127.0.0.1:9876/mcp",
        description="Burp MCP over streamable HTTP (no proxy jar).",
        why="For harnesses/Pi that speak streamable HTTP directly.",
    ),
    "playwright": Server(
        key="playwright",
        label="Playwright browser",
        command="npx",
        args=("-y", "@playwright/mcp@latest"),
        description="Drive a real browser: SPA routes, DOM sinks, postMessage, authenticated flows.",
        why="Half of modern web bugs are only reachable after JavaScript runs.",
    ),
    "hackerone": Server(
        key="hackerone",
        label="HackerOne (local stdio, read-only)",
        command=os.path.expanduser("~/.local/bin/hackerone-mcp"),
        description="Search disclosed reports and read program scope (plus private programs when username+token are set).",
        why="Duplicate check before you spend a day on a known bug.",
    ),
}


def pi_agent_dir() -> Path:
    """Where this Pi installation keeps its agent state.

    A packaged app can relocate the agent dir (this one uses a per-app data dir), so
    resolve it instead of assuming `~/.pi/agent`: an explicit env var wins, then a
    directory that actually holds Pi state, then the classic default.
    """
    explicit = os.environ.get("PI_AGENT_DIR", "").strip()
    if explicit:
        return Path(explicit).expanduser()
    for candidate in (
        Path.home() / ".deepai-code" / "userdata" / "deepai" / "pi" / "deepai",
        Path.home() / ".pi" / "agent",
    ):
        if (candidate / "settings.json").is_file() or (candidate / "sessions").is_dir():
            return candidate
    return Path.home() / ".pi" / "agent"


@dataclass(frozen=True)
class HarnessConfig:
    key: str
    label: str
    path: str
    fmt: str  # json | toml | opencode | pi
    root_key: str = "mcpServers"

    def file(self) -> Path:
        if self.fmt == "pi":
            return pi_agent_dir() / "mcp.json"
        return Path(os.path.expanduser(self.path))

    def detect(self) -> bool:
        parent = self.file().parent
        return parent.is_dir() or self.file().exists()


HARNESSES: tuple[HarnessConfig, ...] = (
    HarnessConfig("pi", "Pi / DeepAI Code", "", "pi"),
    HarnessConfig("claude", "Claude Code", "~/.claude.json", "json"),
    HarnessConfig("cursor", "Cursor", "~/.cursor/mcp.json", "json"),
    HarnessConfig("gemini", "Gemini CLI / AntiGravity", "~/.gemini/config/mcp_config.json", "json"),
    HarnessConfig("opencode", "OpenCode", "~/.config/opencode/opencode.json", "opencode"),
    HarnessConfig("codex", "OpenAI Codex CLI", "~/.codex/config.toml", "toml"),
)

_BY_KEY = {h.key: h for h in HARNESSES}


class McpError(RuntimeError):
    pass


def _backup(path: Path) -> Path | None:
    if not path.exists():
        return None
    target = path.with_name(f"{path.name}.bak-{time.strftime('%Y%m%d-%H%M%S')}")
    shutil.copy2(path, target)
    return target


def _render(name: str, server: Server, fmt: str) -> Any:
    if fmt == "opencode":
        return server.as_opencode()
    return server.as_json()


def _toml_block(name: str, server: Server) -> str:
    if server.url:
        lines = [f"[mcp_servers.{name}]", f'url = "{server.url}"']
        for key, value in server.headers.items():
            lines.append(f'"{key}" = "{value}"')
        return "\n".join(lines) + "\n"
    lines = [
        f"[mcp_servers.{name}]",
        f'command = "{server.command}"',
        "args = [" + ", ".join(f'"{a}"' for a in server.args) + "]",
    ]
    if server.env:
        lines.append(f"[mcp_servers.{name}.env]")
        for key, value in server.env.items():
            lines.append(f'{key} = "{value}"')
    return "\n".join(lines) + "\n"


@dataclass
class Change:
    harness: str
    path: Path
    action: str  # created | updated | unchanged | appended | would-write | manual
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"harness": self.harness, "path": str(self.path), "action": self.action, "detail": self.detail}


def write_json(harness: HarnessConfig, servers: dict[str, Server], *, dry_run: bool) -> list[Change]:
    path = harness.file()
    data: dict[str, Any] = {}
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8")) or {}
        except json.JSONDecodeError as exc:
            raise McpError(f"{path} is not valid JSON ({exc}); refusing to edit it") from exc
    container_key = "mcp" if harness.fmt == "opencode" else harness.root_key
    container = data.setdefault(container_key, {})
    changes: list[Change] = []
    added = False
    for name, server in servers.items():
        if name in container:
            changes.append(Change(harness.key, path, "unchanged", f"{name} already configured; left alone"))
            continue
        container[name] = _render(name, server, harness.fmt)
        added = True
        changes.append(Change(harness.key, path, "pending", name))
    if not added:
        return changes
    if dry_run:
        preview = json.dumps({container_key: container}, indent=2, sort_keys=True)
        return [Change(harness.key, path, "would-write", preview)] + changes[1:]
    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    backup = _backup(path)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return [Change(harness.key, path, "created" if backup is None else "updated", f"backup: {backup}")] + changes[1:]


def write_toml(harness: HarnessConfig, servers: dict[str, Server], *, dry_run: bool) -> list[Change]:
    path = harness.file()
    text = path.read_text(encoding="utf-8") if path.is_file() else ""
    blocks: list[str] = []
    changes: list[Change] = []
    for name, server in servers.items():
        if f"[mcp_servers.{name}]" in text:
            changes.append(Change(harness.key, path, "unchanged", f"{name} already configured; left alone"))
            continue
        blocks.append(_toml_block(name, server))
    if not blocks:
        return changes
    joined = "".join(blocks)
    if dry_run:
        return [Change(harness.key, path, "would-write", joined)] + changes
    path.parent.mkdir(parents=True, exist_ok=True)
    backup = _backup(path)
    header = "" if not text else ("" if text.endswith("\n\n") else ("\n" if text.endswith("\n") else "\n\n"))
    path.write_text(text + header + joined, encoding="utf-8")
    return [Change(harness.key, path, "appended", f"backup: {backup}")] + changes


def configure(
    harness_keys: list[str],
    server_keys: list[str],
    *,
    dry_run: bool = False,
) -> list[Change]:
    changes: list[Change] = []
    for harness_key in harness_keys:
        harness = _BY_KEY.get(harness_key)
        if harness is None:
            raise McpError(f"unknown harness {harness_key!r}; known: {', '.join(_BY_KEY)}")
        picked: dict[str, Server] = {}
        for server_key in server_keys:
            server = SERVERS.get(server_key)
            if server is None:
                raise McpError(f"unknown server {server_key!r}; known: {', '.join(SERVERS)}")
            picked[server_key] = server
        if harness.fmt == "toml":
            changes.extend(write_toml(harness, picked, dry_run=dry_run))
        else:
            changes.extend(write_json(harness, picked, dry_run=dry_run))
    return changes


def detected() -> list[str]:
    return [h.key for h in HARNESSES if h.detect()]


def render(changes: list[Change]) -> str:
    head = "mcp configuration"
    lines = [head]
    for change in changes:
        lines.append(f"  [{change.harness}] {change.action:<11} {change.path}")
        if change.detail:
            for line in change.detail.splitlines():
                lines.append(f"      {line}")
    if any(c.action in ("created", "updated", "appended") for c in changes):
        lines.append("")
        lines.append("Restart or `/reload` the harness, then check the server is connected.")
        lines.append("Burp: enable the MCP Server extension first; it listens on 127.0.0.1:9876 by default.")
    return "\n".join(lines)
