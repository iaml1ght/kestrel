"""Scope adapters for nmap, ffuf, Burp and Caido.

External tools are powerful and easy to point outside the engagement. These
builders never accept a free-form argv: they validate the target, the ports,
the wordlist and the output path, force the gatekeeper proxy where the tool
supports it, and emit an argv list (never a shell string). Every executed
command is logged with secrets redacted.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence
from urllib.parse import urlsplit

from .core import Config, Scope, ScopeError, normalize_host, utcnow
from .scope_sync import build_burp_scope, build_caido_scope

ALLOWED_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
PORT_RE = re.compile(r"^(?:\d{1,5}(?:-\d{1,5})?)(?:,\d{1,5}(?:-\d{1,5})?)*$")
TOP_PORTS_RE = re.compile(r"^top-\d{1,4}$")
SCRIPT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,64}$")
TOOL_NAME = "reconflow-scoped-tool"


class ToolScopeError(Exception):
    """A tool invocation would leave the declared scope."""


def _header_dict(config: Config) -> dict[str, str]:
    try:
        return config.identity.header_dict(config.run.user_agent)
    except Exception:
        return {"User-Agent": config.run.user_agent}


def _validate_headers(headers: dict[str, str]) -> dict[str, str]:
    clean: dict[str, str] = {}
    for name, value in headers.items():
        key = str(name).strip()
        val = str(value)
        if not key or any(ch in key for ch in "\r\n:") or any(ch in val for ch in "\r\n"):
            raise ToolScopeError(f"unsafe header {name!r}")
        clean[key] = val
    return clean


def _proxy_host_port(proxy: str) -> tuple[str, int]:
    parts = urlsplit(proxy)
    if parts.scheme not in ("http", ""):
        raise ToolScopeError("gatekeeper proxy must be an http:// URL")
    host = parts.hostname or ""
    if not host:
        raise ToolScopeError(f"invalid proxy {proxy!r}")
    port = parts.port or 8081
    return host, int(port)


def _inside(path: Path, directory: Path) -> bool:
    try:
        path.resolve().relative_to(directory.resolve())
        return True
    except ValueError:
        return False


def _prepare_output(path: str | Path, evidence_dir: str | Path) -> Path:
    out = Path(path).expanduser()
    root = Path(evidence_dir).expanduser()
    root.mkdir(parents=True, exist_ok=True)
    if not out.is_absolute():
        out = root / out
    if not _inside(out.parent, root):
        raise ToolScopeError(f"output {out} must live inside {root}")
    out.parent.mkdir(parents=True, exist_ok=True)
    return out


@dataclass(slots=True)
class ToolCommand:
    tool: str
    argv: list[str]
    scope_hash: str
    via_proxy: bool = False
    notes: list[str] = field(default_factory=list)
    output: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "argv": list(self.argv),
            "scope_hash": self.scope_hash,
            "via_proxy": self.via_proxy,
            "notes": list(self.notes),
            "output": self.output,
        }


@dataclass(slots=True)
class NmapOptions:
    target: str
    ports: str = "top-1000"
    service_detection: bool = False
    scripts: tuple[str, ...] = ()
    timing: int = 3
    udp: bool = False
    output: str = "nmap.xml"
    allow_direct: bool = False


def build_nmap(config: Config, options: NmapOptions, *, proxy: str | None = None, evidence_dir: str | Path = "tool-evidence") -> ToolCommand:
    """Build a scope-checked nmap command.

    A SYN/connect scan cannot use an HTTP proxy directly. When a proxy is
    required, the builder wraps nmap in proxychains4 and points its HTTP proxy
    at the gatekeeper; without proxychains it refuses unless ``allow_direct``
    is explicitly set (the operator then owns the bypass).
    """
    target = (options.target or "").strip()
    if not target or "://" in target or "/" in target:
        raise ToolScopeError("nmap target must be a bare host or IP address")
    try:
        config.scope.check_host(target)
    except ScopeError as exc:
        raise ToolScopeError(f"nmap target rejected: {exc}") from exc
    ports = (options.ports or "").strip()
    if not (PORT_RE.fullmatch(ports) or TOP_PORTS_RE.fullmatch(ports)):
        raise ToolScopeError(f"invalid port specification {ports!r}")
    if options.timing not in range(0, 6):
        raise ToolScopeError("nmap timing must be 0..5")
    scripts = tuple(str(name) for name in options.scripts)
    for script in scripts:
        if not SCRIPT_RE.fullmatch(script):
            raise ToolScopeError(f"invalid nmap script name {script!r}")
    if options.udp:
        raise ToolScopeError("UDP scans are not supported by this adapter")
    out = _prepare_output(options.output, evidence_dir)
    notes: list[str] = []
    # -n keeps the scan deterministic and avoids reverse-DNS lookups that can
    # turn an in-scope IP into an unlisted hostname (and leak the engagement).
    cmd = ["nmap", "-sT", "-Pn", "-n", "-T", str(options.timing)]
    if TOP_PORTS_RE.fullmatch(ports):
        cmd.extend(["--top-ports", ports.split("-", 1)[1]])
    else:
        cmd.extend(["-p", ports])
    cmd.append("--reason")
    if options.service_detection:
        cmd.append("-sV")
    if scripts:
        cmd.extend(["--script", ",".join(scripts)])
    cmd.extend(["-oX", str(out), target])
    via_proxy = False
    if proxy:
        host, port = _proxy_host_port(proxy)
        proxychains = shutil.which("proxychains4")
        if proxychains:
            conf = Path(evidence_dir).expanduser() / "proxychains.conf"
            conf.parent.mkdir(parents=True, exist_ok=True)
            conf.write_text(
                "strict_chain\nproxy_dns\ntcp_read_time_out 15000\ntcp_connect_time_out 8000\n"
                "[ProxyList]\n"
                f"http {host} {port}\n",
                encoding="utf-8",
            )
            os.chmod(conf, 0o600)
            cmd = [proxychains, "-f", str(conf)] + cmd
            via_proxy = True
            notes.append("connect scan wrapped in proxychains4 -> gatekeeper")
        elif options.allow_direct:
            cmd.extend(["--proxies", f"http://{host}:{port}"])
            notes.append("DIRECT CONNECT: proxychains4 missing, explicit override in use")
        else:
            raise ToolScopeError(
                "nmap connect scans need proxychains4 to reach the gatekeeper; "
                "install it or pass --allow-direct to accept a direct scan"
            )
    elif not options.allow_direct:
        raise ToolScopeError("refusing a direct nmap scan without --allow-direct")
    return ToolCommand("nmap", cmd, config.scope.fingerprint(), via_proxy=via_proxy, notes=notes, output=str(out))


@dataclass(slots=True)
class FfufOptions:
    url: str
    wordlist: str
    method: str = "GET"
    body: str = ""
    rate: int = 50
    threads: int = 10
    timeout: int = 10
    match_codes: str = ""
    output: str = "ffuf.json"


def build_ffuf(config: Config, options: FfufOptions, *, proxy: str | None = None, evidence_dir: str | Path = "tool-evidence") -> ToolCommand:
    """Build a scope-checked ffuf command; the proxy is mandatory."""
    url = (options.url or "").strip()
    if "FUZZ" not in url:
        raise ToolScopeError("ffuf URL must contain the FUZZ keyword")
    if not url.startswith(("http://", "https://")):
        raise ToolScopeError("ffuf URL must be absolute http(s)")
    if "FUZZ" in urlsplit(url).netloc:
        raise ToolScopeError("FUZZ is not allowed in the ffuf host; fuzz the path or query only")
    probe = url.replace("FUZZ", "reconflowprobe")
    try:
        config.scope.check_host(urlsplit(probe).hostname or "")
    except ScopeError as exc:
        raise ToolScopeError(f"ffuf URL rejected: {exc}") from exc
    method = (options.method or "GET").upper()
    if method not in ALLOWED_METHODS:
        raise ToolScopeError(f"unsupported ffuf method {method}")
    wordlist = Path(options.wordlist).expanduser()
    if not wordlist.is_file():
        raise ToolScopeError(f"wordlist not found: {wordlist}")
    if wordlist.stat().st_size > 100 * 1024 * 1024:
        raise ToolScopeError("wordlist is larger than 100 MiB")
    if not proxy:
        raise ToolScopeError("ffuf requires --proxy pointing at the gatekeeper")
    _proxy_host_port(proxy)
    if not 1 <= int(options.rate) <= 500:
        raise ToolScopeError("ffuf rate must be 1..500")
    if not 1 <= int(options.threads) <= 100:
        raise ToolScopeError("ffuf threads must be 1..100")
    if not 1 <= int(options.timeout) <= 300:
        raise ToolScopeError("ffuf timeout must be 1..300 seconds")
    notes: list[str] = []
    requested_rate = int(options.rate)
    configured_rate = max(1, int(config.rate_limit.requests_per_second or 1))
    effective_rate = min(requested_rate, configured_rate)
    if effective_rate < requested_rate:
        notes.append(f"rate capped at {effective_rate}/s by [rate_limit] requests_per_second")
    out = _prepare_output(options.output, evidence_dir)
    headers = _validate_headers(_header_dict(config))
    cmd = [
        "ffuf",
        "-u", url,
        "-w", str(wordlist),
        "-x", proxy,
        "-X", method,
        "-rate", str(effective_rate),
        "-t", str(int(options.threads)),
        "-timeout", str(int(options.timeout)),
        "-o", str(out),
        "-of", "json",
        "-noninteractive",
    ]
    for name, value in headers.items():
        cmd.extend(["-H", f"{name}: {value}"])
    if options.body:
        cmd.extend(["-d", options.body])
    if options.match_codes:
        if not re.fullmatch(r"[0-9,\-]+", options.match_codes):
            raise ToolScopeError("invalid match_codes")
        cmd.extend(["-mc", options.match_codes])
    return ToolCommand("ffuf", cmd, config.scope.fingerprint(), via_proxy=True, notes=notes, output=str(out))


@dataclass(slots=True)
class RequestDecision:
    allowed: bool
    method: str
    url: str
    host: str
    reasons: list[str] = field(default_factory=list)
    proxy_required: bool = True

    def as_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "method": self.method,
            "url": self.url,
            "host": self.host,
            "reasons": list(self.reasons),
            "proxy_required": self.proxy_required,
        }


def validate_request(
    config: Config,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    *,
    proxy: str | None = None,
    require_proxy: bool = True,
) -> RequestDecision:
    """Validate a request proposed by Burp/Caido/MCP before it leaves the tool."""
    verb = (method or "GET").upper()
    reasons: list[str] = []
    host = urlsplit(url).hostname or ""
    if verb not in ALLOWED_METHODS:
        reasons.append(f"method {verb} is not allowed")
    try:
        config.scope.check_url(url)
        host = normalize_host(host)
    except (ScopeError, ValueError) as exc:
        reasons.append(f"scope: {exc}")
    try:
        _validate_headers(headers or {})
    except ToolScopeError as exc:
        reasons.append(str(exc))
    if require_proxy:
        if not proxy:
            reasons.append("proxy_required: pass the gatekeeper proxy URL")
        else:
            try:
                _proxy_host_port(proxy)
            except ToolScopeError as exc:
                reasons.append(str(exc))
    return RequestDecision(not reasons, verb, url, host, reasons, proxy_required=require_proxy)


def mcp_scope_manifest(config: Config, *, proxy: str | None = None) -> dict[str, Any]:
    """Scope + routing metadata handed to Burp/Caido MCP clients."""
    burp = build_burp_scope(config)
    caido = build_caido_scope(config)
    return {
        "program": config.scope.program,
        "scope_hash": config.scope.fingerprint(),
        "generated_at": utcnow(),
        "proxy": proxy or "",
        "allowed_methods": list(ALLOWED_METHODS),
        "tools": {
            "burp": burp,
            "caido": caido,
        },
        "rules": [
            "route every request through the gatekeeper proxy",
            "do not follow redirects outside the scope",
            "drop Authorization/Cookie headers before logging",
        ],
    }


def write_mcp_manifests(config: Config, out_dir: str | Path, *, proxy: str | None = None) -> dict[str, Path]:
    root = Path(out_dir).expanduser()
    root.mkdir(parents=True, exist_ok=True)
    payload = mcp_scope_manifest(config, proxy=proxy)
    paths = {
        "burp": root / "burp-mcp-scope.json",
        "caido": root / "caido-mcp-scope.json",
        "combined": root / "mcp-scope.json",
    }
    paths["burp"].write_text(json.dumps(payload["tools"]["burp"], indent=2) + "\n", encoding="utf-8")
    paths["caido"].write_text(json.dumps(payload["tools"]["caido"], indent=2) + "\n", encoding="utf-8")
    paths["combined"].write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return paths


SECRET_HEADERS = ("authorization", "cookie", "proxy-authorization", "x-api-key")


def _redact_url_credentials(text: str) -> str:
    if "://" not in text:
        return text
    try:
        parts = urlsplit(text)
    except ValueError:
        return text
    if not parts.username and not parts.password:
        return text
    host = parts.hostname or ""
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{host}{port}{parts.path}" + (f"?{parts.query}" if parts.query else "")


def redact_argv(argv: Sequence[str]) -> list[str]:
    out: list[str] = []
    redact_next = False
    for token in argv:
        text = _redact_url_credentials(str(token))
        if redact_next:
            out.append("[REDACTED]")
            redact_next = False
            continue
        if text.lower() in ("-h", "--header") or text.lower().startswith("--header="):
            out.append(text)
            redact_next = text.lower() == "-h"
            continue
        if ":" in text and text.split(":", 1)[0].strip().lower() in SECRET_HEADERS:
            out.append(text.split(":", 1)[0] + ": [REDACTED]")
            continue
        out.append(text)
    return out


@dataclass(slots=True)
class ToolResult:
    command: ToolCommand
    exit_code: int
    stdout: str
    stderr: str
    started_at: str
    finished_at: str
    log_path: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "command": self.command.as_dict(),
            "exit_code": self.exit_code,
            "stdout_sha256": hashlib.sha256(self.stdout.encode(errors="replace")).hexdigest(),
            "stderr_sha256": hashlib.sha256(self.stderr.encode(errors="replace")).hexdigest(),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "log_path": self.log_path,
        }


def run_tool(
    command: ToolCommand,
    *,
    evidence_dir: str | Path = "tool-evidence",
    timeout: float = 900.0,
    cwd: str | Path | None = None,
) -> ToolResult:
    """Execute one validated command without a shell and log a redacted record."""
    root = Path(evidence_dir).expanduser()
    root.mkdir(parents=True, exist_ok=True)
    started = utcnow()
    clock = time.monotonic()
    try:
        completed = subprocess.run(
            command.argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=str(cwd) if cwd else None,
            check=False,
        )
        exit_code = completed.returncode
        stdout = completed.stdout[-200000:]
        stderr = completed.stderr[-200000:]
    except FileNotFoundError:
        exit_code = 127
        stdout = ""
        stderr = f"executable not found: {command.argv[0]}"
    except subprocess.TimeoutExpired:
        exit_code = 124
        stdout = ""
        stderr = f"timeout after {timeout}s"
    finished = utcnow()
    result = ToolResult(command, exit_code, stdout, stderr, started, finished)
    log_path = root / "tool-runs.jsonl"
    entry = result.as_dict()
    entry["elapsed"] = round(time.monotonic() - clock, 3)
    entry["argv"] = redact_argv(command.argv)
    entry["command"]["argv"] = redact_argv(command.argv)
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    try:
        os.chmod(log_path, 0o600)
    except OSError:
        pass
    result.log_path = str(log_path)
    return result


__all__ = [
    "ALLOWED_METHODS",
    "FfufOptions",
    "NmapOptions",
    "RequestDecision",
    "ToolCommand",
    "ToolResult",
    "ToolScopeError",
    "build_ffuf",
    "build_nmap",
    "mcp_scope_manifest",
    "redact_argv",
    "run_tool",
    "validate_request",
    "write_mcp_manifests",
]
