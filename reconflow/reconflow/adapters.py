"""Adapters around commodity recon binaries plus one passive OSINT source.

Every adapter is optional: a missing binary is reported once and skipped, never
fatally. Arguments are passed as lists, never through a shell.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from urllib.parse import quote
from urllib.request import Request, urlopen

from .core import normalize_host

CRTSH_HOST = "crt.sh"
CRTSH_API = "https://crt.sh/?q=%25.{domain}&output=json"


@dataclass(slots=True)
class ToolResult:
    name: str
    binary: str | None
    ok: bool
    stdout: str = ""
    stderr: str = ""
    code: int | None = None
    elapsed: float = 0.0
    skipped: str | None = None
    parsed: list = field(default_factory=list)


def which(binary: str) -> str | None:
    return shutil.which(binary)


def run_tool(
    name: str,
    binary: str,
    args: list[str],
    *,
    input_text: str | None = None,
    timeout: float = 300.0,
    proxy: str | None = None,
) -> ToolResult:
    path = which(binary)
    if path is None:
        return ToolResult(name=name, binary=None, ok=False, skipped=f"{binary} not installed")
    started = time.perf_counter()
    env = None
    if proxy:
        import os

        env = dict(os.environ)
        env["HTTP_PROXY"] = proxy
        env["HTTPS_PROXY"] = proxy
        env["http_proxy"] = proxy
        env["https_proxy"] = proxy
    try:
        completed = subprocess.run(
            [path, *args],
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        return ToolResult(
            name=name,
            binary=path,
            ok=False,
            stderr=f"timeout after {timeout:.0f}s",
            elapsed=time.perf_counter() - started,
            skipped=str(exc)[:200],
        )
    except OSError as exc:
        return ToolResult(
            name=name,
            binary=path,
            ok=False,
            stderr=str(exc),
            elapsed=time.perf_counter() - started,
        )
    return ToolResult(
        name=name,
        binary=path,
        ok=completed.returncode == 0,
        stdout=completed.stdout or "",
        stderr=(completed.stderr or "")[-4000:],
        code=completed.returncode,
        elapsed=time.perf_counter() - started,
    )


def subfinder(domain: str, timeout: float) -> ToolResult:
    result = run_tool(
        "subfinder", "subfinder", ["-d", domain, "-silent", "-all"], timeout=timeout
    )
    hosts = []
    for line in result.stdout.splitlines():
        host = normalize_host(line)
        if host and host not in hosts:
            hosts.append(host)
    result.parsed = hosts
    return result


def _append_common_flags(
    args: list[str],
    headers: list[str] | tuple[str, ...] | None = None,
    rate_limit: float | int | None = None,
    proxy: str | None = None,
) -> None:
    if headers:
        for header in headers:
            if header:
                args.extend(["-H", str(header)])
    if rate_limit is not None:
        args.extend(["-rl", str(max(1, int(round(float(rate_limit)))))])
    if proxy:
        args.extend(["-proxy", proxy])


def httpx_probe(
    hosts: list[str],
    timeout: float,
    *,
    headers: list[str] | tuple[str, ...] | None = None,
    rate_limit: float | int | None = None,
    proxy: str | None = None,
) -> ToolResult:
    """Probe with the ProjectDiscovery httpx binary in JSON mode."""
    args = [
        "-silent", "-json", "-no-color",
        "-status-code", "-title", "-tech-detect", "-web-server",
        "-timeout", "10", "-retries", "1",
    ]
    _append_common_flags(args, headers=headers, rate_limit=rate_limit, proxy=proxy)
    result = run_tool(
        "httpx", "httpx", args, input_text="\n".join(hosts) + "\n", timeout=timeout, proxy=proxy
    )
    rows = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    result.parsed = rows
    return result


def katana(
    urls: list[str],
    timeout: float,
    *,
    headers: list[str] | tuple[str, ...] | None = None,
    rate_limit: float | int | None = None,
    field_scope: str = "fqdn",
    proxy: str | None = None,
) -> ToolResult:
    args = ["-silent", "-jc", "-d", "2", "-ct", "120", "-no-color", "-timeout", "10"]
    if field_scope:
        args.extend(["-fs", field_scope])
    _append_common_flags(args, headers=headers, rate_limit=rate_limit, proxy=proxy)
    result = run_tool(
        "katana", "katana", args, input_text="\n".join(urls) + "\n", timeout=timeout, proxy=proxy
    )
    found = []
    for line in result.stdout.splitlines():
        value = line.strip()
        if value.startswith("http") and value not in found:
            found.append(value)
    result.parsed = found
    return result


def gau(domain: str, timeout: float) -> ToolResult:
    result = run_tool("gau", "gau", ["--subs", domain], timeout=timeout)
    found = []
    for line in result.stdout.splitlines():
        value = line.strip()
        if value.startswith("http") and value not in found:
            found.append(value)
    result.parsed = found
    return result


def nuclei(
    hosts: list[str],
    tags: tuple[str, ...],
    exclude_tags: tuple[str, ...],
    timeout: float,
    *,
    headers: list[str] | tuple[str, ...] | None = None,
    rate_limit: float | int | None = None,
    proxy: str | None = None,
) -> ToolResult:
    """Run nuclei with a deliberately narrow, non-intrusive tag set."""
    args = ["-silent", "-jsonl", "-no-color", "-severity", "info,low,medium,high,critical"]
    if tags:
        args += ["-tags", ",".join(tags)]
    if exclude_tags:
        args += ["-etags", ",".join(exclude_tags)]
    args += ["-timeout", "10", "-retries", "1"]
    _append_common_flags(args, headers=headers, rate_limit=rate_limit, proxy=proxy)
    result = run_tool(
        "nuclei", "nuclei", args, input_text="\n".join(hosts) + "\n", timeout=timeout, proxy=proxy
    )
    rows = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    result.parsed = rows
    return result


def crtsh(domain: str, timeout: float = 25.0) -> list[str]:
    """Certificate Transparency lookup. Only ever talks to crt.sh."""
    url = CRTSH_API.format(domain=quote(domain))
    request = Request(
        url,
        headers={
            "User-Agent": "reconflow/1.0 (+authorized-security-research)",
            "Accept": "application/json",
        },
    )
    try:
        with urlopen(request, timeout=timeout) as handle:
            payload = handle.read(8 * 1024 * 1024)
    except Exception:
        return []
    try:
        rows = json.loads(payload.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return []
    if not isinstance(rows, list):
        return []
    hosts = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        for field_name in ("name_value", "common_name"):
            raw = row.get(field_name)
            if not isinstance(raw, str):
                continue
            for candidate in raw.splitlines():
                host = normalize_host(candidate.strip().lstrip("*."))
                if host and host not in hosts:
                    hosts.append(host)
    return hosts
