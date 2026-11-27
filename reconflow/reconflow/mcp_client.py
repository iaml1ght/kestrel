"""Minimal MCP JSON-RPC client for pulling proxy history from Burp/Caido.

MCP is the only stable interface both Burp and Caido expose, but their
transports differ: Burp commonly speaks newline-delimited JSON over stdio,
while web deployments answer JSON or SSE over HTTP. This client implements the
small subset needed to initialize, list tools, and call a tool, auto-detects
stdio framing, follows pagination cursors, and keeps server stderr out of
exception text by default because proxy logs can contain live credentials.
"""
from __future__ import annotations

import json
import os
import select
import subprocess
import time
import threading
import urllib.error
import urllib.request
from collections import deque
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import urlsplit

PROTOCOL_VERSION = "2025-06-18"
CLIENT_INFO = {"name": "reconflow-intercept", "version": "1.0"}
MAX_MESSAGE_BYTES = 16 * 1024 * 1024
MAX_PAGES = 100
DEFAULT_TIMEOUT = 20.0


class MCPError(RuntimeError):
    """Transport, protocol, or tool-call failure."""


def _json_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def parse_sse(text: str) -> list[dict[str, Any]]:
    """Parse `text/event-stream` bodies into JSON-RPC messages."""
    messages: list[dict[str, Any]] = []
    data_lines: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        if not line:
            if data_lines:
                joined = "\n".join(data_lines)
                data_lines = []
                try:
                    parsed = json.loads(joined)
                except json.JSONDecodeError:
                    continue
                if isinstance(parsed, dict):
                    messages.append(parsed)
            continue
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip())
    if data_lines:
        try:
            parsed = json.loads("\n".join(data_lines))
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            messages.append(parsed)
    return messages


class StdioTransport:
    """Newline (or Content-Length) framed MCP over a child process."""

    def __init__(
        self,
        command: Sequence[str],
        *,
        env: dict[str, str] | None = None,
        cwd: str | Path | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        framing: str = "line",
        stderr_limit: int = 8192,
    ) -> None:
        if not command:
            raise MCPError("an MCP stdio command is required")
        if framing not in ("line", "content-length"):
            raise MCPError("framing must be 'line' or 'content-length'")
        self.timeout = timeout
        self.framing = framing
        self._buffer = bytearray()
        self._stderr = bytearray()
        self._stderr_limit = stderr_limit
        self._closed = False
        child_env = dict(os.environ)
        if env:
            child_env.update({str(k): str(v) for k, v in env.items()})
        try:
            self._proc = subprocess.Popen(
                list(command),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
                cwd=str(cwd) if cwd else None,
                env=child_env,
                start_new_session=True,
            )
        except OSError as exc:
            raise MCPError(f"cannot start MCP server {command[0]!r}: {exc}") from exc
        self._stderr_thread = threading.Thread(target=self._drain_stderr, name="mcp-stderr", daemon=True)
        self._stderr_thread.start()

    def _drain_stderr(self) -> None:
        stream = self._proc.stderr
        if stream is None:
            return
        while True:
            try:
                chunk = stream.read(4096)
            except (OSError, ValueError):
                return
            if not chunk:
                return
            self._stderr.extend(chunk)
            if len(self._stderr) > self._stderr_limit:
                del self._stderr[: len(self._stderr) - self._stderr_limit]

    def stderr_tail(self, limit: int = 1000) -> str:
        """Bounded server stderr, for an explicit --debug failure report."""
        return bytes(self._stderr[-limit:]).decode("utf-8", errors="replace")

    def send(self, message: dict[str, Any]) -> None:
        if self._closed or self._proc.stdin is None:
            raise MCPError("MCP stdio transport is closed")
        payload = _json_bytes(message)
        if self.framing == "content-length":
            payload = b"Content-Length: " + str(len(payload)).encode() + b"\r\n\r\n" + payload
        else:
            payload += b"\n"
        try:
            self._proc.stdin.write(payload)
            self._proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise MCPError(f"MCP server closed its stdin: {exc}") from exc

    def _take_message(self) -> dict[str, Any] | None:
        buffer = self._buffer
        if buffer.startswith(b"Content-Length:"):
            marker = buffer.find(b"\r\n\r\n")
            if marker < 0:
                return None
            header = bytes(buffer[:marker]).decode("ascii", errors="replace")
            length = None
            for line in header.splitlines():
                key, _, value = line.partition(":")
                if key.strip().lower() == "content-length":
                    try:
                        length = int(value.strip())
                    except ValueError:
                        raise MCPError(f"invalid Content-Length header: {line!r}")
            if length is None:
                raise MCPError("Content-Length frame has no length")
            if length > MAX_MESSAGE_BYTES:
                raise MCPError(f"MCP message of {length} bytes exceeds limit")
            start = marker + 4
            if len(buffer) < start + length:
                return None
            payload = bytes(buffer[start : start + length])
            del buffer[: start + length]
            return self._decode(payload)
        newline = buffer.find(b"\n")
        if newline < 0:
            return None
        raw = bytes(buffer[:newline]).strip()
        del buffer[: newline + 1]
        if not raw:
            return None
        return self._decode(raw)

    def _decode(self, payload: bytes) -> dict[str, Any]:
        if len(payload) > MAX_MESSAGE_BYTES:
            raise MCPError("MCP message exceeds size limit")
        try:
            parsed = json.loads(payload.decode("utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            raise MCPError(f"MCP server sent invalid JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise MCPError("MCP server sent a non-object JSON-RPC message")
        return parsed

    def receive(self) -> dict[str, Any]:
        stream = self._proc.stdout
        if stream is None:
            raise MCPError("MCP stdio transport has no stdout")
        deadline = time.monotonic() + self.timeout
        while True:
            message = self._take_message()
            if message is not None:
                return message
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise MCPError(f"timed out waiting for MCP response after {self.timeout:.0f}s")
            try:
                ready, _, _ = select.select([stream.fileno()], [], [], remaining)
            except (OSError, ValueError) as exc:
                raise MCPError(f"cannot poll MCP server: {exc}") from exc
            if not ready:
                raise MCPError(f"timed out waiting for MCP response after {self.timeout:.0f}s")
            try:
                chunk = os.read(stream.fileno(), 65536)
            except OSError as exc:
                raise MCPError(f"cannot read from MCP server: {exc}") from exc
            if not chunk:
                code = self._proc.poll()
                raise MCPError(f"MCP server exited (code {code}) before responding")
            self._buffer.extend(chunk)
            if len(self._buffer) > MAX_MESSAGE_BYTES * 2:
                raise MCPError("MCP server output exceeds buffer limit")

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        proc = self._proc
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except (OSError, ValueError):
            pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass
        self._stderr_thread.join(timeout=1)
        if proc.stderr is not None:
            try:
                proc.stderr.close()
            except (OSError, ValueError):
                pass

    def __enter__(self) -> "StdioTransport":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()


class HttpTransport:
    """Streamable-HTTP MCP transport (JSON or SSE responses)."""

    def __init__(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        parts = urlsplit(url)
        if parts.scheme == "https":
            pass
        elif parts.scheme == "http" and (parts.hostname or "") in ("localhost", "127.0.0.1", "::1"):
            pass
        else:
            raise MCPError("MCP HTTP endpoint must use https (http is allowed only for loopback)")
        if not parts.netloc:
            raise MCPError(f"invalid MCP HTTP URL: {url!r}")
        self.url = url
        self.timeout = timeout
        self._inbox: deque[dict[str, Any]] = deque()
        self._session_id = ""
        self._headers = {str(k): str(v) for k, v in (headers or {}).items()}
        self._headers.setdefault("Accept", "application/json, text/event-stream")
        self._headers.setdefault("Content-Type", "application/json")

    def send(self, message: dict[str, Any]) -> None:
        data = _json_bytes(message)
        headers = dict(self._headers)
        headers["MCP-Protocol-Version"] = PROTOCOL_VERSION
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        request = urllib.request.Request(self.url, data=data, method="POST", headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                session = response.headers.get("Mcp-Session-Id")
                if session:
                    self._session_id = session
                content_type = (response.headers.get("Content-Type") or "").lower()
                body = response.read(MAX_MESSAGE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                raw = exc.read(4096).decode("utf-8", errors="replace")
                parsed = json.loads(raw)
                detail = str(((parsed.get("error") or {}).get("message") or raw))[:500]
            except Exception:
                detail = ""
            raise MCPError(f"MCP HTTP {exc.code}: {detail or exc.reason}") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise MCPError(f"cannot reach MCP HTTP endpoint: {exc}") from exc
        if len(body) > MAX_MESSAGE_BYTES:
            raise MCPError("MCP HTTP response exceeds size limit")
        if not body.strip():
            return
        text = body.decode("utf-8", errors="replace")
        if "text/event-stream" in content_type:
            messages = parse_sse(text)
        else:
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError as exc:
                raise MCPError(f"MCP HTTP response is not JSON: {exc}") from exc
            messages = parsed if isinstance(parsed, list) else [parsed]
        for message in messages:
            if isinstance(message, dict):
                self._inbox.append(message)

    def receive(self) -> dict[str, Any]:
        if not self._inbox:
            raise MCPError("MCP HTTP response contained no JSON-RPC message")
        return self._inbox.popleft()

    def close(self) -> None:
        self._inbox.clear()

    def __enter__(self) -> "HttpTransport":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()


class MCPClient:
    """Initialize a session, list tools, and call tools with pagination."""

    def __init__(self, transport: StdioTransport | HttpTransport, *, timeout: float = DEFAULT_TIMEOUT) -> None:
        self.transport = transport
        self.timeout = timeout
        self._next_id = 0
        self._initialized = False
        self.server_info: dict[str, Any] = {}
        self.protocol_version = ""

    def _request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._next_id += 1
        request_id = self._next_id
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            payload["params"] = params
        self.transport.send(payload)
        while True:
            message = self.transport.receive()
            if message.get("id") != request_id:
                if "method" in message and "id" in message:
                    self._reject_server_request(message)
                continue
            if "error" in message:
                error = message.get("error") or {}
                code = error.get("code")
                text = str(error.get("message") or "unknown error")[:1000]
                raise MCPError(f"{method} failed: {text} (code {code})")
            result = message.get("result")
            return result if isinstance(result, dict) else {"result": result}

    def _reject_server_request(self, message: dict[str, Any]) -> None:
        self.transport.send({
            "jsonrpc": "2.0",
            "id": message.get("id"),
            "error": {"code": -32601, "message": "client does not implement server requests"},
        })

    def _notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self.transport.send(payload)

    def initialize(self) -> dict[str, Any]:
        if self._initialized:
            return self.server_info
        result = self._request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": dict(CLIENT_INFO),
            },
        )
        self.protocol_version = str(result.get("protocolVersion") or PROTOCOL_VERSION)
        self.server_info = dict(result.get("serverInfo") or {})
        self._notify("notifications/initialized")
        self._initialized = True
        return result

    def list_tools(self) -> list[dict[str, Any]]:
        self.initialize()
        tools: list[dict[str, Any]] = []
        cursor = ""
        seen_cursors: set[str] = set()
        for _ in range(MAX_PAGES):
            params = {"cursor": cursor} if cursor else {}
            result = self._request("tools/list", params)
            page = result.get("tools")
            if not isinstance(page, list):
                raise MCPError("tools/list returned no tools array")
            tools.extend(tool for tool in page if isinstance(tool, dict))
            next_cursor = str(result.get("nextCursor") or "")
            if not next_cursor or next_cursor in seen_cursors:
                break
            seen_cursors.add(next_cursor)
            cursor = next_cursor
        return tools

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        if not name:
            raise MCPError("tool name is required")
        self.initialize()
        result = self._request("tools/call", {"name": name, "arguments": arguments or {}})
        if result.get("isError"):
            raise MCPError(f"tool {name!r} returned an error: {_tool_text(result)[:1000]}")
        return result

    def close(self) -> None:
        self.transport.close()

    def __enter__(self) -> "MCPClient":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()


def _tool_text(result: dict[str, Any]) -> str:
    chunks: list[str] = []
    for block in result.get("content") or []:
        if isinstance(block, dict) and block.get("type") == "text":
            chunks.append(str(block.get("text") or ""))
    return "\n".join(chunks).strip()


def open_client(
    *,
    command: Sequence[str] | None = None,
    url: str = "",
    headers: dict[str, str] | None = None,
    env: dict[str, str] | None = None,
    cwd: str | Path | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    framing: str = "line",
) -> MCPClient:
    """Build a client for exactly one transport. Caller owns `close()`."""
    if bool(command) == bool(url):
        raise MCPError("provide exactly one of command= (stdio) or url= (HTTP)")
    transport: StdioTransport | HttpTransport
    if command:
        transport = StdioTransport(command, env=env, cwd=cwd, timeout=timeout, framing=framing)
    else:
        transport = HttpTransport(url, headers=headers, timeout=timeout)
    return MCPClient(transport, timeout=timeout)



__all__ = [
    "CLIENT_INFO",
    "DEFAULT_TIMEOUT",
    "HttpTransport",
    "MCPClient",
    "MCPError",
    "PROTOCOL_VERSION",
    "StdioTransport",
    "open_client",
    "parse_sse",
]
