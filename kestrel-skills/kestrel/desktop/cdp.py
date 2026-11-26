"""A minimal Chrome DevTools Protocol client, stdlib only.

The runtime half of desktop triage needs one thing: evaluate JavaScript *inside a
running renderer* and read the answer. That is what separates "the bundle sets
`nodeIntegration: true`" from "attacker content in this window got `require`".

Why not ``playwright`` or ``websockets``: neither is a dependency of this project,
and adding a browser-automation stack to answer one question would be a large
surface for a small job. RFC 6455 client framing is ~120 lines and this module
only needs text frames.

Scope is deliberately one-way and small: connect, send a command, wait for the
matching ``id``, ignore events. Anything this client does not implement raises
:class:`CdpError` rather than returning a plausible-looking empty answer.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import socket
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Self

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_MAX_FRAME_BYTES = 64 * 1024 * 1024
_OP_TEXT = 0x1
_OP_BINARY = 0x2
_OP_CLOSE = 0x8
_OP_PING = 0x9
_OP_PONG = 0xA


class CdpError(RuntimeError):
    """Raised when the DevTools endpoint is unreachable or speaks badly."""


@dataclass(frozen=True)
class CdpTarget:
    """One debuggable target, as listed by ``/json/list``."""

    id: str
    type: str
    title: str
    url: str
    ws_url: str

    def as_dict(self) -> dict[str, str]:
        return {
            "id": self.id,
            "type": self.type,
            "title": self.title,
            "url": self.url,
        }


def http_json(url: str, *, timeout: float = 5.0) -> Any:
    """GET a DevTools JSON endpoint. Never follows into another host."""
    request = urllib.request.Request(url, headers={"Accept": "application/json"})  # noqa: S310 - loopback
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            payload = response.read()
    except (urllib.error.URLError, OSError) as exc:
        raise CdpError(f"{url} is unreachable: {type(exc).__name__}: {exc}") from exc
    try:
        return json.loads(payload.decode("utf-8", "replace"))
    except json.JSONDecodeError as exc:
        raise CdpError(f"{url} did not return JSON: {exc.msg}") from exc


def list_targets(port: int, *, timeout: float = 5.0) -> tuple[CdpTarget, ...]:
    """Every target the DevTools endpoint knows about."""
    payload = http_json(f"http://127.0.0.1:{port}/json/list", timeout=timeout)
    if not isinstance(payload, list):
        raise CdpError(f"unexpected /json/list payload on port {port}")
    targets: list[CdpTarget] = []
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        ws_url = str(entry.get("webSocketDebuggerUrl") or "")
        if not ws_url:
            continue
        targets.append(
            CdpTarget(
                id=str(entry.get("id") or ""),
                type=str(entry.get("type") or ""),
                title=str(entry.get("title") or ""),
                url=str(entry.get("url") or ""),
                ws_url=ws_url,
            )
        )
    return tuple(targets)


def wait_for_targets(port: int, *, deadline_seconds: float = 20.0) -> tuple[CdpTarget, ...]:
    """Poll until at least one target exists, or the deadline passes."""
    started = time.monotonic()
    last_error = "no target appeared"
    while time.monotonic() - started < deadline_seconds:
        try:
            targets = list_targets(port, timeout=2.0)
        except CdpError as exc:
            last_error = str(exc)
        else:
            if any(target.type == "page" for target in targets):
                return targets
            last_error = f"{len(targets)} target(s), none of type 'page'"
        time.sleep(0.25)
    raise CdpError(f"no debuggable page on port {port} within {deadline_seconds}s: {last_error}")


# --------------------------------------------------------------------- framing
def _mask(payload: bytes, key: bytes) -> bytes:
    return bytes(byte ^ key[index % 4] for index, byte in enumerate(payload))


class _WebSocket:
    """Just enough RFC 6455 to exchange text frames with a DevTools endpoint."""

    def __init__(self, ws_url: str, *, timeout: float = 10.0) -> None:
        parsed = urllib.parse.urlparse(ws_url)
        if parsed.scheme != "ws":
            raise CdpError(f"only ws:// is supported, got {parsed.scheme!r}")
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        self.timeout = timeout
        try:
            self.sock = socket.create_connection((host, port), timeout=timeout)
            self._handshake(host, port, path)
        except OSError as exc:
            with contextlib.suppress(OSError):
                self.sock.close()
            raise CdpError(f"cannot open {ws_url}: {type(exc).__name__}: {exc}") from exc

    def _handshake(self, host: str, port: int, path: str) -> None:
        key = base64.b64encode(os.urandom(16)).decode()
        expected = base64.b64encode(
            hashlib.sha1((key + _WS_GUID).encode()).digest()  # noqa: S324 - protocol requirement
        ).decode()
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        )
        self.sock.sendall(request.encode())
        response = self._read_until_headers()
        status_line = response.split("\r\n", 1)[0]
        if "101" not in status_line:
            raise CdpError(f"websocket upgrade refused: {status_line!r}")
        lowered = response.lower()
        if "sec-websocket-accept:" not in lowered:
            raise CdpError("websocket upgrade without an accept header")
        accept = ""
        for line in response.split("\r\n"):
            if line.lower().startswith("sec-websocket-accept:"):
                accept = line.split(":", 1)[1].strip()
        if accept != expected:
            raise CdpError("websocket accept hash does not match; refusing to continue")

    def _read_until_headers(self) -> str:
        buffer = b""
        while b"\r\n\r\n" not in buffer:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise CdpError("connection closed during websocket handshake")
            buffer += chunk
            if len(buffer) > 64 * 1024:
                raise CdpError("handshake response is unreasonably large")
        header, _, rest = buffer.partition(b"\r\n\r\n")
        if rest:
            self._pending = rest
        return header.decode("latin-1")

    def send_text(self, text: str) -> None:
        payload = text.encode("utf-8")
        header = bytearray()
        header.append(0x80 | _OP_TEXT)
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack(">H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack(">Q", length))
        key = os.urandom(4)
        header.extend(key)
        self.sock.sendall(bytes(header) + _mask(payload, key))

    def _recv_exact(self, count: int) -> bytes:
        pending = getattr(self, "_pending", b"")
        if pending:
            take = pending[:count]
            self._pending = pending[count:]
            if len(take) == count:
                return take
            return take + self._recv_exact(count - len(take))
        buffer = b""
        while len(buffer) < count:
            chunk = self.sock.recv(count - len(buffer))
            if not chunk:
                raise CdpError("connection closed while reading a frame")
            buffer += chunk
        return buffer

    def recv_message(self) -> str:
        """Read one text message, handling fragmentation and control frames."""
        fragments: list[bytes] = []
        while True:
            first, second = self._recv_exact(2)
            fin = bool(first & 0x80)
            opcode = first & 0x0F
            masked = bool(second & 0x80)
            length = second & 0x7F
            if length == 126:
                (length,) = struct.unpack(">H", self._recv_exact(2))
            elif length == 127:
                (length,) = struct.unpack(">Q", self._recv_exact(8))
            if length > _MAX_FRAME_BYTES:
                raise CdpError(f"frame of {length} bytes exceeds the {_MAX_FRAME_BYTES} limit")
            mask_key = self._recv_exact(4) if masked else b""
            payload = self._recv_exact(length) if length else b""
            if masked:
                payload = _mask(payload, mask_key)
            if opcode == _OP_PING:
                self._pong(payload)
                continue
            if opcode == _OP_PONG:
                continue
            if opcode == _OP_CLOSE:
                raise CdpError("DevTools endpoint closed the connection")
            if opcode in (_OP_TEXT, _OP_BINARY):
                fragments = [payload]
            elif opcode == 0:
                fragments.append(payload)
            else:
                raise CdpError(f"unsupported websocket opcode {opcode}")
            if fin:
                return b"".join(fragments).decode("utf-8", "replace")

    def _pong(self, payload: bytes) -> None:
        key = os.urandom(4)
        header = bytearray([0x80 | _OP_PONG, 0x80 | len(payload)])
        header.extend(key)
        self.sock.sendall(bytes(header) + _mask(payload, key))

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.sock.close()


class CdpSession:
    """One connection, commands answered by id, events discarded but counted."""

    def __init__(self, ws_url: str, *, timeout: float = 15.0) -> None:
        self.ws = _WebSocket(ws_url, timeout=timeout)
        self.timeout = timeout
        self._next_id = 0
        self.events_skipped = 0

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.ws.close()

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Send a command and return its ``result``. Events are skipped, counted."""
        self._next_id += 1
        wanted = self._next_id
        self.ws.send_text(json.dumps({"id": wanted, "method": method, "params": params or {}}))
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            message = json.loads(self.ws.recv_message())
            if not isinstance(message, dict):
                continue
            if message.get("id") != wanted:
                if "method" in message:
                    self.events_skipped += 1
                continue
            if "error" in message:
                error = message["error"]
                raise CdpError(f"{method} failed: {error}")
            result = message.get("result")
            return result if isinstance(result, dict) else {}
        raise CdpError(f"{method} got no answer within {self.timeout}s")

    def evaluate(self, expression: str, *, await_promise: bool = False) -> Any:
        """Run ``expression`` in the page's main world and return a JSON value."""
        result = self.call(
            "Runtime.evaluate",
            {
                "expression": expression,
                "returnByValue": True,
                "awaitPromise": await_promise,
                "userGesture": False,
            },
        )
        outcome = result.get("result") or {}
        if result.get("exceptionDetails"):
            details = result["exceptionDetails"]
            text = (details.get("exception") or {}).get("description") or details.get("text")
            raise CdpError(f"expression threw: {str(text).splitlines()[0][:200]}")
        if "value" in outcome:
            return outcome["value"]
        return outcome.get("description")


def pick_page(targets: tuple[CdpTarget, ...], url_contains: str | None = None) -> CdpTarget:
    """Choose the page target to probe, preferring an explicit URL match."""
    pages = [target for target in targets if target.type == "page"]
    if not pages:
        raise CdpError("no page target to probe")
    if url_contains:
        matches = [target for target in pages if url_contains in target.url]
        if not matches:
            raise CdpError(f"no page target whose URL contains {url_contains!r}")
        return matches[0]
    return pages[0]


__all__ = [
    "CdpError",
    "CdpSession",
    "CdpTarget",
    "http_json",
    "list_targets",
    "pick_page",
    "wait_for_targets",
]
