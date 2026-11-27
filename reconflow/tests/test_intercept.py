"""Proxy-history importers, deterministic IDs, and MCP history pulling."""
from __future__ import annotations

import base64
import json
import os
import stat
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from reconflow.intercept import (
    InterceptError,
    build_exchange,
    discover_history_tools,
    import_auto,
    import_burp_xml,
    import_generic,
    import_har,
    import_to_session,
    parse_raw_http,
    pull_history,
    write_exchanges,
)
from reconflow.mcp_client import open_client


def _har() -> dict:
    return {
        "log": {
            "entries": [
                {
                    "startedDateTime": "2025-01-02T03:04:05Z",
                    "request": {
                        "method": "GET",
                        "url": "https://app.example/api/users?id=1",
                        "headers": [{"name": "Authorization", "value": "Bearer SECRET-TOKEN"}],
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "content": {
                            "text": base64.b64encode(b'{"id":1}').decode("ascii"),
                            "encoding": "base64",
                        },
                    },
                }
            ]
        }
    }


def _burp() -> str:
    full_response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello"
    encoded = base64.b64encode(full_response).decode("ascii")
    return f"""<?xml version="1.0"?>
<items burpVersion="2024">
  <item>
    <time>Wed Jan 01 12:00:00 UTC 2025</time>
    <url><host ip="1.2.3.4">app.example</host><port>443</port><protocol>https</protocol><path>/login</path></url>
    <method>POST</method>
    <status>200</status>
    <response base64="true">{encoded}</response>
  </item>
</items>"""


class RawHttpTests(unittest.TestCase):
    def test_parse_raw_pair(self):
        record = parse_raw_http(
            "GET /admin HTTP/1.1\r\nHost: app.example\r\nCookie: sid=abc\r\n\r\n"
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\n\r\nDenied"
        )
        self.assertEqual(record["method"], "GET")
        self.assertEqual(record["url"], "http://app.example/admin")
        self.assertEqual(record["status"], 403)
        self.assertEqual(record["response_body"], "Denied")
        self.assertEqual(record["request_headers"]["Cookie"], "[REDACTED:sha256=f454e1e68674]")

    def test_parse_raw_pair_rejects_truncated(self):
        with self.assertRaises(InterceptError):
            parse_raw_http("GET / HTTP/1.1\r\nHost: app.example\r\n\r\n")


class BuildExchangeTests(unittest.TestCase):
    def test_id_is_stable_without_timestamp(self):
        first = build_exchange(
            method="GET", url="https://app.example/x", status=200,
            response_body=b"ok", source="test", source_id="1",
        )
        second = build_exchange(
            method="GET", url="https://app.example/x", status=200,
            response_body=b"ok", source="test", source_id="1",
        )
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(first["id"][:3], "ex-")
        self.assertEqual(len(first["id"]), 15)
        self.assertEqual(first["response_sha256"], second["response_sha256"])

    def test_redacts_authorization_and_cookie(self):
        record = build_exchange(
            method="GET",
            url="https://app.example/x",
            request_headers={"Authorization": "Bearer abc", "Cookie": "sid=1", "Accept": "text/html"},
        )
        self.assertNotIn("abc", json.dumps(record))
        self.assertNotIn("sid=1", json.dumps(record))
        self.assertEqual(record["request_headers"]["Accept"], "text/html")

    def test_rejects_bad_url_and_oversized_body(self):
        with self.assertRaises(InterceptError):
            build_exchange(method="GET", url="/relative")
        with self.assertRaises(InterceptError):
            build_exchange(method="GET", url="https://app.example/x", response_body=b"x" * 9, max_body=8)


class ImportTests(unittest.TestCase):
    def test_har_base64_and_secret_redaction(self):
        result = import_har(_har())
        self.assertEqual(len(result.records), 1)
        record = result.records[0]
        self.assertEqual(record["response_body"], '{"id":1}')
        self.assertEqual(record["response_len"], 8)
        self.assertNotIn("SECRET-TOKEN", json.dumps(record))

    def test_burp_base64_full_response(self):
        result = import_burp_xml(_burp())
        self.assertEqual(len(result.records), 1)
        record = result.records[0]
        self.assertEqual(record["url"], "https://app.example/login")
        self.assertEqual(record["status"], 200)
        self.assertEqual(record["response_headers"]["Content-Type"], "text/plain")
        self.assertEqual(record["response_body"], "hello")

    def test_generic_caido_shape(self):
        result = import_generic(
            {
                "requests": [
                    {
                        "id": "abc",
                        "request": {"method": "GET", "url": "https://api.example/v1/orders/2"},
                        "response": {"status": 302, "headers": {"Location": "/login"}, "body": "moved"},
                    }
                ]
            },
            source_name="caido",
        )
        self.assertEqual(result.source, "caido")
        self.assertEqual(result.records[0]["status"], 302)
        self.assertEqual(result.records[0]["response_headers"]["Location"], "/login")

    def test_auto_detects_har_and_jsonl(self):
        self.assertEqual(import_auto(json.dumps(_har())).records[0]["method"], "GET")
        rows = "\n".join([
            json.dumps({"url": "https://a.example/1", "method": "GET", "status": 200}),
            json.dumps({"url": "https://a.example/2", "method": "GET", "status": 200}),
        ])
        result = import_auto(rows.encode())
        self.assertEqual(len(result.records), 2)

    def test_auto_rejects_garbage(self):
        with self.assertRaises(InterceptError):
            import_auto(b"not a capture")


class WriteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_dedupe_and_0600(self):
        records = import_har(_har()).records
        path = self.root / "exchanges.jsonl"
        first = write_exchanges(path, records)
        second = write_exchanges(path, records)
        self.assertEqual(first["written"], 1)
        self.assertEqual(second["written"], 0)
        self.assertEqual(second["duplicates"], 1)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(len(path.read_text(encoding="utf-8").splitlines()), 1)

    def test_replace_truncates(self):
        path = self.root / "exchanges.jsonl"
        write_exchanges(path, import_har(_har()).records)
        write_exchanges(path, [], append=False)
        self.assertEqual(path.read_text(encoding="utf-8"), "")

    def test_import_to_session(self):
        result = import_to_session(self.root, json.dumps(_har()))
        self.assertEqual(result["written"], 1)
        self.assertTrue((self.root / "exchanges.jsonl").is_file())


FAKE_SERVER = r'''
import json, sys
framing = sys.argv[1] if len(sys.argv) > 1 else "line"
items = [
    {"id": "a", "method": "GET", "url": "https://a.example/one", "status": 200, "response": {"status": 200, "body": "one"}},
    {"id": "b", "method": "GET", "url": "https://a.example/two", "status": 200, "response": {"status": 200, "body": "two"}},
]
def read_message():
    if framing == "line":
        line = sys.stdin.buffer.readline()
        return json.loads(line) if line.strip() else None
    length = 0
    while True:
        header = sys.stdin.buffer.readline()
        if not header:
            return None
        if header in (b"\r\n", b"\n"):
            break
        name, _, value = header.decode().partition(":")
        if name.lower() == "content-length":
            length = int(value.strip())
    raw = sys.stdin.buffer.read(length)
    return json.loads(raw)
def write_message(payload):
    raw = json.dumps(payload).encode()
    if framing == "line":
        sys.stdout.buffer.write(raw + b"\n")
    else:
        sys.stdout.buffer.write(b"Content-Length: " + str(len(raw)).encode() + b"\r\n\r\n" + raw)
    sys.stdout.buffer.flush()
while True:
    message = read_message()
    if message is None:
        break
    method = message.get("method")
    if method == "initialize":
        write_message({"jsonrpc": "2.0", "id": message["id"], "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "fake", "version": "1"}}})
    elif method == "tools/list":
        write_message({"jsonrpc": "2.0", "id": message["id"], "result": {"tools": [
            {"name": "get_proxy_history", "description": "Get proxy history"},
            {"name": "send_request", "description": "Send a request"},
        ]}})
    elif method == "tools/call":
        cursor = (message.get("params", {}).get("arguments") or {}).get("cursor")
        if cursor == "next":
            payload = {"items": items[1:], "has_more": False}
        else:
            payload = {"items": items[:1], "nextCursor": "next"}
        write_message({"jsonrpc": "2.0", "id": message["id"], "result": {"content": [{"type": "text", "text": json.dumps(payload)}]}})
    elif method == "notifications/initialized":
        pass
    else:
        write_message({"jsonrpc": "2.0", "id": message.get("id"), "error": {"code": -32601, "message": "unsupported"}})
'''


class McpPullTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.script = Path(self.tmp.name) / "fake_mcp.py"
        self.script.write_text(textwrap.dedent(FAKE_SERVER), encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def _pull(self, framing: str):
        with open_client(
            command=[sys.executable, str(self.script), framing],
            timeout=5,
            framing=framing,
        ) as client:
            ranked = discover_history_tools(client)
            self.assertEqual([tool.name for tool in ranked], ["get_proxy_history"])
            result = pull_history(
                client,
                tool="get_proxy_history",
                cursor_arg="cursor",
                max_pages=5,
                max_records=10,
            )
        return result

    def test_line_framing_and_cursor_pagination(self):
        result = self._pull("line")
        self.assertEqual(result.pages, 2)
        self.assertEqual(len(result.records), 2)
        self.assertEqual([record["url"] for record in result.records], [
            "https://a.example/one",
            "https://a.example/two",
        ])

    def test_content_length_framing(self):
        result = self._pull("content-length")
        self.assertEqual(len(result.records), 2)

    def test_unknown_tool_is_rejected(self):
        with open_client(command=[sys.executable, str(self.script), "line"], timeout=5) as client:
            with self.assertRaises(InterceptError):
                pull_history(client, tool="does_not_exist")


if __name__ == "__main__":
    unittest.main()
