"""MCP HTTP transport: JSON/SSE bodies, session headers, and pagination."""
from __future__ import annotations

import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from reconflow.mcp_client import HttpTransport, MCPError, open_client, parse_sse


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # noqa: D401 - silence test server
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        message = json.loads(self.rfile.read(length) or b"{}")
        self.server.requests.append(message)
        self.server.session_headers.append(self.headers.get("Mcp-Session-Id"))
        method = message.get("method")
        if method == "notifications/initialized":
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if method == "initialize":
            result = {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "http-fake", "version": "1"},
            }
        elif method == "tools/list":
            cursor = (message.get("params") or {}).get("cursor")
            if cursor == "page-2":
                result = {"tools": [{"name": "get_history", "description": "history"}]}
            else:
                result = {
                    "tools": [{"name": "other", "description": "other"}],
                    "nextCursor": "page-2",
                }
        elif method == "tools/call":
            result = {"content": [{"type": "text", "text": json.dumps({"items": [{"url": "https://a.example/x"}]})}]}
        else:
            result = {}
        body = {"jsonrpc": "2.0", "id": message.get("id"), "result": result}
        payload = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Mcp-Session-Id", "session-1")
        if self.server.mode == "sse":
            frame = b"event: message\ndata: " + payload + b"\n\n"
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(frame)))
            self.end_headers()
            self.wfile.write(frame)
        else:
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)


class _Server:
    def __init__(self, mode: str):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.httpd.mode = mode
        self.httpd.requests = []
        self.httpd.session_headers = []
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.httpd.server_port}/mcp"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)


class HttpTests(unittest.TestCase):
    def setUp(self):
        self.server = _Server("json")
        env = {"NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost"}
        self.env = mock.patch.dict(os.environ, env)
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.server.close()

    def test_json_and_session_and_pagination(self):
        with open_client(url=self.server.url, timeout=5) as client:
            tools = client.list_tools()
            self.assertEqual([tool["name"] for tool in tools], ["other", "get_history"])
            self.assertEqual(client.server_info["name"], "http-fake")
            result = client.call_tool("get_history", {})
        self.assertIn("https://a.example/x", json.dumps(result))
        self.assertEqual(self.server.httpd.session_headers[0], None)
        self.assertIn("session-1", self.server.httpd.session_headers[1:])
        self.assertEqual(
            [message["method"] for message in self.server.httpd.requests if "method" in message],
            ["initialize", "notifications/initialized", "tools/list", "tools/list", "tools/call"],
        )

    def test_sse_response(self):
        self.server.close()
        self.server = _Server("sse")
        with open_client(url=self.server.url, timeout=5) as client:
            self.assertEqual(len(client.list_tools()), 2)

    def test_plaintext_non_loopback_rejected(self):
        with self.assertRaises(MCPError):
            HttpTransport("http://app.example/mcp")

    def test_open_client_requires_one_transport(self):
        with self.assertRaises(MCPError):
            open_client()
        with self.assertRaises(MCPError):
            open_client(command=["x"], url="https://app.example/mcp")

    def test_parse_sse_ignores_comments_and_invalid(self):
        text = ": ping\nevent: message\ndata: {\"jsonrpc\": \"2.0\",\ndata: \"id\": 1}\n\ndata: not-json\n\n"
        messages = parse_sse(text)
        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0]["id"], 1)


if __name__ == "__main__":
    unittest.main()
