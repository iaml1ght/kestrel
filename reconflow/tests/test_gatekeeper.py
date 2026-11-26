"""Gatekeeper proxy tests against a real local upstream listener."""
from __future__ import annotations

import http.client
import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from reconflow.core import Config, IdentityConfig, RateLimitConfig, RunConfig, Scope, parse_pattern
from reconflow.gatekeeper import GatekeeperServer, redact_for_llm


class _UpstreamHandler(BaseHTTPRequestHandler):
    seen_headers: list[dict[str, str]] = []
    call_count: int = 0
    return_429_once: bool = False

    def do_GET(self):
        type(self).call_count += 1
        type(self).seen_headers.append({k.lower(): v for k, v in self.headers.items()})
        if self.path == "/rate429" and type(self).return_429_once:
            type(self).return_429_once = False
            self.send_response(429)
            self.send_header("Retry-After", "0.05")
            self.send_header("Content-Length", "4")
            self.end_headers()
            self.wfile.write(b"slow")
            return
        body = b'{"ok":true,"token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


class GatekeeperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upstream = ThreadingHTTPServer(("127.0.0.1", 0), _UpstreamHandler)
        cls.upstream_port = cls.upstream.server_address[1]
        cls.up_thread = threading.Thread(target=cls.upstream.serve_forever, daemon=True)
        cls.up_thread.start()

        cfg = Config(
            scope=Scope(
                program="gk-test",
                authorized=True,
                include=(parse_pattern("127.0.0.1"),),
                allow_private=True,
            ),
            run=RunConfig(timeout=5.0),
            identity=IdentityConfig(
                user_agent="gk-agent/1.0",
                headers={"X-Bug-Bounty": "researcher-test"},
            ),
            rate_limit=RateLimitConfig(requests_per_second=5.0, burst=1.0),
        )
        cls.gk = GatekeeperServer(("127.0.0.1", 0), cfg, backoff_base=0.05)
        cls.gk_port = cls.gk.server_address[1]
        cls.gk_thread = threading.Thread(target=cls.gk.serve_forever, daemon=True)
        cls.gk_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.gk.shutdown()
        cls.gk.server_close()
        cls.upstream.shutdown()
        cls.upstream.server_close()

    def _proxy_get(self, url: str) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.gk_port, timeout=5.0)
        try:
            conn.request("GET", url)
            resp = conn.getresponse()
            body = resp.read()
            headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, headers, body
        finally:
            conn.close()

    def test_in_scope_injects_identity_and_enforces_rps(self):
        _UpstreamHandler.seen_headers.clear()
        t0 = time.monotonic()
        s1, h1, _ = self._proxy_get(f"http://127.0.0.1:{self.upstream_port}/a")
        s2, h2, _ = self._proxy_get(f"http://127.0.0.1:{self.upstream_port}/b")
        elapsed = time.monotonic() - t0
        self.assertEqual(s1, 200)
        self.assertEqual(s2, 200)
        self.assertIn("x-gatekeeper-exchange-id", h1)
        self.assertEqual(_UpstreamHandler.seen_headers[-1].get("x-bug-bounty"), "researcher-test")
        # With 5 RPS and burst=1, 2 sequential requests must take >= ~0.18s
        self.assertGreaterEqual(elapsed, 0.15)

    def test_out_of_scope_returns_451_without_touching_upstream(self):
        before = _UpstreamHandler.call_count
        status, _hdrs, body = self._proxy_get("http://uconf.uat.unico.app/")
        self.assertEqual(status, 451)
        self.assertIn(b"out_of_scope", body)
        self.assertEqual(_UpstreamHandler.call_count, before)

    def test_429_triggers_backoff_and_succeeds(self):
        _UpstreamHandler.return_429_once = True
        status, _hdrs, _body = self._proxy_get(f"http://127.0.0.1:{self.upstream_port}/rate429")
        self.assertEqual(status, 200)

    def test_history_httpql_and_llm_redaction(self):
        status, _hdrs, body = self._proxy_get(
            f"/_gatekeeper/history?q=req.host.eq:%22127.0.0.1%22%20resp.code.eq:200"
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertGreaterEqual(data["count"], 1)
        self.assertIn("[REDACTED_JWT]", data["items"][-1]["response_body"])
        self.assertEqual(
            redact_for_llm("Authorization: Bearer secret123456789"),
            "Authorization: [REDACTED]",
        )
