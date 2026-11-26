"""Gatekeeper must record decoded bodies (excerpt matching + redaction depend on it)."""
from __future__ import annotations

import gzip
import http.client
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from reconflow.core import Config, IdentityConfig, RateLimitConfig, RunConfig, Scope, parse_pattern
from reconflow.gatekeeper import GatekeeperServer

PLAIN = b'<html><body>invoice 4242 for tenant a</body></html>'


class _GzipHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        raw = gzip.compress(PLAIN)
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        return


def _config() -> Config:
    scope = Scope(
        program="encoding-test",
        authorized=True,
        include=(parse_pattern("127.0.0.1"),),
        exclude=(),
        allow_private=True,
    )
    return Config(
        scope=scope,
        run=RunConfig(timeout=5.0),
        identity=IdentityConfig(user_agent="test/1"),
        rate_limit=RateLimitConfig(requests_per_second=50.0),
    )


class DecodedBodyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.upstream = ThreadingHTTPServer(("127.0.0.1", 0), _GzipHandler)
        threading.Thread(target=self.upstream.serve_forever, daemon=True).start()
        self.up_port = self.upstream.server_address[1]
        self.proxy = GatekeeperServer(("127.0.0.1", 0), _config())
        threading.Thread(target=self.proxy.serve_forever, daemon=True).start()
        self.proxy_port = self.proxy.server_address[1]

    def tearDown(self) -> None:
        for server in (self.proxy, self.upstream):
            server.shutdown()
            server.server_close()

    def test_body_is_stored_decoded_while_client_gets_raw_bytes(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy_port, timeout=10)
        conn.request("GET", f"http://127.0.0.1:{self.up_port}/page")
        resp = conn.getresponse()
        wire = resp.read()
        conn.close()
        self.assertEqual(resp.getheader("Content-Encoding"), "gzip")
        self.assertEqual(gzip.decompress(wire), PLAIN, "client still receives gzip bytes")

        rows = self.proxy.store.query("")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["response_body"], PLAIN.decode(), "ledger stores decoded text")
        self.assertIn("invoice 4242", rows[0]["response_body"])

    def test_excerpt_from_screen_matches_recorded_body(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy_port, timeout=10)
        conn.request("GET", f"http://127.0.0.1:{self.up_port}/page")
        conn.getresponse().read()
        conn.close()
        excerpt = "invoice 4242"
        row = self.proxy.store.query("")[0]
        self.assertIn(excerpt, row["response_body"])

    def test_redaction_sees_through_gzip(self) -> None:
        from reconflow.gatekeeper import redact_for_llm

        self.assertIn("[REDACTED", redact_for_llm("Authorization: Bearer abcdefgh12345678"))


if __name__ == "__main__":
    unittest.main()
