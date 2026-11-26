"""HTTP and rate limiting tests against a local server."""
from __future__ import annotations

import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from reconflow.core import Scope, parse_pattern
from reconflow.net import RateLimiter, fetch


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://outside.invalid/")
            self.end_headers()
            return
        body = b"<html><title>local lab</title><body>ok</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


class FetchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.scope = Scope(
            program="lab",
            authorized=True,
            include=(parse_pattern("exact:127.0.0.1"),),
            allow_private=True,
        )
        self.limiter = RateLimiter(1000.0)

    def _fetch(self, path):
        return fetch(
            f"http://127.0.0.1:{self.port}{path}",
            self.scope,
            limiter=self.limiter,
            timeout=5.0,
            max_bytes=65536,
        )

    def test_returns_body_and_metadata(self):
        response = self._fetch("/")
        self.assertIsNone(response.error)
        self.assertEqual(response.status, 200)
        self.assertIn("local lab", response.text)
        self.assertIn("text/html", response.headers.get("content-type", ""))

    def test_out_of_scope_redirect_is_refused(self):
        response = self._fetch("/redirect")
        self.assertIsNotNone(response.error)
        self.assertTrue(response.error.startswith("scope:"))
        self.assertIn("outside.invalid", response.error)

    def test_initial_out_of_scope_url_is_refused(self):
        response = fetch(
            "http://example.com/",
            self.scope,
            limiter=self.limiter,
            timeout=1.0,
        )
        self.assertIsNotNone(response.error)
        self.assertTrue(response.error.startswith("scope:"))

    def test_unauthorised_scope_never_opens_a_socket(self):
        closed = Scope(
            program="lab",
            authorized=False,
            include=(parse_pattern("exact:127.0.0.1"),),
            allow_private=True,
        )
        response = fetch(
            f"http://127.0.0.1:{self.port}/",
            closed,
            limiter=self.limiter,
            timeout=1.0,
        )
        self.assertIsNotNone(response.error)
        self.assertIn("scope:", response.error)


class RateLimiterTests(unittest.TestCase):
    def test_burst_does_not_block(self):
        limiter = RateLimiter(1000.0)
        for _ in range(20):
            limiter.acquire("host")
