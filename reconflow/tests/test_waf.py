"""WAF circuit breaker: signature classification and gatekeeper integration."""
from __future__ import annotations

import http.client
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from reconflow.core import Config, RunConfig, Scope, parse_pattern
from reconflow.gatekeeper import GatekeeperServer
from reconflow.waf import (
    CLOSED,
    HALF_OPEN,
    OPEN,
    CircuitBreaker,
    WafConfig,
    classify_waf,
)


class _FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class ClassifyTests(unittest.TestCase):
    def test_plain_403_is_not_a_waf(self):
        self.assertIsNone(classify_waf(403, {"Content-Type": "text/html"}, "forbidden"))

    def test_cloudflare_signature(self):
        signal = classify_waf(
            403,
            {"Server": "cloudflare", "CF-Ray": "abc123", "CF-Mitigated": "challenge"},
            "<title>Just a moment...</title>",
        )
        self.assertIsNotNone(signal)
        self.assertEqual(signal.vendor, "cloudflare")

    def test_429_counts(self):
        self.assertIsNotNone(classify_waf(429, {}, "slow down"))
        self.assertIsNone(classify_waf(429, {}, "slow down", trip_on_429=False))

    def test_akamai_body_requires_reference(self):
        self.assertIsNone(classify_waf(403, {}, "Access Denied"))
        self.assertIsNotNone(
            classify_waf(403, {}, "Access Denied\nReference #18.abc")
        )

    def test_modsecurity_body(self):
        signal = classify_waf(406, {}, "<h1>Not Acceptable!</h1> ModSecurity")
        self.assertIsNotNone(signal)
        self.assertEqual(signal.vendor, "modsecurity")


class BreakerTests(unittest.TestCase):
    def setUp(self):
        self.clock = _FakeClock()
        self.events: list[tuple[str, dict]] = []
        self.breaker = CircuitBreaker(
            WafConfig(failure_threshold=3, window_seconds=60, cooldown_seconds=30),
            clock=self.clock,
            event_sink=lambda kind, data: self.events.append((kind, data)),
        )

    def _trip(self, host: str = "a.example") -> None:
        for _ in range(3):
            self.assertTrue(self.breaker.allow(host).allowed)
            self.breaker.record(host, 403, {"cf-mitigated": "challenge"}, "blocked")

    def test_trip_blocks_then_half_open_then_close(self):
        self._trip()
        snap = self.breaker.snapshot()
        self.assertEqual(snap["hosts"]["a.example"]["state"], OPEN)
        blocked = self.breaker.allow("a.example")
        self.assertFalse(blocked.allowed)
        self.assertGreater(blocked.retry_after, 0)

        self.clock.advance(30.1)
        probe = self.breaker.allow("a.example")
        self.assertTrue(probe.allowed)
        self.assertEqual(probe.state, HALF_OPEN)
        # Only one half-open probe may fly.
        self.assertFalse(self.breaker.allow("a.example").allowed)

        self.breaker.record("a.example", 200, {}, "ok")
        self.assertEqual(self.breaker.snapshot()["hosts"].get("a.example", {}).get("state", CLOSED), CLOSED)
        self.assertEqual(self.breaker.allow("a.example").state, CLOSED)

    def test_half_open_signal_reopens(self):
        self._trip()
        self.clock.advance(31)
        self.assertTrue(self.breaker.allow("a.example").allowed)
        self.breaker.record("a.example", 403, {"cf-ray": "x", "server": "cloudflare"}, "")
        self.assertEqual(self.breaker.allow("a.example").state, OPEN)
        self.assertEqual(self.breaker.snapshot()["trips"], 2)

    def test_window_expiry_prevents_trip(self):
        self.breaker.record("a.example", 403, {"cf-mitigated": "challenge"}, "")
        self.breaker.record("a.example", 403, {"cf-mitigated": "challenge"}, "")
        self.clock.advance(61)
        self.breaker.record("a.example", 403, {"cf-mitigated": "challenge"}, "")
        self.assertTrue(self.breaker.allow("a.example").allowed)

    def test_reset(self):
        self._trip()
        self.assertEqual(self.breaker.reset("a.example"), 1)
        self.assertTrue(self.breaker.allow("a.example").allowed)
        self.assertEqual(self.breaker.reset(), 0)

    def test_clean_response_does_not_trip(self):
        for _ in range(5):
            self.breaker.record("a.example", 403, {}, "forbidden by app")
        self.assertTrue(self.breaker.allow("a.example").allowed)


class _WafUpstream(BaseHTTPRequestHandler):
    calls = 0

    def do_GET(self):
        type(self).calls += 1
        body = b"<html><title>Attention Required! | Cloudflare</title></html>"
        self.send_response(403)
        self.send_header("CF-Mitigated", "challenge")
        self.send_header("Server", "cloudflare")
        self.send_header("Retry-After", "1")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


class GatekeeperBreakerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upstream = ThreadingHTTPServer(("127.0.0.1", 0), _WafUpstream)
        cls.thread = threading.Thread(target=cls.upstream.serve_forever, daemon=True)
        cls.thread.start()
        cls.tmp = tempfile.TemporaryDirectory()
        cls.log = Path(cls.tmp.name) / "exchanges.jsonl"

    @classmethod
    def tearDownClass(cls):
        cls.upstream.shutdown()
        cls.upstream.server_close()
        cls.tmp.cleanup()

    def setUp(self):
        _WafUpstream.calls = 0
        cfg = Config(
            scope=Scope(
                program="waf-test",
                authorized=True,
                include=(parse_pattern("127.0.0.1"),),
                allow_private=True,
            ),
            run=RunConfig(timeout=5.0),
            waf=WafConfig(failure_threshold=3, cooldown_seconds=30.0),
        )
        self.gk = GatekeeperServer(("127.0.0.1", 0), cfg, exchange_log=self.log)
        self.port = self.gk.server_address[1]
        threading.Thread(target=self.gk.serve_forever, daemon=True).start()

    def tearDown(self):
        self.gk.shutdown()
        self.gk.server_close()

    def _get(self, path: str = "/protected", host: str = "127.0.0.1") -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        url = f"http://{host}:{self.upstream.server_address[1]}{path}"
        conn.request("GET", url, headers={"Host": host})
        resp = conn.getresponse()
        body = resp.read()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, headers, body

    def test_three_blocks_trip_and_fourth_is_local(self):
        statuses = [self._get()[0] for _ in range(3)]
        self.assertEqual(statuses, [403, 403, 403])
        self.assertEqual(_WafUpstream.calls, 3)

        status, headers, body = self._get()
        self.assertEqual(status, 503)
        self.assertEqual(headers.get("x-circuit-breaker"), "open")
        self.assertIn("retry-after", headers)
        self.assertEqual(_WafUpstream.calls, 3, "blocked request must never reach the upstream")
        payload = json.loads(body)
        self.assertEqual(payload["error"], "waf_circuit_open")

        conn_api = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn_api.request("GET", "/_gatekeeper/status")
        resp_api = conn_api.getresponse()
        status_api = resp_api.status
        api_body = resp_api.read()
        conn_api.close()
        self.assertEqual(status_api, 200)
        data = json.loads(api_body)
        self.assertEqual(data["waf"]["trips"], 1)
        self.assertEqual(data["waf_blocked_count"], 1)
        self.assertTrue(any(e["kind"] == "trip" for e in data["waf_events"]))

    def test_reset_api_closes_circuit(self):
        for _ in range(3):
            self._get()
        self.assertEqual(self._get()[0], 503)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("POST", "/_gatekeeper/breaker?host=127.0.0.1")
        resp = conn.getresponse()
        payload = json.loads(resp.read())
        conn.close()
        self.assertEqual(resp.status, 200)
        self.assertEqual(payload["reset"], 1)

    def test_waf_event_log_written(self):
        for _ in range(3):
            self._get()
        events = [json.loads(line) for line in self.log.parent.joinpath("waf-events.jsonl").read_text().splitlines() if line.strip()]
        self.assertTrue(any(e["kind"] == "trip" and e["host"] == "127.0.0.1" for e in events))


if __name__ == "__main__":
    unittest.main()
