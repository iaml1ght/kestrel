"""Browser-backed XSS confirmation: fake-navigator logic + one live Chromium case."""
from __future__ import annotations

import http.server
import threading
import unittest
from urllib.parse import parse_qs, quote, urlsplit

from reconflow.confirmers import FAIL, INCONCLUSIVE, PASS
from reconflow.xss import (
    BrowserObservation,
    build_payload,
    new_marker,
    verify_xss,
    verify_xss_browser,
    with_payload_url,
)


def fake_nav(executed: bool, note: str = "") -> object:
    def nav(url: str, marker: str, timeout_ms: int) -> BrowserObservation:
        return BrowserObservation(url=url, marker=marker, executed=executed, waited_ms=150, note=note)

    return nav


class PayloadTest(unittest.TestCase):
    def test_payload_breaks_out_of_an_attribute(self) -> None:
        payload = build_payload("verify_abc123")
        self.assertTrue(payload.startswith('">'))
        self.assertIn("window.verify_abc123=1", payload)

    def test_marker_is_js_identifier_safe(self) -> None:
        marker = new_marker()
        self.assertRegex(marker, r"^verify_[0-9a-f]{12}$")

    def test_payload_is_url_encoded_but_not_double_encoded(self) -> None:
        url = with_payload_url("http://h/echo?msg=", '<img onerror="x">')
        self.assertIn("%3Cimg", url)
        self.assertNotIn("%253C", url)
        self.assertEqual(url.count("?"), 1)

    def test_separator_switches_to_ampersand(self) -> None:
        self.assertTrue(with_payload_url("http://h/echo?msg=", "x").endswith("?msg=x"))
        self.assertTrue(with_payload_url("http://h/s?q=1&m=", "x").endswith("&m=x"))


class BrowserVerdictTest(unittest.TestCase):
    def test_executed_is_pass(self) -> None:
        result = verify_xss_browser("http://h/echo?msg=x", marker="verify_abc", navigator=fake_nav(True))  # type: ignore[arg-type]
        self.assertEqual(result.verdict, PASS, result.reasons)
        self.assertIn("window.verify_abc was set", result.claims[0])

    def test_not_executed_is_fail_not_pass(self) -> None:
        result = verify_xss_browser("http://h/search?q=x", marker="verify_abc", navigator=fake_nav(False))  # type: ignore[arg-type]
        self.assertEqual(result.verdict, FAIL)
        self.assertTrue(any("NOT_EXECUTED" in r for r in result.reasons))

    def test_missing_browser_is_inconclusive(self) -> None:
        def nav(url: str, marker: str, timeout_ms: int) -> BrowserObservation:
            raise ImportError("no playwright")

        result = verify_xss_browser("http://h/", navigator=nav)
        self.assertEqual(result.verdict, INCONCLUSIVE)
        self.assertTrue(any("NO_BROWSER" in r for r in result.reasons))

    def test_navigation_crash_is_inconclusive(self) -> None:
        def nav(url: str, marker: str, timeout_ms: int) -> BrowserObservation:
            raise RuntimeError("Target page closed")

        result = verify_xss_browser("http://h/", navigator=nav)
        self.assertEqual(result.verdict, INCONCLUSIVE)
        self.assertTrue(any("BROWSER_ERROR" in r for r in result.reasons))


class _Echo(http.server.BaseHTTPRequestHandler):
    """Two endpoints: one echoes raw, one entity-encodes."""

    def log_message(self, *args) -> None:  # noqa: ANN002
        return

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        qs = parse_qs(parsed.query)
        raw = (qs.get("msg") or qs.get("q") or [""])[0]
        if parsed.path == "/echo":
            body = f"<html><body>You said: {raw}</body></html>"
        else:
            escaped = raw.replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
            body = f"<html><body>Results for: <div>{escaped}</div></body></html>"
        payload = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class LiveChromiumTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            import playwright.sync_api  # noqa: F401
        except ImportError:  # pragma: no cover - environment without the extra
            raise unittest.SkipTest("playwright not installed")
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_real_execution_on_raw_echo(self) -> None:
        result, payload = verify_xss(f"http://127.0.0.1:{self.port}/echo?msg=", timeout_ms=3000)
        self.assertEqual(result.verdict, PASS, result.reasons)
        self.assertIn("onerror", payload)

    def test_no_execution_on_encoded_echo(self) -> None:
        result, _ = verify_xss(f"http://127.0.0.1:{self.port}/search?q=", timeout_ms=3000)
        self.assertEqual(result.verdict, FAIL, result.reasons)
        self.assertTrue(any("NOT_EXECUTED" in r for r in result.reasons))


if __name__ == "__main__":
    unittest.main()
