"""Account vault + auth canary determinism."""
from __future__ import annotations

import json
import stat
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from reconflow.accounts import (
    ALIVE,
    AMBIGUOUS,
    DENIED,
    ERROR,
    EXPIRED,
    Account,
    AccountStore,
    AuthCanary,
    CanaryService,
)
from reconflow.core import Scope, parse_pattern
from reconflow.net import RateLimiter, Response


def _scope() -> Scope:
    return Scope(
        program="canary-test",
        authorized=True,
        include=(parse_pattern("127.0.0.1"),),
        allow_private=True,
    )


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "vault" / "accounts.json"
        self.store = AccountStore(self.path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_round_trip_and_0600(self):
        account = Account(slot="a", email="a@example.test", password="p@ss", token="secret-token")
        self.store.upsert(account)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.path.parent.stat().st_mode), 0o700)
        loaded = self.store.get("a")
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.password, "p@ss")
        self.assertEqual(loaded.token, "secret-token")

    def test_public_view_redacts(self):
        self.store.upsert(Account(slot="a", email="a@example.test", password="p@ss-SECRET", token="tok-SECRET-123"))
        row = self.store.list(public=True)[0]
        self.assertEqual(row["password"], "[REDACTED]")
        self.assertEqual(row["token"], "[REDACTED]")
        self.assertNotIn("p@ss-SECRET", json.dumps(row))
        self.assertNotIn("tok-SECRET-123", json.dumps(row))

    def test_invalid_slot_rejected(self):
        with self.assertRaises(ValueError):
            Account(slot="../evil", email="a@example.test")
        with self.assertRaises(ValueError):
            Account(slot="a", email="not-an-email")

    def test_auth_headers(self):
        account = Account(slot="a", email="a@example.test", token="abc", auth_header="X-Api-Key", auth_scheme="")
        self.assertEqual(account.auth_headers()["X-Api-Key"], "abc")
        bearer = Account(slot="b", email="b@example.test", token="abc")
        self.assertEqual(bearer.auth_headers()["Authorization"], "Bearer abc")


class ClassifyTests(unittest.TestCase):
    def setUp(self):
        self.canary = AuthCanary(_scope(), limiter=RateLimiter(100))
        self.account = Account(slot="a", email="a@example.test", token="t")

    def _resp(self, status: int, body: str = "", headers: dict | None = None) -> Response:
        return Response(url="http://127.0.0.1/me", status=status, headers=headers or {}, body=body.encode())

    def test_200_is_alive(self):
        self.assertEqual(self.canary.classify(self.account, self._resp(200, "{\"user\":1}")).verdict, ALIVE)

    def test_401_is_expired(self):
        self.assertEqual(self.canary.classify(self.account, self._resp(401, "no")).verdict, EXPIRED)

    def test_302_to_login_is_expired(self):
        resp = self._resp(302, headers={"location": "/auth/login?next=/me"})
        self.assertEqual(self.canary.classify(self.account, resp).verdict, EXPIRED)

    def test_302_elsewhere_is_ambiguous(self):
        resp = self._resp(302, headers={"location": "/onboarding"})
        self.assertEqual(self.canary.classify(self.account, resp).verdict, AMBIGUOUS)

    def test_403_is_denied(self):
        self.assertEqual(self.canary.classify(self.account, self._resp(403, "forbidden")).verdict, DENIED)

    def test_500_is_ambiguous(self):
        self.assertEqual(self.canary.classify(self.account, self._resp(500, "boom")).verdict, AMBIGUOUS)

    def test_transport_error(self):
        resp = Response(url="http://127.0.0.1/me", error="boom")
        self.assertEqual(self.canary.classify(self.account, resp).verdict, ERROR)

    def test_login_form_on_200_is_expired(self):
        body = "<html><title>Log in</title><form id=login><input name=password></form></html>"
        self.assertEqual(self.canary.classify(self.account, self._resp(200, body)).verdict, EXPIRED)

    def test_login_form_with_account_email_stays_alive(self):
        body = "<html><title>Account</title><form>a@example.test</form></html>"
        self.assertEqual(self.canary.classify(self.account, self._resp(200, body)).verdict, ALIVE)


class _CanaryHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        if self.path == "/alive":
            status, body = 200, b"{\"ok\":true}"
        elif self.path == "/expired":
            status, body = 401, b"expired"
        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/login?next=/me")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        elif self.path == "/denied":
            status, body = 403, b"mfa required"
        else:
            status, body = 500, b"boom"
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


class ServiceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _CanaryHandler)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.store = AccountStore(root / "accounts.json")
        self.store.upsert(Account(slot="a", email="a@example.test", token="tok-a"))
        self.store.upsert(Account(slot="b", email="b@example.test", token="tok-b"))
        self.urls = {
            "a": f"http://127.0.0.1:{self.port}/alive",
            "b": f"http://127.0.0.1:{self.port}/expired",
        }
        self.canary = AuthCanary(_scope(), limiter=RateLimiter(100))
        self.log = root / "canary-events.jsonl"

    def tearDown(self):
        self.tmp.cleanup()

    def test_run_once_updates_vault_and_log(self):
        service = CanaryService(self.store, self.canary, self.urls, event_log=self.log)
        results = {r.slot: r for r in service.run_once()}
        self.assertEqual(results["a"].verdict, ALIVE)
        self.assertEqual(results["b"].verdict, EXPIRED)
        self.assertEqual(self.store.get("a").status, "alive")
        self.assertEqual(self.store.get("b").status, "expired")
        events = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual(len(events), 2)
        self.assertNotIn("tok-a", self.log.read_text())
        self.assertNotIn("tok-b", self.log.read_text())

    def test_unknown_slot_is_error_without_crash(self):
        service = CanaryService(self.store, self.canary, self.urls)
        results = service.run_once(["missing"])
        self.assertEqual(results[0].verdict, ERROR)

    def test_watch_iterations(self):
        service = CanaryService(self.store, self.canary, self.urls, sleeper=lambda _s: None)
        results = service.watch(interval=5, iterations=2)
        self.assertEqual(len(results), 4)


if __name__ == "__main__":
    unittest.main()
