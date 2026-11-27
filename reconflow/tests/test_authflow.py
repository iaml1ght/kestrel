"""Auth flow: register, re-login, CAPTCHA HITL, mail verification."""
from __future__ import annotations

import json
import secrets
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from reconflow.accounts import AccountStore
from reconflow.authflow import AuthProfile, AuthRunner, AuthStep, HitlQueue
from reconflow.core import Scope, parse_pattern
from reconflow.mailbox import FileMailSource, MailPoller
from reconflow.net import RateLimiter

STATE: dict[str, object] = {}


class _App(BaseHTTPRequestHandler):
    def _body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0") or "0")
        return self.rfile.read(length) if length else b""

    def _send(self, status: int, body: str = "", headers: dict[str, str] | None = None) -> None:
        raw = body.encode()
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path == "/signup":
            self._send(200, "<form><input name=\"csrf_token\" value=\"csrf-123\"><input name=password></form>")
            return
        if path == "/me":
            auth = self.headers.get("Authorization", "")
            token = auth[7:] if auth.startswith("Bearer ") else ""
            users = STATE.setdefault("tokens", {})  # type: ignore[assignment]
            if isinstance(users, dict) and token in users:
                self._send(200, json.dumps({"email": users[token]}), {"Content-Type": "application/json"})
            else:
                self._send(401, "unauthorized")
            return
        if path == "/verify":
            token = parse_qs(urlsplit(self.path).query).get("token", [""])[0]
            verified = STATE.setdefault("verified", set())  # type: ignore[assignment]
            if isinstance(verified, set):
                verified.add(token)
            self._send(200, "verified")
            return
        self._send(404, "not found")

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        if path == "/signup":
            form = parse_qs(self._body().decode())
            if form.get("csrf_token", [""])[0] != "csrf-123":
                self._send(400, "bad csrf")
                return
            if form.get("g-recaptcha-response", [""])[0] != "good":
                self._send(403, "<div class=\"g-recaptcha\">solve me</div>")
                return
            users = STATE.setdefault("users", {})  # type: ignore[assignment]
            if isinstance(users, dict):
                users[form["email"][0]] = form["password"][0]
            self._send(200, "welcome", {"Set-Cookie": "session=abc123; Path=/; HttpOnly"})
            return
        if path == "/login":
            payload = json.loads(self._body() or b"{}")
            users = STATE.get("users", {})
            if not isinstance(users, dict) or users.get(payload.get("email")) != payload.get("password"):
                self._send(401, "bad credentials")
                return
            token = secrets.token_hex(8)
            tokens = STATE.setdefault("tokens", {})  # type: ignore[assignment]
            if isinstance(tokens, dict):
                tokens[token] = str(payload.get("email"))
            self._send(200, json.dumps({"token": token}), {"Content-Type": "application/json"})
            return
        if path == "/request-reset":
            form = parse_qs(self._body().decode())
            email = form.get("email", [""])[0]
            mail_dir = Path(str(STATE["mail_dir"]))
            raw = (
                f"From: Acme <noreply@acme.test>\r\nTo: {email}\r\nSubject: Verify\r\n"
                "Content-Type: text/plain\r\n\r\n"
                "http://127.0.0.1:" + str(STATE["port"]) + "/verify?token=mail-token\r\n"
            )
            (mail_dir / "verify.eml").write_text(raw)
            self._send(200, "sent")
            return
        if path == "/login-mail":
            payload = json.loads(self._body() or b"{}")
            verified = STATE.get("verified", set())
            if isinstance(verified, set) and "mail-token" in verified:
                token = "mail-login-token"
                tokens = STATE.setdefault("tokens", {})  # type: ignore[assignment]
                if isinstance(tokens, dict):
                    tokens[token] = str(payload.get("email"))
                self._send(200, json.dumps({"token": token}), {"Content-Type": "application/json"})
            else:
                self._send(403, "not verified")
            return
        self._send(404, "not found")

    def log_message(self, *args: object) -> None:
        return


def _scope() -> Scope:
    return Scope(program="auth-test", authorized=True, include=(parse_pattern("127.0.0.1"),), allow_private=True)


def _base_profile(base: str) -> AuthProfile:
    return AuthProfile(
        name="fake",
        register=(
            AuthStep(name="form", method="GET", url="/signup", extract={"csrf": "name=\"csrf_token\" value=\"([^\"]+)\""}),
            AuthStep(
                name="submit",
                method="POST",
                url="/signup",
                body={"email": "${email}", "password": "${password}", "name": "${name}", "csrf_token": "${csrf}", "g-recaptcha-response": "${captcha}"},
                expect=(200,),
                success="welcome",
            ),
        ),
        login=(
            AuthStep(
                name="login",
                method="POST",
                url="/login",
                body={"email": "${email}", "password": "${password}"},
                content_type="application/json",
                expect=(200,),
                extract={"token": "json:token"},
            ),
        ),
        probe=AuthStep(name="probe", method="GET", url="/me", expect=(200,), success="@"),
    )


class AuthFlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _App)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def setUp(self) -> None:
        STATE.clear()
        STATE["users"] = {}
        STATE["tokens"] = {}
        STATE["verified"] = set()
        STATE["port"] = self.port
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        STATE["mail_dir"] = str(self.root / "mail")
        (self.root / "mail").mkdir()
        self.store = AccountStore(self.root / "accounts.json")
        self.queue = HitlQueue(self.root / "hitl.json")
        self.runner = AuthRunner(
            _base_profile(self.base),
            _scope(),
            self.store,
            hitl=self.queue,
            limiter=RateLimiter(100),
            event_log=self.root / "auth-events.jsonl",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_register_login_probe(self) -> None:
        outcome = self.runner.register("alpha", self.base, captcha_answer="good")
        self.assertTrue(outcome.ok, outcome.reason)
        account = self.store.get("alpha")
        self.assertIsNotNone(account)
        self.assertTrue(account.token)
        self.assertEqual(account.status, "alive")
        self.assertEqual(account.cookies.get("session"), "abc123")
        self.assertEqual(account.last_verdict, "ALIVE")

    def test_captcha_opens_hitl_and_resume(self) -> None:
        outcome = self.runner.register("alpha", self.base)
        self.assertFalse(outcome.ok)
        self.assertTrue(outcome.captcha)
        self.assertTrue(outcome.hitl_id)
        pending = self.queue.list(status="pending")
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0].answer_field, "captcha")
        still = self.runner.resume(outcome.hitl_id, self.base)
        self.assertFalse(still.ok)
        resolved = self.queue.resolve(outcome.hitl_id, approved=True, answer="good")
        self.assertEqual(resolved.status, "approved")
        resumed = self.runner.resume(outcome.hitl_id, self.base)
        self.assertTrue(resumed.ok, resumed.reason)
        self.assertTrue(self.store.get("alpha").token)

    def test_relogin_rotates_token(self) -> None:
        self.assertTrue(self.runner.register("alpha", self.base, captcha_answer="good").ok)
        first = self.store.get("alpha").token
        tokens = STATE["tokens"]
        self.assertIsInstance(tokens, dict)
        tokens.clear()  # type: ignore[union-attr]
        outcome = self.runner.login("alpha", self.base)
        self.assertTrue(outcome.ok, outcome.reason)
        self.assertNotEqual(self.store.get("alpha").token, first)

    def test_mail_verification_link(self) -> None:
        source = FileMailSource(self.root / "mail")
        poller = MailPoller(source, poll_interval=0.01, timeout=2.0)
        profile = AuthProfile(
            name="mail",
            mail_hosts=("127.0.0.1",),
            register=(
                AuthStep(name="request", method="POST", url="/request-reset", body={"email": "${email}"}, expect=(200,), wait_mail=True),
                AuthStep(name="follow", method="GET", url="${verification}", use_link=True, expect=(200,), success="verified"),
            ),
            login=(
                AuthStep(name="login", method="POST", url="/login-mail", body={"email": "${email}"}, content_type="application/json", expect=(200,), extract={"token": "json:token"}),
            ),
            probe=AuthStep(name="probe", method="GET", url="/me", expect=(200,), success="@"),
        )
        runner = AuthRunner(profile, _scope(), self.store, limiter=RateLimiter(100), mail=poller)
        outcome = runner.register("mail-user", self.base)
        self.assertTrue(outcome.ok, outcome.reason)
        self.assertEqual(self.store.get("mail-user").token, "mail-login-token")

    def test_event_log_has_no_password(self) -> None:
        outcome = self.runner.register("alpha", self.base, captcha_answer="good")
        self.assertTrue(outcome.ok)
        text = (self.root / "auth-events.jsonl").read_text()
        self.assertNotIn(self.store.get("alpha").password, text)


class QueueTests(unittest.TestCase):
    def test_queue_roundtrip_and_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hitl.json"
            queue = HitlQueue(path)
            row = queue.add(kind="captcha", slot="a", stage="register", url="http://x/y", detail="recaptcha")
            self.assertEqual(len(queue.list(status="pending")), 1)
            queue.resolve(row.id, approved=False, note="nope")
            self.assertEqual(queue.get(row.id).status, "rejected")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_wait_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            queue = HitlQueue(Path(tmp) / "hitl.json")
            row = queue.add(kind="captcha", slot="a", stage="login", url="http://x/y")
            self.assertIsNotNone(queue.wait(row.id, timeout=0.01, poll_interval=0.01))


if __name__ == "__main__":
    unittest.main()
