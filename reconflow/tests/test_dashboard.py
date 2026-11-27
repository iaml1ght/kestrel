"""Unified dashboard: auth, CSV import/approve, morning filter, hive actions."""
from __future__ import annotations

import http.client
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from reconflow.core import load_config
from reconflow.dashboard import serve_dashboard

CSV = """identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,max_severity
*.lab.example,WILDCARD,"No scanners above 3 rps",true,true,critical
api.lab.example,URL,"API",true,true,high
"""


class _FakeHive(BaseHTTPRequestHandler):
    def _json(self, status: int, payload) -> None:
        raw = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/api/overview":
            self._json(200, {"counts": {"tasks": 2}, "tokens_today": 10, "daily_budget": 100})
        elif self.path.startswith("/api/tasks"):
            self._json(200, [{"id": "t1", "title": "Triage", "status": "running"}])
        elif self.path == "/api/approvals":
            self._json(200, [{"id": "a1", "title": "Deploy", "prompt": "run it", "status": "pending"}])
        elif self.path == "/api/routines":
            self._json(200, [])
        else:
            self._json(404, {})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = json.loads(self.rfile.read(length) or b"{}")
        if self.path == "/api/tasks":
            self._json(200, {"id": "task-1", "prompt": body.get("prompt"), "bot": body.get("bot")})
        elif self.path.startswith("/api/approvals/"):
            self._json(200, {"id": self.path.rsplit("/", 1)[-1], "ok": body.get("ok"), "status": "approved" if body.get("ok") else "rejected"})
        else:
            self._json(404, {})

    def log_message(self, *args: object) -> None:
        return


class DashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hive = ThreadingHTTPServer(("127.0.0.1", 0), _FakeHive)
        threading.Thread(target=cls.hive.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.hive.shutdown()
        cls.hive.server_close()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.dashboard = serve_dashboard(
            port=0,
            sessions_root=self.root,
            token="secret-token",
            hive_url=f"http://127.0.0.1:{self.hive.server_address[1]}",
        )
        self.port = self.dashboard.server_address[1]
        threading.Thread(target=self.dashboard.serve_forever, daemon=True).start()

    def tearDown(self):
        self.dashboard.shutdown()
        self.dashboard.server_close()
        self.tmp.cleanup()

    def request(self, method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        raw = response.read().decode("utf-8", errors="replace")
        result = (response.status, dict(response.getheaders()), raw)
        conn.close()
        return result

    def login(self):
        body = b"token=secret-token"
        status, headers, _ = self.request("POST", "/login", body, {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 303)
        cookie = headers["Set-Cookie"].split(";")[0]
        return cookie

    def authed(self, method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None):
        hdrs = {"Cookie": self.login(), "X-Requested-With": "reconflow-dashboard"}
        hdrs.update(headers or {})
        return self.request(method, path, body, hdrs)

    def test_auth_required_and_login(self):
        status, _, text = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("LOCKED", text)
        status, _, _ = self.request("GET", "/api/sessions")
        self.assertEqual(status, 401)
        status, _, _ = self.request("POST", "/login", b"token=wrong", {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 403)
        cookie = self.login()
        self.assertIn("HttpOnly", self.request("POST", "/login", b"token=secret-token", {"Content-Type": "application/x-www-form-urlencoded"})[1]["Set-Cookie"])
        status, headers, text = self.request("GET", "/", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertIn("UNIFIED CONSOLE", text)
        self.assertNotIn("innerHTML", text)
        self.assertIn("Content-Security-Policy", headers)
        self.assertNotIn("cdn.", text)
        cookie_header = self.request("POST", "/login", b"token=secret-token", {"Content-Type": "application/x-www-form-urlencoded"})[1]["Set-Cookie"]
        self.assertIn("HttpOnly", cookie_header)
        self.assertIn("SameSite=Strict", cookie_header)

    def test_csrf_origin_and_path_jail(self):
        cookie = self.login()
        status, _, _ = self.request("POST", "/api/hive/prompt", b"{}", {"Cookie": cookie, "Content-Type": "application/json"})
        self.assertEqual(status, 403)
        status, _, _ = self.request("POST", "/api/hive/prompt", b"{}", {
            "Cookie": cookie, "Content-Type": "application/json", "X-Requested-With": "reconflow-dashboard", "Origin": "http://evil.test"
        })
        self.assertEqual(status, 403)
        status, _, _ = self.authed("GET", "/api/sessions/..%2Fetc/morning")
        self.assertEqual(status, 400)

    def test_upload_approve_and_list(self):
        payload = json.dumps({"name": "lab", "program": "Lab Program", "csv": CSV}).encode()
        status, _, text = self.authed("POST", "/api/sessions/upload", payload, {"Content-Type": "application/json"})
        self.assertEqual(status, 201, text)
        summary = json.loads(text)["session"]
        self.assertTrue(Path(summary["scope_path"]).is_file())
        cfg = load_config(Path(summary["scope_path"]))
        self.assertFalse(cfg.scope.authorized)
        status, _, text = self.authed("POST", "/api/sessions/lab/approve", b"{}", {"Content-Type": "application/json"})
        self.assertEqual(status, 200, text)
        self.assertTrue(load_config(self.root / "lab" / "scope.toml").scope.authorized)
        status, _, text = self.authed("GET", "/api/sessions")
        rows = json.loads(text)["sessions"]
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["authorized"])
        self.assertEqual(rows[0]["program"], "Lab Program")

    def test_morning_filter_and_hive_actions(self):
        self.authed("POST", "/api/sessions/upload", json.dumps({"name": "lab", "program": "Lab", "csv": CSV}).encode(), {"Content-Type": "application/json"})
        status, _, text = self.authed("GET", "/api/sessions/lab/morning?severity=CRITICAL")
        self.assertEqual(status, 200, text)
        digest = json.loads(text)["digest"]
        self.assertEqual(digest["filter"], "CRITICAL")
        self.assertIsInstance(digest["confirmed"], list)
        status, _, text = self.authed("POST", "/api/hive/prompt", json.dumps({"prompt": "triage", "bot": "judge"}).encode(), {"Content-Type": "application/json"})
        self.assertEqual(status, 200, text)
        self.assertEqual(json.loads(text)["task"]["bot"], "judge")
        status, _, text = self.authed("GET", "/api/hive/approvals")
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(text)["approvals"]), 1)
        status, _, text = self.authed("POST", "/api/hive/approvals/a1", json.dumps({"ok": "false", "note": "go"}).encode(), {"Content-Type": "application/json"})
        self.assertEqual(status, 400, text)
        status, _, text = self.authed("POST", "/api/hive/approvals/a1", json.dumps({"ok": True, "note": "go"}).encode(), {"Content-Type": "application/json"})
        self.assertEqual(status, 200, text)
        self.assertTrue(json.loads(text)["approval"]["ok"])

    def test_host_and_health_do_not_leak_paths(self):
        with self.assertRaises(ValueError):
            serve_dashboard(host="0.0.0.0", port=0, sessions_root=self.root, token="x")
        status, _, text = self.request("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertNotIn(str(self.root), text)
        self.assertNotIn("sessions_root", text)

    def test_multipart_upload(self):
        boundary = "----reconflowtest"
        parts = []
        fields = {"name": "multi", "program": "Multi"}
        for key, value in fields.items():
            parts.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{key}\"\r\n\r\n{value}\r\n")
        parts.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"scope.csv\"\r\nContent-Type: text/csv\r\n\r\n{CSV}\r\n")
        parts.append(f"--{boundary}--\r\n")
        body = "".join(parts).encode()
        headers = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
        status, _, text = self.authed("POST", "/api/sessions/upload", body, headers)
        self.assertEqual(status, 201, text)
        self.assertTrue((self.root / "multi" / "scope.toml").is_file())


if __name__ == "__main__":
    unittest.main()
