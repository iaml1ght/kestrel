"""CLI smoke tests for the phase 2/3/4 commands."""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from reconflow.cli import main

CONFIG = """[program]
name = "Lab"
authorized = true
authorized_by = "unit-test"

[scope]
include = ["*.lab.test"]
allow_private = true

[rate_limit]
requests_per_second = 5.0

[run]
timeout = 5.0
user_agent = "reconflow-test"
"""


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.config = self.root / "scope.toml"
        self.config.write_text(CONFIG, encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_accounts_vault_redacts_secrets(self):
        store = self.root / "accounts.json"
        code, out, err = self.run_cli("accounts", "add", "--store", str(store), "--slot", "primary", "--email", "a@lab.test", "--password", "s3cret")
        self.assertEqual(code, 0, err)
        code, out, err = self.run_cli("accounts", "list", "--store", str(store), "--json")
        self.assertEqual(code, 0, err)
        rows = json.loads(out)
        self.assertEqual(rows[0]["slot"], "primary")
        self.assertNotIn("s3cret", out)
        self.assertEqual(rows[0]["password"], "[REDACTED]")
        self.assertTrue(rows[0]["has_password"])

    def test_hitl_approve_and_list(self):
        from reconflow.authflow import HitlQueue

        queue = HitlQueue(self.root / "hitl.json")
        row = queue.add(kind="captcha", slot="primary", stage="register", url="https://app.lab.test/register")
        code, out, err = self.run_cli("hitl", "approve", "--queue", str(queue.path), "--id", row.id, "--answer", "42")
        self.assertEqual(code, 0, err)
        self.assertIn("approved", out)
        code, out, err = self.run_cli("hitl", "list", "--queue", str(queue.path), "--status", "approved", "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)[0]["answer"], "42")

    def test_confirm_fail_closed(self):
        arms = {
            "owner": {"status": 200, "body": "owned-marker"},
            "attacker": {"status": 200, "body": "owned-marker"},
            "control": {"status": 401, "body": "denied"},
        }
        path = self.root / "arms.json"
        path.write_text(json.dumps({"confirmer": "authz_matrix", "arms": arms, "kwargs": {}}), encoding="utf-8")
        code, out, err = self.run_cli("confirm", "--input", str(path))
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["verdict"], "PASS")

    def test_confirm_write_bola_marker_and_control(self):
        marker = "kestrel-write-proof-7f31"
        arms = {
            "owner_before": {"method": "GET", "status": 200, "body": '{"name":"original"}'},
            "attacker_write": {"method": "PATCH", "status": 204, "body": ""},
            "owner_after": {"method": "GET", "status": 200, "body": f'{{"name":"{marker}"}}'},
            "control_write": {"method": "PATCH", "status": 401, "body": '{"error":"unauthorized"}'},
        }
        path = self.root / "write-arms.json"
        path.write_text(
            json.dumps({"confirmer": "write_bola", "arms": arms, "kwargs": {"marker": marker}}),
            encoding="utf-8",
        )
        code, out, err = self.run_cli("confirm", "--input", str(path))
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["verdict"], "PASS")
        self.assertEqual(payload["claims"], ["cross-account write persisted on the resource"])

    def test_mailbox_offline_extracts_link(self):
        inbox = self.root / "mail"
        inbox.mkdir()
        (inbox / "one.eml").write_text(
            "From: noreply@lab.test\nTo: a@lab.test\nSubject: verify\nMessage-ID: <x@lab>\n\n"
            "Confirm: https://app.lab.test/verify?token=abcdef\n",
            encoding="utf-8",
        )
        code, out, err = self.run_cli("mailbox", "--file-dir", str(inbox), "--expected-host", "app.lab.test", "--timeout", "0.2", "--json")
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["kind"], "link")
        self.assertIn("token=abcdef", payload["value"])

    def test_scoped_tool_builds_validated_ffuf(self):
        wordlist = self.root / "words.txt"
        wordlist.write_text("admin\n", encoding="utf-8")
        code, out, err = self.run_cli(
            "scoped-tool", "--config", str(self.config), "--out", str(self.root / "evidence"), "ffuf",
            "--url", "https://app.lab.test/FUZZ", "--wordlist", str(wordlist),
            "--proxy", "http://127.0.0.1:8081", "--output", "ffuf.json",
        )
        self.assertEqual(code, 0, err)
        command = json.loads(out)
        self.assertIn("-x", command["argv"])
        self.assertIn("http://127.0.0.1:8081", command["argv"])


if __name__ == "__main__":
    unittest.main()
