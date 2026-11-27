"""CLI smoke tests for the P2-extension commands."""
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
"""

HAR = {
    "log": {
        "entries": [
            {
                "startedDateTime": "2025-01-02T03:04:05Z",
                "request": {"method": "GET", "url": "https://app.lab.test/api/orders/7", "headers": []},
                "response": {"status": 200, "headers": [], "content": {"text": "{\"id\":7}"}},
            }
        ]
    }
}


class P2CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.session = self.root / "session"
        self.session.mkdir()
        self.config = self.root / "scope.toml"
        self.config.write_text(CONFIG, encoding="utf-8")
        (self.session / "priority-ranking.json").write_text(
            json.dumps([{
                "url": "https://app.lab.test/api/orders/7",
                "method": "GET",
                "status": 200,
                "score": 40,
            }]),
            encoding="utf-8",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_totp_vector(self):
        code, out, err = self.run_cli("totp", "--secret", "JBSWY3DPEHPK3PXP", "--at", "1700000000")
        self.assertEqual(code, 0, err)
        self.assertEqual(out.split()[0], "324550")
        self.assertIn("s remaining", out)

    def test_totp_otpauth_json_redacts_secret(self):
        uri = (
            "otpauth://totp/Acme:alice%40lab.test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
            "&digits=8&period=30&algorithm=SHA1"
        )
        code, out, err = self.run_cli("totp", "--otpauth", uri, "--at", "59", "--json")
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["code"], "94287082")
        self.assertEqual(payload["secret"], "[REDACTED]")
        self.assertEqual(payload["account"], "alice@lab.test")

    def test_report_cvss(self):
        code, out, err = self.run_cli(
            "report", "cvss", "--json", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        )
        self.assertEqual(code, 0, err)
        row = json.loads(out)[0]
        self.assertEqual(row["base_score"], 9.8)
        self.assertEqual(row["base_severity"], "Critical")

    def test_intercept_import_har(self):
        capture = self.root / "capture.har"
        capture.write_text(json.dumps(HAR), encoding="utf-8")
        code, out, err = self.run_cli(
            "intercept", "import", "--session", str(self.session), "--input", str(capture), "--json"
        )
        self.assertEqual(code, 0, err)
        summary = json.loads(out)
        self.assertEqual(summary["written"], 1)
        self.assertTrue((self.session / "exchanges.jsonl").is_file())

    def test_hunt_plan_and_import_recon(self):
        ffuf = self.root / "ffuf.json"
        ffuf.write_text(json.dumps({"results": [
            {"url": "https://app.lab.test/admin/session/export", "status": 200},
        ]}), encoding="utf-8")
        code, out, err = self.run_cli(
            "import-recon", "--session", str(self.session), "--config", str(self.config),
            "--ffuf", str(ffuf), "--json",
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["kept"], 1)
        code, out, err = self.run_cli(
            "hunt-plan", "--session", str(self.session), "--config", str(self.config),
            "--no-write", "--json",
        )
        self.assertEqual(code, 0, err)
        plan = json.loads(out)
        self.assertTrue(plan["hypotheses"])
        self.assertEqual(plan["out_of_scope_dropped"], 0)


if __name__ == "__main__":
    unittest.main()
