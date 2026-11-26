"""Tests for CSV scope importer and explicit approval helper."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from reconflow.core import ConfigError, load_config
from reconflow.scope_import import approve_scope_file, import_csv_to_session, parse_scope_csv

H1_CSV = """identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,max_severity
*.acme.example,WILDCARD,"No automated scanners above 3 rps; avoid /billing",true,true,critical
api.acme.example,URL,"Use X-Bug-Bounty header",true,true,high
status.acme.example,URL,"Status page",false,false,none
vdp.acme.example,URL,"VDP only",false,true,medium
com.acme.android,GOOGLE_PLAY_APP_ID,"Android app",true,true,high
203.0.113.10,IP_ADDRESS,"Edge node",true,true,medium
"""

BUGCROWD_CSV = """target,type,in_scope,notes
https://app.beta.example/v2/*,website,true,Do not delete production data
admin.beta.example,website,false,Out of scope admin
https://app.beta.example,website,true,Main portal
"""


class ScopeImportTest(unittest.TestCase):
    def test_hackerone_csv_parsing_and_warnings(self):
        parsed = parse_scope_csv(H1_CSV, program="acme")
        self.assertEqual(parsed.platform, "hackerone")
        self.assertIn("*.acme.example", parsed.include)
        self.assertIn("api.acme.example", parsed.include)
        self.assertIn("203.0.113.10", parsed.include)
        self.assertIn("status.acme.example", parsed.exclude)
        # eligible_for_bounty=false excluded by default
        self.assertIn("vdp.acme.example", parsed.exclude)
        self.assertNotIn("vdp.acme.example", parsed.include)
        # Mobile asset preserved in non_web
        self.assertEqual(len(parsed.non_web), 1)
        self.assertEqual(parsed.non_web[0]["identifier"], "com.acme.android")
        # Free-text instruction warnings captured
        joined_warnings = "\n".join(parsed.warnings)
        self.assertIn("automation_rule", joined_warnings)
        self.assertIn("sensitive_surface", joined_warnings)
        self.assertIn("identity_header", joined_warnings)

    def test_bugcrowd_csv_path_warning_and_exclude_wins(self):
        parsed = parse_scope_csv(BUGCROWD_CSV, program="beta")
        self.assertEqual(parsed.platform, "bugcrowd")
        self.assertEqual(parsed.include, ["app.beta.example"])
        self.assertEqual(parsed.exclude, ["admin.beta.example"])
        self.assertTrue(any("path-scoped" in w for w in parsed.warnings))

    def test_import_creates_fail_closed_session_and_approve_syncs(self):
        with tempfile.TemporaryDirectory() as tmp:
            session_dir = Path(tmp) / "acme"
            summary = import_csv_to_session(
                H1_CSV,
                program="acme",
                out_dir=session_dir,
                is_raw_csv=True,
                requests_per_second=2.5,
            )
            self.assertFalse(summary["authorized"])
            scope_path = Path(summary["scope_path"])
            self.assertTrue(scope_path.is_file())
            self.assertTrue((session_dir / "packets").is_dir())
            self.assertTrue((session_dir / "import-summary.json").is_file())

            cfg = load_config(scope_path)
            self.assertFalse(cfg.scope.authorized)
            self.assertTrue(cfg.scope.allows_host("api.acme.example"))
            self.assertTrue(cfg.scope.allows_host("sub.acme.example"))
            self.assertFalse(cfg.scope.allows_host("status.acme.example"))

            # Approve requires non-empty authorized_by
            with self.assertRaises(ConfigError):
                approve_scope_file(scope_path, authorized_by="  ")

            approved = approve_scope_file(scope_path, authorized_by="https://hackerone.com/acme")
            self.assertTrue(approved["authorized"])
            self.assertEqual(set(approved["synced_files"].keys()), {"kestrel", "caido", "burp", "gatekeeper"})
            for synced_path in approved["synced_files"].values():
                self.assertTrue(Path(synced_path).is_file())

            cfg_after = load_config(scope_path)
            self.assertTrue(cfg_after.scope.authorized)


if __name__ == "__main__":
    unittest.main()
