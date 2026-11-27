"""SARIF 2.1.0 export: rules, levels, fingerprints, and fail-closed skips."""
from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from reconflow.sarif import (
    build_sarif,
    export_session_sarif,
    validate_sarif,
)


def packet(**overrides):
    base = {
        "schema": "kestrel.finding/1",
        "id": "F-001",
        "verdict": "CONFIRMED",
        "asset": {"target": "app.example", "component": "/api/users/42"},
        "impact": {
            "cwe": "CWE-639",
            "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        },
        "evidence": {"requests": [{"http_exchange_id": "ex-1"}]},
        "scope": {"program": "demo"},
    }
    base.update(overrides)
    return base


class BuildTests(unittest.TestCase):
    def test_confirmed_packet_maps_to_error(self):
        result = build_sarif([packet()])
        self.assertEqual(result.exported, 1)
        self.assertEqual(result.skipped, 0)
        doc = result.doc
        self.assertEqual(doc["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", doc["$schema"])
        run = doc["runs"][0]
        self.assertEqual(run["results"][0]["level"], "error")
        self.assertEqual(run["results"][0]["ruleId"], "kestrel/cwe-639")
        self.assertEqual(run["tool"]["driver"]["rules"][0]["id"], "kestrel/cwe-639")
        self.assertEqual(validate_sarif(doc), [])

    def test_refuted_is_skipped_by_default(self):
        result = build_sarif([packet(id="F-1"), packet(id="F-2", verdict="REFUTED")])
        self.assertEqual(result.exported, 1)
        self.assertEqual(result.skipped, 1)
        included = build_sarif([packet(id="F-2", verdict="REFUTED")], include_refuted=True)
        self.assertEqual(included.exported, 1)
        self.assertEqual(included.doc["runs"][0]["results"][0]["level"], "none")

    def test_invalid_packet_becomes_notification(self):
        result = build_sarif(["not-a-packet", packet()])
        self.assertEqual(result.exported, 1)
        self.assertEqual(result.skipped, 1)
        self.assertEqual(result.notifications[0]["level"], "error")
        self.assertEqual(validate_sarif(result.doc), [])

    def test_fingerprint_is_stable_and_ids_differ(self):
        first = build_sarif([packet()])
        second = build_sarif([packet()])
        fp1 = first.doc["runs"][0]["results"][0]["partialFingerprints"]["kestrelFindingV1"]
        fp2 = second.doc["runs"][0]["results"][0]["partialFingerprints"]["kestrelFindingV1"]
        self.assertEqual(fp1, fp2)
        other = build_sarif([packet(id="F-002")])
        fp3 = other.doc["runs"][0]["results"][0]["partialFingerprints"]["kestrelFindingV1"]
        self.assertNotEqual(fp1, fp3)

    def test_rule_index_matches_rules(self):
        result = build_sarif([
            packet(id="F-1", impact={"cwe": "CWE-639", "cvss": ""}),
            packet(id="F-2", impact={"cwe": "CWE-79", "cvss": ""}),
        ])
        run = result.doc["runs"][0]
        ids = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
        for row in run["results"]:
            self.assertEqual(ids[row["ruleIndex"]], row["ruleId"])

    def test_cvss_controls_level_when_verdict_unknown(self):
        result = build_sarif([packet(verdict="SUSPECT")])
        self.assertEqual(result.doc["runs"][0]["results"][0]["level"], "warning")

    def test_verify_rejects_unknown_exchange(self):
        result = build_sarif([packet()], verify=True, exchanges={})
        self.assertEqual(result.exported, 0)
        self.assertEqual(result.skipped, 1)
        self.assertIn("failed evidence verification", result.notifications[0]["message"]["text"])

    def test_verify_accepts_matching_exchange(self):
        body = '{"id":42}'
        exchanges = {
            "ex-1": {
                "id": "ex-1",
                "response_body": body,
                "response_sha256": hashlib.sha256(body.encode()).hexdigest(),
            }
        }
        result = build_sarif([packet()], verify=True, exchanges=exchanges)
        self.assertEqual(result.exported, 1)


class SessionExportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_export_session_writes_file(self):
        (self.root / "packets").mkdir()
        (self.root / "packets" / "a.json").write_text(json.dumps(packet()), encoding="utf-8")
        (self.root / "scope.toml").write_text(
            '[program]\nname = "demo"\nauthorized = true\nauthorized_by = "test"\n[scope]\ninclude = ["app.example"]\n',
            encoding="utf-8",
        )
        out = self.root / "sarif.json"
        result = export_session_sarif(self.root, out)
        self.assertEqual(result.exported, 1)
        self.assertTrue(out.is_file())
        doc = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(doc["runs"][0]["results"][0]["properties"]["program"], "demo")

    def test_empty_session_is_valid(self):
        result = export_session_sarif(self.root)
        self.assertEqual(result.exported, 0)
        self.assertEqual(validate_sarif(result.doc), [])


if __name__ == "__main__":
    unittest.main()
