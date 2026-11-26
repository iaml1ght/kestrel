"""Tests for Morning Report digest engine and deterministic severity classification."""
from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from reconflow.digest import build_morning_digest, classify_severity, render_morning_markdown


def _write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


class DigestTest(unittest.TestCase):
    def test_severity_rubric(self):
        sev, _ = classify_severity({"title": "Unauthenticated SQL injection on /api/login"})
        self.assertEqual(sev, "CRITICAL")
        sev, _ = classify_severity({
            "title": "BOLA on /api/orders/{id}",
            "impact": {"data": "customer phone and email", "who": "any user"},
        })
        self.assertEqual(sev, "HIGH")
        sev, _ = classify_severity({"title": "Reflected XSS on /echo"})
        self.assertEqual(sev, "MEDIUM")
        sev, _ = classify_severity({"title": "Open redirect on /redirect"})
        self.assertEqual(sev, "LOW")

    def test_morning_digest_buckets_and_tamper_demotion(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "demo"
            root.mkdir()
            body = '{"user":"alice","email":"alice@demo.test","ssn":"123-45-6789"}'
            sha = hashlib.sha256(body.encode()).hexdigest()

            # Write exchange log with 200, 429, 451
            exchanges = [
                {"id": "ex-1", "host": "app.demo.test", "status": 200, "response_body": body, "response_sha256": sha},
                {"id": "ex-2", "host": "app.demo.test", "status": 429, "response_body": "rate limited"},
                {"id": "ex-3", "host": "other.test", "status": 451, "response_body": "out of scope"},
            ]
            (root / "exchanges.jsonl").write_text(
                "\n".join(json.dumps(e) for e in exchanges) + "\n", encoding="utf-8"
            )

            # 1) Valid CONFIRMED packet
            _write_json(root / "packets" / "bola-valid.json", {
                "kind": "kestrel.finding/1",
                "id": "bola-valid",
                "title": "BOLA cross-account PII read",
                "verdict": "CONFIRMED",
                "asset": {"component": "/api/account/{id}"},
                "impact": {"data": "email and ssn", "who": "any authenticated user"},
                "evidence": {
                    "requests": [{
                        "role": "attacker",
                        "http_exchange_id": "ex-1",
                        "response_excerpt": "alice@demo.test",
                        "response_sha256": sha,
                    }]
                },
            })

            # 2) Tampered CONFIRMED packet (must be demoted to suspect!)
            _write_json(root / "packets" / "bola-tampered.json", {
                "kind": "kestrel.finding/1",
                "id": "bola-tampered",
                "title": "Claimed SQLi RCE",
                "verdict": "CONFIRMED",
                "asset": {"component": "/api/search"},
                "evidence": {
                    "requests": [{
                        "role": "attacker",
                        "http_exchange_id": "ex-1",
                        "response_excerpt": "FABRICATED_STRING_NOT_IN_BODY",
                    }]
                },
            })

            # 3) Killed / Refuted packets
            _write_json(root / "packets" / "xss-killed.json", {
                "kind": "kestrel.finding/1",
                "id": "xss-killed",
                "title": "Reflected XSS encoded",
                "verdict": "REFUTED",
                "kill_reason": "HTML entity encoded",
                "asset": {"component": "/search"},
            })

            # Coverage ledger with NOT_TESTED, BLOCKED, KILLED
            _write_json(root / "coverage.json", {
                "kind": "kestrel.ledger/1",
                "entries": [
                    {"surface": "POST /api/transfer", "status": "NOT_TESTED", "reason": "needs 2-account test"},
                    {"surface": "POST /api/admin", "status": "BLOCKED", "reason": "WAF 403 / needs admin role"},
                    {"surface": "GET /api/public", "status": "CLEAN", "reason": "public config only"},
                ],
            })

            digest = build_morning_digest(root)
            ov = digest["overview"]
            self.assertEqual(ov["exchanges_logged"], 3)
            self.assertEqual(ov["blocked_signals"]["http_429"], 1)
            self.assertEqual(ov["blocked_signals"]["http_451_oos"], 1)
            self.assertEqual(ov["confirmed_total"], 1)
            self.assertEqual(ov["confirmed_by_severity"]["HIGH"], 1)
            self.assertEqual(ov["suspect_total"], 1)
            self.assertTrue(digest["suspect"][0].get("demoted_from_confirmed"))
            self.assertEqual(ov["hypotheses_total"], 1)
            self.assertEqual(ov["blocked_total"], 1)
            self.assertEqual(ov["killed_total"], 2)

            md = render_morning_markdown(digest)
            self.assertIn("BOLA cross-account PII read", md)
            self.assertIn("[DEMOTED: gate failed]", md)
            self.assertIn("POST /api/admin", md)
            self.assertIn("POST /api/transfer", md)


if __name__ == "__main__":
    unittest.main()
