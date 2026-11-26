"""Step 4 acceptance: recon-to-kestrel bridge, exchange-evidence validator, CLI wiring."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from reconflow.bridge import recon_to_kestrel, verify_exchange_evidence
from reconflow.cli import main


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.write_text(
        "".join(json.dumps(row) + "\n" for row in rows),
        encoding="utf-8",
    )


def sample_report(path: Path) -> None:
    write_jsonl(path, [
        {"url": "https://a.example/", "status": 200, "template": "tech-detect", "source": "nuclei"},
        {"url": "https://a.example/api/v1/invoice?id=7", "status": 200, "template": "exposure", "source": "nuclei"},
        {"url": "https://a.example/graphql", "status": 400, "template": "misconfig", "source": "nuclei"},
        {"url": "https://a.example/api/v1/user", "status": 401, "template": "auth-differential", "source": "chain"},
    ])


def good_packet(exchange_id: str, body: str) -> dict:
    excerpt = body[:12]
    return {
        "schema": "kestrel.finding/1",
        "evidence": {
            "requests": [
                {
                    "http_exchange_id": exchange_id,
                    "url": "https://a.example/api/v1/invoice?id=7",
                    "status": 200,
                    "response_excerpt": excerpt,
                }
            ]
        },
    }


class ReconToKestrelTest(unittest.TestCase):
    def test_seeds_coverage_and_ranking(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            report = root / "report-1.jsonl"
            sample_report(report)
            result = recon_to_kestrel(report, out_dir=root, target="a.example")
            coverage = json.loads((root / "coverage.json").read_text())
            ranking = json.loads((root / "priority-ranking.json").read_text())
        self.assertEqual(result["count"], 4)
        self.assertEqual(coverage["target"], "a.example")
        self.assertTrue(all(e["status"] == "NOT_TESTED" for e in coverage["entries"]))
        scores = [row["score"] for row in ranking]
        self.assertEqual(scores, sorted(scores, reverse=True), "ranking must be highest score first")
        self.assertGreater(ranking[0]["score"], ranking[-1]["score"])
        self.assertTrue(all(row["skill"] for row in ranking))

    def test_auth_differential_scores_highest(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            report = root / "report-2.jsonl"
            sample_report(report)
            result = recon_to_kestrel(report, out_dir=root)
        top = result["ranked"][0]
        self.assertIn("/api/v1/user", top["url"])
        self.assertTrue(top["has_auth_diff"])

    def test_proxy_history_merges_and_keeps_exchange_ids(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            report = root / "report-3.jsonl"
            exchanges = root / "exchanges.jsonl"
            sample_report(report)
            write_jsonl(exchanges, [
                {"id": "ex-abc123", "method": "GET", "url": "https://a.example/api/v1/room/9", "status": 200},
            ])
            result = recon_to_kestrel(report, exchange_log=exchanges, out_dir=root)
        urls = [row["url"] for row in result["ranked"]]
        self.assertIn("https://a.example/api/v1/room/9", urls)
        row = next(r for r in result["ranked"] if r["url"].endswith("/room/9"))
        self.assertEqual(row["http_exchange_id"], "ex-abc123")


class ExchangeEvidenceTest(unittest.TestCase):
    def setUp(self) -> None:
        self.body = '{"invoice":7,"room":"A-17","owner":"u1"}'
        self.log = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False)
        self.log.write(json.dumps({
            "id": "ex-abc123",
            "method": "GET",
            "url": "https://a.example/api/v1/invoice?id=7",
            "status": 200,
            "response_body": self.body,
        }) + "\n")
        self.log.close()
        self.exchanges = Path(self.log.name)

    def tearDown(self) -> None:
        self.exchanges.unlink(missing_ok=True)

    def test_pass_on_matching_evidence(self) -> None:
        ok, problems = verify_exchange_evidence(good_packet("ex-abc123", self.body), exchange_log=self.exchanges)
        self.assertTrue(ok, problems)

    def test_tampering_one_character_in_excerpt_fails(self) -> None:
        packet = good_packet("ex-abc123", self.body)
        packet["evidence"]["requests"][0]["response_excerpt"] = '{"invoice":8'
        ok, problems = verify_exchange_evidence(packet, exchange_log=self.exchanges)
        self.assertFalse(ok)
        self.assertTrue(any("EXCERPT_MISMATCH" in p for p in problems), problems)

    def test_unknown_exchange_id_fails_immediately(self) -> None:
        ok, problems = verify_exchange_evidence(good_packet("ex-nope", self.body), exchange_log=self.exchanges)
        self.assertFalse(ok)
        self.assertTrue(any("UNKNOWN_EXCHANGE_ID" in p for p in problems), problems)

    def test_missing_exchange_id_fails(self) -> None:
        packet = good_packet("ex-abc123", self.body)
        del packet["evidence"]["requests"][0]["http_exchange_id"]
        ok, problems = verify_exchange_evidence(packet, exchange_log=self.exchanges)
        self.assertFalse(ok)
        self.assertTrue(any("MISSING_EXCHANGE_ID" in p for p in problems), problems)

    def test_sha256_mismatch_fails(self) -> None:
        packet = good_packet("ex-abc123", self.body)
        packet["evidence"]["requests"][0]["response_sha256"] = "0" * 64
        ok, problems = verify_exchange_evidence(packet, exchange_log=self.exchanges)
        self.assertFalse(ok)
        self.assertTrue(any("SHA256_MISMATCH" in p for p in problems), problems)

    def test_empty_evidence_fails(self) -> None:
        ok, problems = verify_exchange_evidence({"evidence": {"requests": []}}, exchange_log=self.exchanges)
        self.assertFalse(ok)
        self.assertTrue(any("NO_REQUEST_EVIDENCE" in p for p in problems))


class CliWiringTest(unittest.TestCase):
    def test_recon_to_kestrel_command_writes_files(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            report = root / "report-9.jsonl"
            sample_report(report)
            code = main(["recon-to-kestrel", "--report", str(report), "--out", str(root), "--target", "a.example"])
            self.assertEqual(code, 0)
            self.assertTrue((root / "coverage.json").is_file())
            self.assertTrue((root / "priority-ranking.json").is_file())

    def test_verify_packet_command_fails_on_tampered_excerpt(self) -> None:
        body = '{"invoice":7}'
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            exchanges = root / "exchanges.jsonl"
            write_jsonl(exchanges, [{"id": "ex-1", "url": "https://a.example/api/v1/invoice?id=7",
                                     "status": 200, "response_body": body}])
            packet = root / "packet.json"
            packet.write_text(json.dumps(good_packet("ex-1", body)), encoding="utf-8")
            self.assertEqual(main(["verify-packet", "--packet", str(packet), "--exchanges", str(exchanges)]), 0)
            tampered = good_packet("ex-1", body)
            tampered["evidence"]["requests"][0]["response_excerpt"] = '{"invoice":9'
            packet.write_text(json.dumps(tampered), encoding="utf-8")
            self.assertEqual(main(["verify-packet", "--packet", str(packet), "--exchanges", str(exchanges)]), 1)


if __name__ == "__main__":
    unittest.main()
