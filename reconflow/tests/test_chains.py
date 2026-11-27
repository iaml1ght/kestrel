"""Chain planner: signals, deterministic ranking, and scope fallback."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from reconflow.chains import build_hunt_plan, extract_signals, render_hunt_markdown
from reconflow.core import Scope, parse_pattern


SURFACES = [
    {"url": "https://app.example/api/v1/orders/42", "method": "GET", "status": 200, "score": 45, "content_type": "application/json"},
    {"url": "https://app.example/oauth/authorize?client_id=x&redirect_uri=https://app.example/cb", "method": "GET", "status": 200, "score": 40},
    {"url": "https://app.example/fetch?url=https://cdn.example/x", "method": "GET", "status": 200, "score": 35},
    {"url": "https://app.example/static/app.js", "method": "GET", "status": 200, "score": 50},
]


class SignalTests(unittest.TestCase):
    def test_object_and_auth_signals(self):
        signals = extract_signals(SURFACES[0])
        self.assertEqual(signals["idor"]["object"], "42")

    def test_redirect_and_oauth_signals(self):
        signals = extract_signals(SURFACES[1])
        self.assertIn("oauth", signals)
        self.assertEqual(signals["redirect"]["param"], "redirect_uri")

    def test_static_assets_have_no_signal(self):
        self.assertEqual(extract_signals(SURFACES[3]), {})


class PlanTests(unittest.TestCase):
    def test_ranking_and_static_skip(self):
        plan = build_hunt_plan(SURFACES, top=10, generated_at="2025-01-01T00:00:00+00:00")
        self.assertEqual(plan["static_skipped"], 1)
        chains = [item["chain"] for item in plan["hypotheses"]]
        self.assertIn("idor-object", chains)
        self.assertIn("oauth-redirect", chains)
        ranks = [item["rank"] for item in plan["hypotheses"]]
        self.assertEqual(ranks, list(range(1, len(ranks) + 1)))
        scores = [item["score"] for item in plan["hypotheses"]]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertEqual(plan["target"], "app.example")

    def test_deterministic_for_same_input(self):
        first = build_hunt_plan(SURFACES, top=8, generated_at="fixed")
        second = build_hunt_plan(SURFACES, top=8, generated_at="fixed")
        self.assertEqual(first, second)
        self.assertIn("Hunt plan", render_hunt_markdown(first))

    def test_markdown_has_probe_and_kill(self):
        plan = build_hunt_plan(SURFACES, top=4, generated_at="fixed")
        text = render_hunt_markdown(plan)
        self.assertIn("Probe", text)
        self.assertIn("Kill if", text)
        self.assertIn("Evidence required", text)


class SessionPlanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "priority-ranking.json").write_text(json.dumps(SURFACES), encoding="utf-8")
        (self.root / "exchanges.jsonl").write_text(
            json.dumps({
                "url": SURFACES[1]["url"],
                "method": "GET",
                "response_headers": {"X-Cache": "HIT"},
                "response_body": "ok",
            }) + "\n",
            encoding="utf-8",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_plan_from_session_writes_artifacts(self):
        from reconflow.chains import plan_from_session

        plan = plan_from_session(self.root, generated_at="fixed")
        self.assertTrue((self.root / "hunt-plan.json").is_file())
        self.assertTrue((self.root / "hunt-plan.md").is_file())
        self.assertEqual(plan["generated_at"], "fixed")
        self.assertGreaterEqual(len(plan["hypotheses"]), 2)

    def test_exchange_only_surface_is_merged(self):
        from reconflow.chains import plan_from_session

        with (self.root / "exchanges.jsonl").open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({
                "url": "https://app.example/admin/session/export",
                "method": "GET",
                "status": 200,
                "response_headers": {"Set-Cookie": "session=abc; HttpOnly"},
            }) + "\n")
        plan = plan_from_session(self.root, generated_at="fixed")
        self.assertTrue(any(
            item["url"] == "https://app.example/admin/session/export"
            for item in plan["hypotheses"]
        ))

    def test_scope_drops_out_of_scope_surface(self):
        from reconflow.chains import plan_from_session

        scope = Scope(
            program="test",
            authorized=True,
            include=(parse_pattern("app.example"),),
        )
        ranking = json.loads((self.root / "priority-ranking.json").read_text(encoding="utf-8"))
        ranking.append({"url": "https://cdn.example/private", "method": "GET", "status": 200, "score": 90})
        (self.root / "priority-ranking.json").write_text(json.dumps(ranking), encoding="utf-8")
        plan = plan_from_session(self.root, config=type("Cfg", (), {"scope": scope})(), generated_at="fixed")
        self.assertEqual(plan["out_of_scope_dropped"], 1)
        self.assertTrue(all("cdn.example/private" not in item["url"] for item in plan["hypotheses"]))


if __name__ == "__main__":
    unittest.main()
