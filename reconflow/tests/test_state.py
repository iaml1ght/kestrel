"""Engagement state and diffing tests."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from reconflow.models import Asset
from reconflow.state import State


class StateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = State(Path(self.tmp.name) / "state.db")
        self.addCleanup(self.state.close)

    def test_new_then_same_then_changed(self):
        run1 = self.state.start_run("p", "hash")
        asset = Asset(host="a.example.com", status=200, title="Home", tech=["nginx"])
        self.assertEqual(self.state.upsert_asset(run1, "t1", asset), "new")

        run2 = self.state.start_run("p", "hash")
        again = Asset(host="a.example.com", status=200, title="Home", tech=["nginx"])
        self.assertEqual(self.state.upsert_asset(run2, "t2", again), "same")

        run3 = self.state.start_run("p", "hash")
        changed = Asset(host="a.example.com", status=200, title="Admin", tech=["nginx"])
        self.assertEqual(self.state.upsert_asset(run3, "t3", changed), "changed")

    def test_url_dedupe(self):
        run1 = self.state.start_run("p", "hash")
        url = "https://a.example.com/x"
        self.assertTrue(self.state.upsert_url(run1, url, "a.example.com", "katana"))
        self.assertFalse(self.state.upsert_url(run1, url, "a.example.com", "katana"))

    def test_previous_run_respects_scope_hash(self):
        run1 = self.state.start_run("p", "hash-a")
        run2 = self.state.start_run("p", "hash-b")
        self.assertIsNone(self.state.previous_run(run2, "hash-b"))
        run3 = self.state.start_run("p", "hash-a")
        self.assertEqual(self.state.previous_run(run3, "hash-a"), run1)

    def test_known_hosts(self):
        run1 = self.state.start_run("p", "hash")
        self.state.upsert_asset(run1, "t1", Asset(host="a.example.com", status=200))
        self.state.upsert_asset(run1, "t1", Asset(host="b.example.com", status=200))
        self.assertEqual(self.state.known_hosts(), {"a.example.com", "b.example.com"})
