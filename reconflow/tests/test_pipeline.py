"""End-to-end pipeline tests with a mocked transport."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from reconflow.core import Config, ExternalConfig, RunConfig, Scope, parse_pattern
from reconflow.log import Logger
from reconflow.net import Response
from reconflow.pipeline import Pipeline

HTML = (
    b"<html><head><title>Admin Dashboard</title></head>"
    b"<body><script src=\"/app.js\"></script></body></html>"
)

JS = (
    b"var k=\'AKIAIOSFODNN7EXAMPLE\';"
    b"fetch(\'/api/v1/internal/users\');"
    b"fetch(\'/api/config\');"
    b"fetch(\'/api/rooms\');"
    b"var u=\'https://evil.example.org/steal\';"
    b"var j=\'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U\';"
)

LEAKED = "r001-8f6d8c38-97ce-402b-a675-c4d719758a76"

PAGES = {
    "https://a.example.com/": Response(
        url="https://a.example.com/",
        status=200,
        headers={"content-type": "text/html", "server": "nginx"},
        body=HTML,
    ),
    "https://a.example.com/robots.txt": Response(
        url="https://a.example.com/robots.txt",
        status=200,
        headers={"content-type": "text/plain"},
        body=b"User-agent: *\nDisallow: /internal\n",
    ),
    "https://a.example.com/sitemap.xml": Response(
        url="https://a.example.com/sitemap.xml",
        status=200,
        headers={"content-type": "application/xml"},
        body=b"<urlset><url><loc>https://a.example.com/api/v1/users</loc></url></urlset>",
    ),
    "https://a.example.com/app.js": Response(
        url="https://a.example.com/app.js",
        status=200,
        headers={"content-type": "application/javascript"},
        body=JS,
    ),
    "https://a.example.com/api/config": Response(
        url="https://a.example.com/api/config",
        status=200,
        headers={"content-type": "application/json"},
        body=('{"unicoHostKey": "' + LEAKED + '", "jaasAppId": "vpaas-magic-cookie-abc"}').encode(),
    ),
}


def fake_fetch(url, scope, **kwargs):
    headers = kwargs.get("headers") or {}
    if url.endswith("/api/rooms"):
        authorisation = str(headers.get("Authorization") or headers.get("X-Api-Key") or "")
        if authorisation.endswith(LEAKED):
            return Response(url=url, status=200, body=b'[{"id":"e04d991c"}]')
        return Response(url=url, status=401, body=b'{"error":"unauthorized"}')
    return PAGES.get(url, Response(url=url, status=404))


def fake_resolve(hosts, **kwargs):
    return {"a.example.com": ["93.184.216.34"]}


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _config(self):
        return Config(
            scope=Scope(
                program="unit",
                authorized=True,
                include=(parse_pattern("a.example.com"),),
            ),
            run=RunConfig(
                db=str(Path(self.tmp.name) / "state.db"),
                out=str(Path(self.tmp.name) / "out"),
                requests_per_second=1000.0,
                timeout=2.0,
            ),
            external=ExternalConfig(
                enabled=False,
                crtsh=False,
                subfinder=False,
                httpx=False,
                katana=False,
                nuclei=False,
            ),
        )

    def _run(self, config=None):
        config = config or self._config()
        with mock.patch("reconflow.pipeline.fetch", side_effect=fake_fetch), mock.patch(
            "reconflow.pipeline.resolve_many", side_effect=fake_resolve
        ):
            return Pipeline(config, Logger(quiet=True)).run()

    def test_full_run_populates_state_and_findings(self):
        result = self._run()
        hosts = [asset.host for asset in result.assets]
        self.assertIn("a.example.com", hosts)
        asset = next(item for item in result.assets if item.host == "a.example.com")
        self.assertEqual(asset.status, 200)
        self.assertEqual(asset.title, "Admin Dashboard")
        self.assertIn("nginx", asset.tech)
        self.assertTrue(asset.is_new)
        self.assertGreater(asset.score, 0)

    def test_secrets_are_detected(self):
        result = self._run()
        kinds = {kind for kind, _value, _host in result.secrets}
        self.assertIn("aws_access_key", kinds)
        self.assertIn("jwt", kinds)

    def test_named_credential_is_detected(self):
        result = self._run()
        kinds = {kind for kind, _value, _host in result.secrets}
        self.assertIn("cred:unicoHostKey", kinds)
        values = {value for _kind, value, _host in result.secrets}
        self.assertIn(LEAKED, values)

    def test_js_endpoints_are_extracted(self):
        result = self._run()
        self.assertIn("/api/v1/internal/users", result.js_paths)

    def test_js_paths_become_probe_targets(self):
        result = self._run()
        urls = {item.url for item in result.urls}
        self.assertIn("https://a.example.com/api/config", urls)
        self.assertIn("https://a.example.com/api/rooms", urls)

    def test_urls_include_crawl_targets(self):
        result = self._run()
        urls = {item.url for item in result.urls}
        self.assertIn("https://a.example.com/app.js", urls)
        self.assertIn("https://a.example.com/sitemap.xml", urls)

    def test_out_of_scope_urls_are_dropped(self):
        result = self._run()
        for item in result.urls:
            self.assertNotIn("evil.example.org", item.url)

    def test_auth_differential_is_recorded(self):
        result = self._run()
        self.assertTrue(result.auth_diffs)
        diff = result.auth_diffs[0]
        self.assertTrue(diff["url"].endswith("/api/rooms"))
        self.assertEqual(diff["baseline_status"], 401)
        self.assertEqual(diff["with_credential_status"], 200)
        self.assertEqual(diff["header"], "Authorization")
        self.assertEqual(diff["credential"], "unicoHostKey")
        self.assertNotIn(LEAKED, diff["credential_preview"])
        templates = [finding.template for finding in result.findings]
        self.assertIn("auth-differential", templates)

    def test_chain_budget_zero_disables_replay(self):
        config = self._config()
        config.chain.max_requests = 0
        result = self._run(config)
        self.assertEqual(result.auth_diffs, [])

    def test_chain_disabled_skips_replay(self):
        config = self._config()
        config.chain.enabled = False
        result = self._run(config)
        self.assertEqual(result.auth_diffs, [])
        self.assertEqual(result.stages["chain"]["count"], 0)

    def test_second_run_marks_nothing_new(self):
        first = self._run()
        self.assertTrue(first.diff["new_assets"])
        second = self._run()
        self.assertEqual(second.diff["new_assets"], [])
        self.assertFalse(any(asset.is_new for asset in second.assets))

    def test_passive_only_run_skips_network(self):
        config = self._config()
        result = Pipeline(config, Logger(quiet=True)).run(passive_only=True)
        self.assertEqual(result.assets, [])
        self.assertIn("persist", result.stages)

    def test_unknown_stage_is_rejected(self):
        with self.assertRaises(ValueError):
            Pipeline(self._config(), Logger(quiet=True)).run(stages=["nope"])

    def test_unauthorised_scope_refuses_to_run(self):
        config = self._config()
        object.__setattr__(config.scope, "authorized", False)
        with self.assertRaises(Exception):
            Pipeline(config, Logger(quiet=True)).run()
