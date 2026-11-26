"""Tests for Step 2: [identity], [rate_limit], adapters flags, js() httpx backfill, DNS pin, scope-sync."""
from __future__ import annotations

import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from reconflow import adapters
from reconflow.cli import main as cli_main
from reconflow.core import (
    Config,
    ExternalConfig,
    IdentityConfig,
    RateLimitConfig,
    RunConfig,
    Scope,
    load_config,
    parse_pattern,
)
from reconflow.log import Logger
from reconflow.net import RateLimiter, Response, _resolve_and_pin, fetch
from reconflow.pipeline import Pipeline
from reconflow.scope_sync import sync_scope


class IdentityAndRateLimitTests(unittest.TestCase):
    def test_loads_identity_and_rate_limit_sections(self):
        toml_text = """
[program]
name = "unico-uat"
authorized = true

[scope]
include = ["uat.unico.app"]
exclude = ["admin.uat.unico.app"]

[identity]
user_agent = "researcher-agent/2.0"
headers = ["X-Bug-Bounty: researcher1", "X-Custom: val"]

[rate_limit]
requests_per_second = 3.0
burst = 6.0
"""
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "scope.toml"
            cfg_path.write_text(toml_text, encoding="utf-8")
            cfg = load_config(cfg_path)
            self.assertEqual(cfg.identity.user_agent, "researcher-agent/2.0")
            self.assertEqual(cfg.identity.headers["X-Bug-Bounty"], "researcher1")
            self.assertEqual(cfg.identity.headers["X-Custom"], "val")
            self.assertEqual(cfg.rate_limit.requests_per_second, 3.0)
            self.assertEqual(cfg.rate_limit.burst, 6.0)
            self.assertEqual(cfg.run.requests_per_second, 3.0)
            self.assertEqual(cfg.run.user_agent, "researcher-agent/2.0")


class AdapterFlagsTests(unittest.TestCase):
    def test_adapters_pass_headers_rate_limit_and_fs_fqdn(self):
        captured: list[tuple[str, list[str]]] = []

        def fake_run_tool(name, binary, args, **kwargs):
            captured.append((name, list(args)))
            return adapters.ToolResult(name=name, binary=binary, ok=True, stdout="")

        headers = ["User-Agent: test-ua", "X-Bug-Bounty: handle"]
        with mock.patch("reconflow.adapters.run_tool", side_effect=fake_run_tool):
            adapters.httpx_probe(["uat.unico.app"], 10.0, headers=headers, rate_limit=4.0)
            adapters.katana(["https://uat.unico.app/"], 10.0, headers=headers, rate_limit=4.0)
            adapters.nuclei(["uat.unico.app"], ("tech",), ("dos",), 10.0, headers=headers, rate_limit=4.0)

        by_name = dict(captured)
        for tool_name in ("httpx", "katana", "nuclei"):
            args = by_name[tool_name]
            self.assertIn("-H", args)
            self.assertIn("X-Bug-Bounty: handle", args)
            self.assertIn("-rl", args)
            rl_idx = args.index("-rl")
            self.assertEqual(args[rl_idx + 1], "4")

        katana_args = by_name["katana"]
        self.assertIn("-fs", katana_args)
        fs_idx = katana_args.index("-fs")
        self.assertEqual(katana_args[fs_idx + 1], "fqdn")


class StageJsHttpxBackfillTests(unittest.TestCase):
    def test_stage_js_fetches_body_when_httpx_omits_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Config(
                scope=Scope(
                    program="unit",
                    authorized=True,
                    include=(parse_pattern("uat.unico.app"),),
                ),
                run=RunConfig(
                    db=str(Path(tmp) / "state.db"),
                    out=str(Path(tmp) / "out"),
                    requests_per_second=1000.0,
                ),
                external=ExternalConfig(
                    enabled=True,
                    crtsh=False,
                    subfinder=False,
                    httpx=True,
                    katana=False,
                    nuclei=False,
                ),
                identity=IdentityConfig(headers={"X-Bug-Bounty": "h1"}),
                rate_limit=RateLimitConfig(requests_per_second=1000.0),
            )
            httpx_result = adapters.ToolResult(
                name="httpx",
                binary="/usr/bin/httpx",
                ok=True,
                parsed=[{
                    "input": "uat.unico.app",
                    "url": "https://uat.unico.app/",
                    "status_code": 200,
                    "title": "UAT",
                    "tech": ["nginx"],
                }],
            )
            pages = {
                "https://uat.unico.app/": Response(
                    url="https://uat.unico.app/",
                    status=200,
                    headers={"content-type": "text/html"},
                    body=b'<html><script src="/bundle.js"></script></html>',
                ),
                "https://uat.unico.app/bundle.js": Response(
                    url="https://uat.unico.app/bundle.js",
                    status=200,
                    headers={"content-type": "application/javascript"},
                    body=b"fetch('/api/v1/secret-endpoint');",
                ),
            }

            def fake_fetch(url, scope, **kwargs):
                return pages.get(url, Response(url=url, status=404))

            with mock.patch("reconflow.pipeline.resolve_many", return_value={"uat.unico.app": ["93.184.216.34"]}), \
                 mock.patch("reconflow.adapters.httpx_probe", return_value=httpx_result), \
                 mock.patch("reconflow.pipeline.fetch", side_effect=fake_fetch):
                pipe = Pipeline(cfg, Logger(quiet=True))
                pipe.stage_passive()
                pipe.stage_resolve()
                pipe.stage_probe()
                self.assertEqual(pipe.bodies, {})
                count = pipe.stage_js()
                self.assertGreater(count, 0)
                self.assertIn("/api/v1/secret-endpoint", pipe.js_paths)


class DnsPinTests(unittest.TestCase):
    def test_resolve_and_pin_blocks_private_ip_resolution(self):
        scope = Scope(
            program="prod",
            authorized=True,
            include=(parse_pattern("uat.unico.app"),),
            allow_private=False,
        )
        fake_addrinfo = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
        with mock.patch("reconflow.net.socket.getaddrinfo", return_value=fake_addrinfo):
            resp = fetch("https://uat.unico.app/", scope, limiter=RateLimiter(1000.0))
            self.assertIsNotNone(resp.error)
            self.assertTrue(resp.error.startswith("scope:"))
            self.assertIn("127.0.0.1", resp.error)

    def test_resolve_and_pin_returns_validated_public_ip(self):
        scope = Scope(
            program="prod",
            authorized=True,
            include=(parse_pattern("uat.unico.app"),),
            allow_private=False,
        )
        fake_addrinfo = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        with mock.patch("reconflow.net.socket.getaddrinfo", return_value=fake_addrinfo):
            self.assertEqual(_resolve_and_pin("uat.unico.app", 443, scope), "93.184.216.34")


class ScopeSyncAndCliRegressionTests(unittest.TestCase):
    def test_scope_sync_writes_all_four_targets(self):
        toml_text = """
[program]
name = "unico-uat"
authorized = true

[scope]
include = ["uat.unico.app", "*.staging.unico.app"]
exclude = ["admin.staging.unico.app"]

[identity]
user_agent = "ua/1"
headers = ["X-Test: 1"]

[rate_limit]
requests_per_second = 2.0
"""
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "scope.toml"
            out_dir = Path(tmp) / "synced"
            cfg_path.write_text(toml_text, encoding="utf-8")
            rc = cli_main(["scope-sync", "--config", str(cfg_path), "--out", str(out_dir)])
            self.assertEqual(rc, 0)

            kestrel = json.loads((out_dir / "kestrel-scope.json").read_text(encoding="utf-8"))
            self.assertEqual(kestrel["in_scope"], ["uat.unico.app", "*.staging.unico.app"])
            self.assertEqual(kestrel["out_of_scope"], ["admin.staging.unico.app"])

            caido = json.loads((out_dir / "caido-scope.json").read_text(encoding="utf-8"))
            self.assertEqual(caido["allowlist"], ["uat.unico.app", "*.staging.unico.app"])
            self.assertEqual(caido["denylist"], ["admin.staging.unico.app"])

            burp = json.loads((out_dir / "burp-scope.json").read_text(encoding="utf-8"))
            inc_hosts = [r["host"] for r in burp["target"]["scope"]["include"]]
            self.assertIn(r"^uat\.unico\.app$", inc_hosts)
            self.assertIn(r"^.+\.staging\.unico\.app$", inc_hosts)

            gk = json.loads((out_dir / "gatekeeper-scope.json").read_text(encoding="utf-8"))
            self.assertEqual(gk["rate_limit"]["requests_per_second"], 2.0)
            self.assertEqual(gk["identity"]["headers"]["X-Test"], "1")

    def test_cli_scope_exit_codes_for_uat_unico_app(self):
        toml_text = """
[program]
name = "unico-uat"
authorized = true

[scope]
include = ["uat.unico.app"]
"""
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "scope.toml"
            cfg_path.write_text(toml_text, encoding="utf-8")
            self.assertEqual(cli_main(["scope", "--config", str(cfg_path), "--host", "uat.unico.app"]), 0)
            for bad in ("uconf.uat.unico.app", "127.0.0.1", "http://2852039166/"):
                self.assertNotEqual(
                    cli_main(["scope", "--config", str(cfg_path), "--host", bad]),
                    0,
                    f"expected exit != 0 for {bad}",
                )
