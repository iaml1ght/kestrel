"""Scope adapters for nmap, ffuf, MCP request validation and evidence logging."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from reconflow.core import Config, IdentityConfig, RunConfig, Scope, parse_pattern
from reconflow.scope_tools import (
    FfufOptions,
    NmapOptions,
    ToolScopeError,
    build_ffuf,
    build_nmap,
    mcp_scope_manifest,
    redact_argv,
    run_tool,
    validate_request,
    write_mcp_manifests,
)


def make_config(**kwargs) -> Config:
    scope = Scope(
        program="lab",
        authorized=True,
        include=(parse_pattern("*.example.test"), parse_pattern("127.0.0.1")),
        exclude=(parse_pattern("admin.example.test"),),
        allow_private=True,
    )
    return Config(scope=scope, run=RunConfig(), identity=IdentityConfig(headers={"X-Hunter": "reconflow"}), **kwargs)


class NmapTests(unittest.TestCase):
    def test_direct_scan_requires_override(self):
        with tempfile.TemporaryDirectory() as raw:
            with self.assertRaises(ToolScopeError):
                build_nmap(make_config(), NmapOptions(target="app.example.test"), evidence_dir=raw)

    def test_direct_override_builds(self):
        with tempfile.TemporaryDirectory() as raw:
            cmd = build_nmap(
                make_config(),
                NmapOptions(target="app.example.test", ports="80,443", allow_direct=True, output="scan.xml"),
                evidence_dir=raw,
            )
            self.assertEqual(cmd.argv[0], "nmap")
            self.assertIn("-sT", cmd.argv)
            self.assertIn("-n", cmd.argv)
            self.assertIn(str(Path(raw) / "scan.xml"), cmd.argv)
            self.assertFalse(cmd.via_proxy)

    def test_proxychains_wrapper(self):
        with tempfile.TemporaryDirectory() as raw, mock.patch("reconflow.scope_tools.shutil.which", return_value="/usr/bin/proxychains4"):
            cmd = build_nmap(
                make_config(),
                NmapOptions(target="app.example.test", allow_direct=False),
                proxy="http://127.0.0.1:8081",
                evidence_dir=raw,
            )
            self.assertEqual(cmd.argv[0], "/usr/bin/proxychains4")
            self.assertIn("nmap", cmd.argv)
            self.assertTrue(cmd.via_proxy)
            conf = Path(raw) / "proxychains.conf"
            self.assertTrue(conf.is_file())
            self.assertEqual(conf.stat().st_mode & 0o777, 0o600)
            self.assertIn("http 127.0.0.1 8081", conf.read_text())

    def test_out_of_scope_target_rejected(self):
        with tempfile.TemporaryDirectory() as raw:
            with self.assertRaises(ToolScopeError):
                build_nmap(make_config(), NmapOptions(target="evil.test", allow_direct=True), evidence_dir=raw)

    def test_injection_options_rejected(self):
        with tempfile.TemporaryDirectory() as raw:
            with self.assertRaises(ToolScopeError):
                build_nmap(make_config(), NmapOptions(target="app.example.test", scripts=("http-title; rm -rf /",), allow_direct=True), evidence_dir=raw)


class FfufTests(unittest.TestCase):
    def test_proxy_and_scope_enforced(self):
        with tempfile.TemporaryDirectory() as raw:
            wordlist = Path(raw) / "words.txt"
            wordlist.write_text("admin\napi\n", encoding="utf-8")
            with self.assertRaises(ToolScopeError):
                build_ffuf(make_config(), FfufOptions(url="https://app.example.test/FUZZ", wordlist=str(wordlist)), evidence_dir=raw)
            cmd = build_ffuf(
                make_config(),
                FfufOptions(url="https://app.example.test/FUZZ", wordlist=str(wordlist), output="fuzz.json"),
                proxy="http://127.0.0.1:8081",
                evidence_dir=raw,
            )
            self.assertEqual(cmd.argv[0], "ffuf")
            self.assertIn("-x", cmd.argv)
            self.assertIn("http://127.0.0.1:8081", cmd.argv)
            self.assertTrue(cmd.via_proxy)
            self.assertIn("X-Hunter: reconflow", cmd.argv)
            rate = int(cmd.argv[cmd.argv.index("-rate") + 1])
            self.assertLessEqual(rate, int(make_config().rate_limit.requests_per_second))
            self.assertIn("rate capped", " ".join(cmd.notes))
            self.assertTrue((Path(raw) / "fuzz.json").parent.is_dir())

    def test_host_fuzzing_rejected(self):
        with tempfile.TemporaryDirectory() as raw:
            wordlist = Path(raw) / "words.txt"
            wordlist.write_text("app\n", encoding="utf-8")
            with self.assertRaises(ToolScopeError):
                build_ffuf(
                    make_config(),
                    FfufOptions(url="https://FUZZ.example.test/path", wordlist=str(wordlist)),
                    proxy="http://127.0.0.1:8081",
                    evidence_dir=raw,
                )

    def test_out_of_scope_url_rejected(self):
        with tempfile.TemporaryDirectory() as raw:
            wordlist = Path(raw) / "words.txt"
            wordlist.write_text("x\n", encoding="utf-8")
            with self.assertRaises(ToolScopeError):
                build_ffuf(
                    make_config(),
                    FfufOptions(url="https://evil.test/FUZZ", wordlist=str(wordlist)),
                    proxy="http://127.0.0.1:8081",
                    evidence_dir=raw,
                )


class RequestValidationTests(unittest.TestCase):
    def test_allowed_request(self):
        decision = validate_request(make_config(), "GET", "https://app.example.test/api", proxy="http://127.0.0.1:8081")
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.host, "app.example.test")

    def test_excluded_host_denied(self):
        decision = validate_request(make_config(), "GET", "https://admin.example.test/", proxy="http://127.0.0.1:8081")
        self.assertFalse(decision.allowed)

    def test_connect_and_missing_proxy_denied(self):
        decision = validate_request(make_config(), "CONNECT", "https://app.example.test/", proxy=None)
        self.assertFalse(decision.allowed)
        self.assertTrue(any("method" in reason for reason in decision.reasons))
        self.assertTrue(any("proxy_required" in reason for reason in decision.reasons))

    def test_header_injection_denied(self):
        decision = validate_request(
            make_config(),
            "GET",
            "https://app.example.test/",
            headers={"X-Test": "ok\r\nX-Evil: 1"},
            proxy="http://127.0.0.1:8081",
        )
        self.assertFalse(decision.allowed)


class ManifestAndLogTests(unittest.TestCase):
    def test_manifest_files(self):
        with tempfile.TemporaryDirectory() as raw:
            paths = write_mcp_manifests(make_config(), raw, proxy="http://127.0.0.1:8081")
            payload = json.loads(paths["combined"].read_text())
            self.assertEqual(payload["proxy"], "http://127.0.0.1:8081")
            self.assertIn("burp", payload["tools"])
            self.assertIn("caido", payload["tools"])

    def test_redact_argv(self):
        redacted = redact_argv(["ffuf", "-H", "Authorization: Bearer SECRET", "-u", "https://x/FUZZ"])
        self.assertNotIn("SECRET", " ".join(redacted))
        self.assertIn("[REDACTED]", redacted)
        proxy = redact_argv(["-x", "http://user:proxy-password@127.0.0.1:8081"])
        self.assertNotIn("proxy-password", " ".join(proxy))
        self.assertIn("127.0.0.1:8081", proxy[1])

    def test_run_tool_logs_redacted_evidence(self):
        with tempfile.TemporaryDirectory() as raw:
            from reconflow.scope_tools import ToolCommand

            command = ToolCommand("echo", ["/bin/echo", "Authorization: SECRET"], "abc")
            result = run_tool(command, evidence_dir=raw)
            self.assertEqual(result.exit_code, 0)
            log = Path(raw) / "tool-runs.jsonl"
            text = log.read_text()
            self.assertNotIn("SECRET", text)
            self.assertIn("[REDACTED]", text)
            self.assertEqual(log.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
