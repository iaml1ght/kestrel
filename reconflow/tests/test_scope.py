"""Scope enforcement and configuration tests."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from reconflow.core import (
    ConfigError,
    Scope,
    ScopeError,
    load_config,
    normalize_host,
    parse_pattern,
)


def scope_of(include, exclude=(), authorized=True, allow_private=False):
    return Scope(
        program="unit",
        authorized=authorized,
        include=tuple(parse_pattern(item) for item in include),
        exclude=tuple(parse_pattern(item) for item in exclude),
        allow_private=allow_private,
    )


class NormaliseHostTests(unittest.TestCase):
    def test_strips_scheme_port_and_case(self):
        self.assertEqual(normalize_host("HTTPS://Example.COM:8443/x"), "example.com")
        self.assertEqual(normalize_host("example.com."), "example.com")
        self.assertEqual(normalize_host("user@example.com"), "example.com")
        self.assertEqual(normalize_host(""), "")

    def test_ipv6_literal(self):
        self.assertEqual(normalize_host("[::1]:443"), "::1")


class MatchingTests(unittest.TestCase):
    def test_bare_host_is_exact(self):
        scope = scope_of(["example.com"])
        self.assertTrue(scope.allows_host("example.com"))
        self.assertFalse(scope.allows_host("api.example.com"))
        self.assertFalse(scope.allows_host("deep.api.example.com"))
        self.assertFalse(scope.allows_host("example.org"))
        self.assertFalse(scope.allows_host("notexample.com"))

    def test_wildcard_excludes_apex(self):
        scope = scope_of(["*.example.io"])
        self.assertFalse(scope.allows_host("example.io"))
        self.assertTrue(scope.allows_host("app.example.io"))

    def test_exact_only(self):
        scope = scope_of(["exact:api.example.net"])
        self.assertTrue(scope.allows_host("api.example.net"))
        self.assertFalse(scope.allows_host("www.api.example.net"))

    def test_exclude_wins(self):
        scope = scope_of(["*.example.com"], exclude=["status.example.com"])
        self.assertFalse(scope.allows_host("status.example.com"))
        self.assertTrue(scope.allows_host("app.example.com"))

    def test_empty_include_fails_closed(self):
        scope = scope_of([])
        self.assertFalse(scope.allows_host("example.com"))

    def test_uat_unico_app_regression(self):
        scope = scope_of(["uat.unico.app"])
        self.assertTrue(scope.allows_host("uat.unico.app"))
        self.assertEqual(scope.check_url("https://uat.unico.app/"), "https://uat.unico.app/")
        for bad in ("uconf.uat.unico.app", "127.0.0.1", "http://2852039166/"):
            self.assertFalse(scope.allows_host(bad), f"expected {bad} to be rejected")
            with self.assertRaises(ScopeError):
                scope.check_host(bad)


class ExtractPathTests(unittest.TestCase):
    def test_template_literal_keeps_literal_prefix(self):
        from reconflow.techdb import extract_paths

        text = "fetch(`/api/rooms/${roomId}/verify`)"
        self.assertEqual(extract_paths(text), ["/api/rooms/"])

    def test_plain_path_is_untouched(self):
        from reconflow.techdb import extract_paths

        self.assertEqual(extract_paths("fetch('/api/config')"), ["/api/config"])


class AuthorisationTests(unittest.TestCase):
    def test_check_host_requires_authorisation(self):
        scope = scope_of(["example.com"], authorized=False)
        with self.assertRaises(ScopeError):
            scope.check_host("example.com")
        self.assertTrue(scope.allows_host("example.com"))

    def test_private_address_blocked(self):
        scope = scope_of(["example.com"])
        with self.assertRaises(ScopeError):
            scope.check_ip("127.0.0.1")
        with self.assertRaises(ScopeError):
            scope.check_ip("10.0.0.5")

    def test_private_allowed_when_opted_in(self):
        scope = scope_of(["exact:127.0.0.1"], allow_private=True)
        self.assertEqual(scope.check_ip("127.0.0.1"), "127.0.0.1")

    def test_public_address_allowed(self):
        scope = scope_of(["example.com"])
        self.assertEqual(scope.check_ip("93.184.216.34"), "93.184.216.34")

    def test_url_scheme_restricted(self):
        scope = scope_of(["example.com"])
        with self.assertRaises(ScopeError):
            scope.check_url("file:///etc/passwd")
        with self.assertRaises(ScopeError):
            scope.check_url("ftp://example.com/x")
        self.assertEqual(scope.check_url("https://example.com/x"), "https://example.com/x")


def config_text(include=("example.com",), authorized=True):
    flag = "true" if authorized else "false"
    return "\n".join([
        "[program]",
        "name = \"unit program\"",
        "authorized = " + flag,
        "",
        "[scope]",
        "include = " + json.dumps(list(include)),
        "",
        "[run]",
        "db = \"state.db\"",
    ])


class ConfigTests(unittest.TestCase):
    def _write(self, text):
        handle = tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False)
        handle.write(text)
        handle.close()
        self.addCleanup(Path(handle.name).unlink, True)
        return handle.name

    def test_loads_valid_config(self):
        config = load_config(self._write(config_text()))
        self.assertEqual(config.scope.program, "unit program")
        self.assertTrue(config.scope.authorized)
        self.assertEqual(config.run.db, "state.db")

    def test_unauthorised_config_loads_but_stays_closed(self):
        config = load_config(self._write(config_text(authorized=False)))
        self.assertFalse(config.scope.authorized)
        with self.assertRaises(ScopeError):
            config.scope.check_host("example.com")

    def test_empty_include_is_rejected(self):
        with self.assertRaises(ConfigError):
            load_config(self._write(config_text(include=[])))

    def test_missing_file_is_rejected(self):
        with self.assertRaises(ConfigError):
            load_config("/nonexistent/scope.toml")

    def test_missing_program_name_is_rejected(self):
        with self.assertRaises(ConfigError):
            load_config(self._write("[scope]\ninclude = [\"example.com\"]\n"))
