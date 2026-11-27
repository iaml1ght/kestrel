"""OAuth refresh: scope gate, rotation, redaction, and error handling."""
from __future__ import annotations

import json
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from reconflow.accounts import Account, AccountStore
from reconflow.core import Scope, parse_pattern
from reconflow.net import Response
from reconflow.oauth import OAuthError, TokenRefresher


def _scope() -> Scope:
    return Scope(
        program="oauth-test",
        authorized=True,
        include=(parse_pattern("app.example"),),
    )


class RefreshTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = AccountStore(Path(self.tmp.name) / "accounts.json")
        self.account = Account(
            slot="alice",
            email="alice@example.test",
            token="old-access",
            refresh_token="old-refresh",
            token_url="https://app.example/oauth/token",
            client_id="client-1",
            client_secret="client-secret",
            token_auth="body",
            token_expires_at="2020-01-01T00:00:00+00:00",
        )
        self.store.upsert(self.account)
        self.refresher = TokenRefresher(_scope(), self.store)

    def tearDown(self):
        self.tmp.cleanup()

    def _response(self, payload: dict, status: int = 200) -> Response:
        return Response(
            url="https://app.example/oauth/token",
            status=status,
            headers={"content-type": "application/json"},
            body=json.dumps(payload).encode(),
        )

    def test_success_rotates_and_persists(self):
        captured = {}

        def fake(url, scope, **kwargs):
            captured.update(kwargs)
            return self._response({
                "access_token": "new-access-SECRET",
                "refresh_token": "new-refresh-SECRET",
                "expires_in": 3600,
                "token_type": "bearer",
            })

        with mock.patch("reconflow.oauth.http_request", side_effect=fake):
            result = self.refresher.refresh("alice")
        self.assertTrue(result.ok)
        self.assertTrue(result.refreshed)
        self.assertEqual(result.expires_in, 3600)
        self.assertNotIn("SECRET", json.dumps(result.as_dict()))
        stored = self.store.get("alice")
        self.assertEqual(stored.token, "new-access-SECRET")
        self.assertEqual(stored.refresh_token, "new-refresh-SECRET")
        self.assertEqual(stored.auth_scheme, "Bearer")
        self.assertTrue(stored.token_expires_at)
        self.assertIn("refresh_token=old-refresh", captured["body"].decode())
        self.assertEqual(stat.S_IMODE(self.store.path.stat().st_mode), 0o600)

    def test_not_expired_skips_network(self):
        account = self.store.get("alice")
        account.token_expires_at = "2999-01-01T00:00:00+00:00"
        self.store.upsert(account)
        with mock.patch("reconflow.oauth.http_request") as request:
            result = self.refresher.refresh("alice")
        self.assertTrue(result.ok)
        self.assertFalse(result.refreshed)
        request.assert_not_called()

    def test_force_refreshes_even_when_fresh(self):
        account = self.store.get("alice")
        account.token_expires_at = "2999-01-01T00:00:00+00:00"
        self.store.upsert(account)
        with mock.patch(
            "reconflow.oauth.http_request",
            return_value=self._response({"access_token": "next"}),
        ):
            result = self.refresher.refresh("alice", force=True)
        self.assertTrue(result.ok)
        self.assertTrue(result.refreshed)

    def test_error_code_is_reported_without_secret(self):
        body = {"error": "invalid_grant", "error_description": "refresh token expired"}
        with mock.patch(
            "reconflow.oauth.http_request",
            return_value=Response(url="https://app.example/oauth/token", status=400, body=json.dumps(body).encode()),
        ):
            result = self.refresher.refresh("alice")
        self.assertFalse(result.ok)
        self.assertIn("HTTP 400", result.reason)
        self.assertIn("invalid_grant", result.reason)
        self.assertNotIn("old-refresh", result.reason)
        self.assertEqual(self.store.get("alice").token, "old-access")

    def test_missing_refresh_or_token_url(self):
        account = self.store.get("alice")
        account.refresh_token = ""
        self.store.upsert(account)
        self.assertFalse(self.refresher.refresh("alice").ok)
        account = self.store.get("alice")
        account.refresh_token = "r"
        account.token_url = ""
        self.store.upsert(account)
        self.assertFalse(self.refresher.refresh("alice").ok)

    def test_plaintext_non_loopback_is_refused(self):
        account = self.store.get("alice")
        account.token_url = "http://app.example/oauth/token"
        self.store.upsert(account)
        with mock.patch("reconflow.oauth.http_request") as request:
            result = self.refresher.refresh("alice")
        self.assertFalse(result.ok)
        self.assertIn("plaintext", result.reason)
        request.assert_not_called()

    def test_out_of_scope_token_url_is_refused(self):
        account = self.store.get("alice")
        account.token_url = "https://evil.example/token"
        self.store.upsert(account)
        with mock.patch("reconflow.oauth.http_request") as request:
            result = self.refresher.refresh("alice")
        self.assertFalse(result.ok)
        self.assertIn("outside scope", result.reason)
        request.assert_not_called()

    def test_basic_auth_header(self):
        account = self.store.get("alice")
        account.token_auth = "basic"
        self.store.upsert(account)
        captured = {}

        def fake(url, scope, **kwargs):
            captured.update(kwargs)
            return self._response({"access_token": "next"})

        with mock.patch("reconflow.oauth.http_request", side_effect=fake):
            self.assertTrue(self.refresher.refresh("alice").ok)
        self.assertTrue(captured["headers"]["Authorization"].startswith("Basic "))
        self.assertNotIn("client_secret", captured["body"].decode())

    def test_malformed_success_is_failure(self):
        with mock.patch(
            "reconflow.oauth.http_request",
            return_value=self._response({"token_type": "bearer"}),
        ):
            result = self.refresher.refresh("alice")
        self.assertFalse(result.ok)
        self.assertIn("access_token", result.reason)

    def test_oauth_error_for_basic_without_secret(self):
        account = self.store.get("alice")
        account.token_auth = "basic"
        account.client_secret = ""
        self.store.upsert(account)
        result = self.refresher.refresh("alice")
        self.assertFalse(result.ok)
        self.assertIn("client_secret", result.reason)


if __name__ == "__main__":
    unittest.main()
