"""Confirmer unit tests: deterministic verdicts, no network."""
from __future__ import annotations

import unittest

from reconflow.confirmers import (
    FAIL,
    INCONCLUSIVE,
    PASS,
    Arm,
    authz_matrix,
    diff_3req,
    load_callback_log,
    oob_callback,
    verify_xss,
)


def arm(name: str, body: str, status: int = 200, **kw) -> Arm:
    return Arm(name=name, url=f"https://a.example/{name}", status=status, body=body, **kw)


class AuthzMatrixTest(unittest.TestCase):
    def test_pass_when_attacker_reads_owner_resource(self) -> None:
        body = '{"id":42,"room":"A-17","owner":"u1"}'
        result = authz_matrix(arm("owner", body), arm("attacker", body), arm("control", "denied", status=401))
        self.assertEqual(result.verdict, PASS, result.reasons)
        self.assertEqual(len(result.arms), 3)
        self.assertTrue(result.claims)

    def test_fail_when_attacker_is_denied(self) -> None:
        result = authz_matrix(arm("owner", "{}"), arm("attacker", "forbidden", status=403), arm("control", "x", status=401))
        self.assertEqual(result.verdict, FAIL)
        self.assertTrue(any("ATTACKER_DENIED" in r for r in result.reasons))

    def test_fail_when_control_is_open(self) -> None:
        body = '{"id":42}'
        result = authz_matrix(arm("owner", body), arm("attacker", body), arm("control", body))
        self.assertEqual(result.verdict, FAIL)
        self.assertTrue(any("CONTROL_NOT_DENIED" in r for r in result.reasons))

    def test_fail_when_bodies_diverge(self) -> None:
        result = authz_matrix(arm("owner", '{"id":42}'), arm("attacker", '{"id":43}'), arm("control", "no", status=401))
        self.assertEqual(result.verdict, FAIL)
        self.assertTrue(any("BODY_DIVERGES" in r for r in result.reasons))


class DiffThreeRequestTest(unittest.TestCase):
    def test_pass_on_boolean_signal(self) -> None:
        baseline = arm("baseline", "user=admin" + " " * 40)
        true_arm = arm("true", "user=admin welcome back " + " " * 40)
        false_arm = arm("false", "user=admin" + " " * 40)
        result = diff_3req(baseline, true_arm, false_arm)
        self.assertEqual(result.verdict, PASS, result.reasons)

    def test_fail_when_false_arm_drifts(self) -> None:
        result = diff_3req(arm("b", "a" * 50), arm("t", "a" * 80), arm("f", "a" * 80))
        self.assertEqual(result.verdict, FAIL)
        self.assertTrue(any("FALSE_ARM_DRIFT" in r for r in result.reasons))

    def test_fail_when_no_signal(self) -> None:
        result = diff_3req(arm("b", "a" * 50), arm("t", "a" * 51), arm("f", "a" * 50))
        self.assertEqual(result.verdict, FAIL)
        self.assertTrue(any("NO_SIGNAL" in r for r in result.reasons))

    def test_status_drift_is_fail(self) -> None:
        result = diff_3req(arm("b", "a" * 50), arm("t", "a" * 80, status=500), arm("f", "a" * 50))
        self.assertEqual(result.verdict, FAIL)


class VerifyXssTest(unittest.TestCase):
    def test_pass_inside_script_block(self) -> None:
        nonce = "verify0123456789ab"
        body = f"<html><script>window.bug='{nonce}'</script></html>"
        self.assertEqual(verify_xss(arm("x", body)).verdict, PASS)

    def test_fail_when_markup_is_escaped(self) -> None:
        nonce = "verify0123456789ab"
        body = f"<html><p>&lt;img src=x onerror=alert('{nonce}')&gt;</p></html>"
        result = verify_xss(arm("x", body))
        self.assertEqual(result.verdict, FAIL)
        self.assertTrue(any("ESCAPED" in r for r in result.reasons), result.reasons)

    def test_fail_without_nonce(self) -> None:
        result = verify_xss(arm("x", "<html>nothing here</html>"))
        self.assertEqual(result.verdict, FAIL)
        self.assertTrue(any("NO_NONCE" in r for r in result.reasons))

    def test_event_handler_context_passes(self) -> None:
        nonce = "verifyaaaaaaaaaaaa"
        body = f'<img src=x onerror="alert(\'{nonce}\')">'
        self.assertEqual(verify_xss(arm("x", body)).verdict, PASS)


class OutOfBandTest(unittest.TestCase):
    def test_pass_when_token_reaches_listener(self) -> None:
        hit = {"path": "/cb/abcdef123456", "status": 200, "remote": "203.0.113.9"}
        result = oob_callback("abcdef123456", [hit])
        self.assertEqual(result.verdict, PASS, result.reasons)

    def test_fail_when_listener_is_empty(self) -> None:
        result = oob_callback("abcdef123456", [])
        self.assertEqual(result.verdict, FAIL)
        self.assertTrue(any("NO_CALLBACK" in r for r in result.reasons))

    def test_fail_without_token(self) -> None:
        self.assertEqual(oob_callback("", [{"path": "/x"}]).verdict, FAIL)

    def test_load_callback_log_skips_noise(self) -> None:
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "hits.jsonl"
            path.write_text('{"path":"/cb/t1"}\n\nnot json\n{"path":"/cb/t2"}\n', encoding="utf-8")
            rows = load_callback_log(path)
        self.assertEqual(len(rows), 2)

    def test_inconclusive_constant_is_never_pass(self) -> None:
        self.assertNotEqual(INCONCLUSIVE, PASS)


if __name__ == "__main__":
    unittest.main()
