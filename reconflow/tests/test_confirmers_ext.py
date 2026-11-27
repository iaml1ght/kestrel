"""Write BOLA, SQLi, SSTI and LFI confirmers."""
from __future__ import annotations

import unittest

from reconflow.confirmers import (
    CONFIRMERS,
    FAIL,
    INCONCLUSIVE,
    PASS,
    Arm,
    confirm,
    lfi_file_read,
    sqli_boolean,
    sqli_error,
    sqli_time,
    ssti_arithmetic,
    write_bola,
)


def arm(name, body="", status=200, method="GET", elapsed=0.0, error=None):
    return Arm(name=name, body=body, status=status, method=method, elapsed=elapsed, error=error)


class WriteBolaTests(unittest.TestCase):
    def test_pass_when_write_persists(self):
        result = write_bola(
            arm("owner_before", "name=old", method="GET"),
            arm("attacker_write", "", status=204, method="PUT"),
            arm("owner_after", "name=attacker-marker-123", method="GET"),
            arm("control_write", "no", status=401, method="PUT"),
            marker="attacker-marker-123",
        )
        self.assertEqual(result.verdict, PASS)
        self.assertIn("cross-account write", result.claims[0])

    def test_fail_when_marker_preexists(self):
        result = write_bola(
            arm("owner_before", "attacker-marker-123"),
            arm("attacker_write", "", status=204, method="PUT"),
            arm("owner_after", "attacker-marker-123"),
            arm("control_write", "", status=401, method="PUT"),
            marker="attacker-marker-123",
        )
        self.assertEqual(result.verdict, FAIL)
        self.assertTrue(any("PREEXISTING" in reason for reason in result.reasons))

    def test_fail_when_control_write_allowed(self):
        result = write_bola(
            arm("owner_before", "old"),
            arm("attacker_write", "", status=204, method="PATCH"),
            arm("owner_after", "marker-xyz"),
            arm("control_write", "", status=200, method="PATCH"),
            marker="marker-xyz",
        )
        self.assertEqual(result.verdict, FAIL)

    def test_get_arm_is_inconclusive(self):
        result = write_bola(
            arm("owner_before", "old"),
            arm("attacker_write", "", status=204, method="GET"),
            arm("owner_after", "marker-xyz"),
            arm("control_write", "", status=401, method="PUT"),
            marker="marker-xyz",
        )
        self.assertEqual(result.verdict, INCONCLUSIVE)


class SqliTests(unittest.TestCase):
    def test_error_based(self):
        result = sqli_error(arm("base", "ok"), arm("probe", "You have an error in your SQL syntax near OR 1=1"))
        self.assertEqual(result.verdict, PASS)
        self.assertEqual(result.confirmer, "sqli_error")

    def test_generic_page_is_not_proof(self):
        result = sqli_error(arm("base", "ok"), arm("probe", "internal server error"))
        self.assertEqual(result.verdict, FAIL)

    def test_baseline_error_blocks(self):
        result = sqli_error(arm("base", "postgresql error"), arm("probe", "postgresql error"))
        self.assertEqual(result.verdict, FAIL)

    def test_time_based(self):
        result = sqli_time(
            arm("base", elapsed=0.4),
            arm("probe", elapsed=5.2),
            arm("control", elapsed=0.5),
        )
        self.assertEqual(result.verdict, PASS)

    def test_time_based_missing_clock(self):
        result = sqli_time(arm("base"), arm("probe", elapsed=5.0), arm("control", elapsed=0.4))
        self.assertEqual(result.verdict, INCONCLUSIVE)

    def test_time_based_control_slow(self):
        result = sqli_time(
            arm("base", elapsed=0.5),
            arm("probe", elapsed=5.0),
            arm("control", elapsed=5.0),
        )
        self.assertEqual(result.verdict, FAIL)

    def test_boolean_alias(self):
        result = sqli_boolean(arm("b", "a" * 40), arm("t", "a" * 90), arm("f", "a" * 40))
        self.assertEqual(result.verdict, PASS)
        self.assertEqual(result.confirmer, "sqli_boolean")


class SstiLfiTests(unittest.TestCase):
    def test_ssti_evaluates(self):
        result = ssti_arithmetic(
            arm("base", "hello {{7*7}}"),
            arm("probe", "hello 49"),
            arm("control", "hello 36"),
        )
        self.assertEqual(result.verdict, PASS)

    def test_ssti_requires_control(self):
        result = ssti_arithmetic(arm("base", "hello"), arm("probe", "hello 49"), arm("control", "hello"))
        self.assertEqual(result.verdict, FAIL)

    def test_lfi_pass(self):
        result = lfi_file_read(
            arm("base", "not found", status=404),
            arm("probe", "root:x:0:0:root:/root:/bin/bash"),
            arm("control", "index page"),
        )
        self.assertEqual(result.verdict, PASS)

    def test_lfi_control_also_reads(self):
        result = lfi_file_read(
            arm("base", "missing", status=404),
            arm("probe", "root:x:0:0:root"),
            arm("control", "root:x:0:0:root"),
        )
        self.assertEqual(result.verdict, FAIL)


class RegistryTests(unittest.TestCase):
    def test_registry_and_dispatch(self):
        self.assertIn("write_bola", CONFIRMERS)
        result = confirm(
            "lfi_file_read",
            {
                "baseline": arm("base", "missing", status=404),
                "probe": arm("probe", "root:x:0:0:root"),
                "control": arm("control", "index"),
            },
        )
        self.assertEqual(result.verdict, PASS)

    def test_arm_from_dict(self):
        row = Arm.from_dict({"name": "x", "status": 200, "headers": {"A": 1}, "extra": True})
        self.assertEqual(row.name, "x")
        self.assertEqual(row.headers["A"], "1")


if __name__ == "__main__":
    unittest.main()
