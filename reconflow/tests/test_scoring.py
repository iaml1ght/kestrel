"""CVSS v3.1 arithmetic, canonicalisation, and refusal paths."""
from __future__ import annotations

from decimal import Decimal

import unittest

from reconflow.scoring import CvssError, normalise_cvss, score_vector, severity


class CvssTests(unittest.TestCase):
    def test_known_scores(self):
        cases = {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": ("9.8", "Critical"),
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N": ("6.4", "Medium"),
            "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N": ("0.0", "None"),
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": ("10.0", "Critical"),
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N": ("8.1", "High"),
        }
        for vector, (expected, band) in cases.items():
            with self.subTest(vector=vector):
                score = score_vector(vector)
                self.assertEqual(score.base_score, Decimal(expected))
                self.assertEqual(score.base_severity, band)

    def test_temporal_metrics(self):
        score = score_vector(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:P/RL:O/RC:C"
        )
        self.assertEqual(score.base_score, Decimal("10.0"))
        self.assertEqual(score.temporal_score, Decimal("9.0"))
        self.assertEqual(score.temporal_severity, "Critical")

    def test_canonical_order_and_prefix(self):
        score = score_vector("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(
            score.vector, "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        )
        normalised = normalise_cvss("9.8")
        self.assertTrue(normalised["valid"])
        self.assertEqual(normalised["score"], 9.8)

    def test_rejects_environmental_v4_and_missing_metrics(self):
        for vector in (
            "CVSS:4.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
            "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ):
            with self.subTest(vector=vector):
                with self.assertRaises(CvssError):
                    score_vector(vector)

    def test_severity_bands_boundaries(self):
        self.assertEqual(severity("9.0"), "Critical")
        self.assertEqual(severity("8.9"), "High")
        self.assertEqual(severity("7.0"), "High")
        self.assertEqual(severity("4.0"), "Medium")
        self.assertEqual(severity("0.1"), "Low")
        self.assertEqual(severity("0.0"), "None")
        with self.assertRaises(CvssError):
            severity("10.1")

    def test_normalise_invalid_shape(self):
        self.assertFalse(normalise_cvss(None)["valid"])
        self.assertFalse(normalise_cvss("not-a-score")["valid"])
        self.assertFalse(normalise_cvss("11.0")["valid"])


if __name__ == "__main__":
    unittest.main()
