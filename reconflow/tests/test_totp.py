"""RFC 6238 vectors and otpauth parsing for the TOTP helper."""
from __future__ import annotations

import unittest

from reconflow.totp import TotpError, decode_secret, hotp, parse_otpauth, totp, verify

SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


class TotpTests(unittest.TestCase):
    def test_rfc6238_sha1_vectors(self):
        cases = {
            59: "94287082",
            1111111109: "07081804",
            1111111111: "14050471",
            1234567890: "89005924",
            2000000000: "69279037",
        }
        for moment, expected in cases.items():
            with self.subTest(moment=moment):
                self.assertEqual(totp(SECRET, moment, digits=8), expected)

    def test_hotp_counter_and_zero_padding(self):
        self.assertEqual(len(hotp(SECRET, 0)), 6)
        self.assertEqual(hotp(SECRET, 0), "755224")

    def test_verify_window_is_bounded(self):
        moment = 1_700_000_000
        code = totp(SECRET, moment)
        self.assertTrue(verify(SECRET, code, moment))
        self.assertTrue(verify(SECRET, code, moment + 30))
        self.assertFalse(verify(SECRET, code, moment + 300))
        self.assertFalse(verify(SECRET, "abcdef", moment))
        self.assertFalse(verify(SECRET, "", moment))

    def test_decode_secret_rejects_short_and_invalid(self):
        with self.assertRaises(TotpError):
            decode_secret("JBSWY3DP")
        with self.assertRaises(TotpError):
            decode_secret("not base32!!")
        with self.assertRaises(TotpError):
            decode_secret("")

    def test_otpauth_round_trip_redacts_secret(self):
        auth = parse_otpauth(
            "otpauth://totp/Acme:alice%40example.test?secret=JBSWY3DPEHPK3PXP"
            "&issuer=Acme&digits=8&period=60&algorithm=SHA256"
        )
        self.assertEqual(auth.issuer, "Acme")
        self.assertEqual(auth.account, "alice@example.test")
        self.assertEqual(auth.digits, 8)
        self.assertEqual(auth.period, 60)
        self.assertEqual(auth.algorithm, "SHA256")
        self.assertEqual(len(auth.code(1_700_000_000)), 8)
        self.assertEqual(auth.public()["secret"], "[REDACTED]")
        self.assertNotIn("JBSWY3DP", str(auth.public()))

    def test_otpauth_rejects_hotp_and_missing_secret(self):
        with self.assertRaises(TotpError):
            parse_otpauth("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1")
        with self.assertRaises(TotpError):
            parse_otpauth("otpauth://totp/x")
        with self.assertRaises(TotpError):
            parse_otpauth("https://example.test/?secret=JBSWY3DPEHPK3PXP")

    def test_remaining_never_zero(self):
        auth = parse_otpauth("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP")
        for moment in (0, 29, 30, 59, 1_700_000_000):
            self.assertGreaterEqual(auth.remaining(moment), 1)


if __name__ == "__main__":
    unittest.main()
