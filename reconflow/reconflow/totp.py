"""RFC 4226 HOTP / RFC 6238 TOTP, stdlib only.

The auth runner has to type a one-time code during login. Doing that with a
third-party library pulls a dependency into an engagement for 40 lines of
arithmetic, so the RFC is implemented directly: base32 secret decoding,
HMAC truncation, and a constant-time verifier. Base32 is the only encoding
`otpauth://` allows in practice; a malformed secret fails closed instead of
producing a code that silently never matches.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import struct
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

DEFAULT_DIGITS = 6
DEFAULT_PERIOD = 30
DEFAULT_ALGORITHM = "SHA1"
MAX_PERIOD = 300
MAX_DIGITS = 8
ALGORITHMS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}
_BASE32 = re.compile(r"^[A-Z2-7]+=*$")
_SCHEME = "otpauth"


class TotpError(ValueError):
    """The secret, the code, or the provisioning URI is malformed."""


def decode_secret(secret: str) -> bytes:
    """Decode a base32 TOTP secret (spaces and dashes are tolerated).

    Google Authenticator, Aegis, and most password managers display the
    secret grouped as ``JBSW Y3DP EHPK 3PXP``; operators paste that form, so
    normalise before decoding instead of rejecting a working credential.
    """
    raw = (secret or "").strip().replace(" ", "").replace("-", "").upper()
    if not raw:
        raise TotpError("empty TOTP secret")
    padding = "=" * (-len(raw) % 8)
    candidate = raw + padding
    if not _BASE32.fullmatch(candidate):
        raise TotpError("TOTP secret is not valid base32")
    try:
        data = base64.b32decode(candidate, casefold=True)
    except (binascii.Error, ValueError) as exc:
        raise TotpError(f"TOTP secret is not valid base32: {exc}") from exc
    if len(data) < 10:
        raise TotpError("TOTP secret is shorter than 80 bits")
    return data


def _check_digits(digits: int) -> int:
    value = int(digits)
    if not 6 <= value <= MAX_DIGITS:
        raise TotpError(f"digits must be 6..{MAX_DIGITS}")
    return value


def _check_period(period: int) -> int:
    value = int(period)
    if not 1 <= value <= MAX_PERIOD:
        raise TotpError(f"period must be 1..{MAX_PERIOD} seconds")
    return value


def _hasher(algorithm: str):
    key = (algorithm or DEFAULT_ALGORITHM).upper().replace("-", "")
    if key not in ALGORITHMS:
        raise TotpError(f"unsupported TOTP algorithm {algorithm!r}")
    return key, ALGORITHMS[key]


def hotp(
    secret: str | bytes,
    counter: int,
    *,
    digits: int = DEFAULT_DIGITS,
    algorithm: str = DEFAULT_ALGORITHM,
) -> str:
    """RFC 4226 HOTP: HMAC(secret, counter) truncated to ``digits`` digits."""
    digits = _check_digits(digits)
    _, digest = _hasher(algorithm)
    key = decode_secret(secret) if isinstance(secret, str) else bytes(secret)
    if len(key) < 10:
        raise TotpError("HOTP key is shorter than 80 bits")
    count = int(counter)
    if count < 0:
        raise TotpError("HOTP counter must be non-negative")
    mac = hmac.new(key, struct.pack(">Q", count), digest).digest()
    offset = mac[-1] & 0x0F
    binary = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(binary % (10 ** digits)).zfill(digits)


def totp(
    secret: str | bytes,
    at: float | None = None,
    *,
    digits: int = DEFAULT_DIGITS,
    period: int = DEFAULT_PERIOD,
    algorithm: str = DEFAULT_ALGORITHM,
) -> str:
    """RFC 6238 TOTP for ``at`` (default: now)."""
    period = _check_period(period)
    moment = time.time() if at is None else float(at)
    if moment < 0:
        raise TotpError("TOTP timestamp must be non-negative")
    return hotp(secret, int(moment // period), digits=digits, algorithm=algorithm)


def verify(
    secret: str | bytes,
    code: str,
    at: float | None = None,
    *,
    digits: int = DEFAULT_DIGITS,
    period: int = DEFAULT_PERIOD,
    algorithm: str = DEFAULT_ALGORITHM,
    window: int = 1,
) -> bool:
    """Constant-time check of ``code`` against ``window`` steps either side.

    The window exists because client and server clocks drift; the default of
    one step (30s) accepts the previous and next code but not a wider replay
    surface. ``window=0`` accepts exactly the current step.
    """
    candidate = (code or "").strip()
    if not candidate.isdigit() or not 6 <= len(candidate) <= MAX_DIGITS:
        return False
    period = _check_period(period)
    digits = _check_digits(digits)
    moment = time.time() if at is None else float(at)
    counter = int(moment // period)
    wanted = int(candidate)
    matched = False
    for delta in range(-int(window), int(window) + 1):
        step = counter + delta
        if step < 0:
            continue
        expected = hotp(secret, step, digits=digits, algorithm=algorithm)
        # hmac.compare_digest keeps the loop from leaking which step matched.
        matched |= hmac.compare_digest(expected, candidate)
    return matched


@dataclass(frozen=True, slots=True)
class OtpAuth:
    """Parsed ``otpauth://`` provisioning URI."""

    secret: str
    digits: int = DEFAULT_DIGITS
    period: int = DEFAULT_PERIOD
    algorithm: str = DEFAULT_ALGORITHM
    issuer: str = ""
    account: str = ""

    def code(self, at: float | None = None) -> str:
        return totp(
            self.secret,
            at,
            digits=self.digits,
            period=self.period,
            algorithm=self.algorithm,
        )

    def remaining(self, at: float | None = None) -> int:
        moment = time.time() if at is None else float(at)
        return self.period - int(moment) % self.period

    def public(self) -> dict[str, Any]:
        return {
            "issuer": self.issuer,
            "account": self.account,
            "digits": self.digits,
            "period": self.period,
            "algorithm": self.algorithm,
            "secret": "[REDACTED]",
        }


def parse_otpauth(uri: str) -> OtpAuth:
    """Parse and validate an ``otpauth://totp/...`` URI."""
    text = (uri or "").strip()
    if not text:
        raise TotpError("empty otpauth URI")
    parts = urlsplit(text)
    if parts.scheme != _SCHEME:
        raise TotpError("not an otpauth:// URI")
    if (parts.hostname or "").lower() != "totp":
        raise TotpError("only otpauth://totp is supported (HOTP has no shared counter)")
    query = parse_qs(parts.query)
    secret = (query.get("secret") or [""])[0]
    if not secret:
        raise TotpError("otpauth URI has no secret")
    secret = secret.strip().replace(" ", "").upper()
    decode_secret(secret)
    try:
        digits = int((query.get("digits") or [DEFAULT_DIGITS])[0])
        period = int((query.get("period") or [DEFAULT_PERIOD])[0])
    except ValueError as exc:
        raise TotpError(f"otpauth digits/period must be integers: {exc}") from exc
    digits = _check_digits(digits)
    period = _check_period(period)
    algorithm = (query.get("algorithm") or [DEFAULT_ALGORITHM])[0].upper().replace("-", "")
    _hasher(algorithm)
    label = unquote(parts.path or "").lstrip("/")
    issuer = (query.get("issuer") or [""])[0]
    account = label
    if ":" in label:
        prefix, _, account = label.partition(":")
        issuer = issuer or prefix.strip()
    return OtpAuth(
        secret=secret,
        digits=digits,
        period=period,
        algorithm=algorithm,
        issuer=issuer.strip(),
        account=account.strip(),
    )


__all__ = [
    "DEFAULT_ALGORITHM",
    "DEFAULT_DIGITS",
    "DEFAULT_PERIOD",
    "OtpAuth",
    "TotpError",
    "decode_secret",
    "hotp",
    "parse_otpauth",
    "totp",
    "verify",
]
