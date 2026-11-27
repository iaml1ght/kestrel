"""Mailbox: parsing, deterministic extraction, polling, read-only IMAP."""
from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from reconflow.mailbox import (
    FileMailSource,
    ImapMailSource,
    MailPoller,
    extract_verification,
    parse_message,
)

EMAIL_LINK = (
    "From: Acme <noreply@acme.test>\r\n"
    "To: hunter+demo@example.test\r\n"
    "Subject: Verify your Acme account\r\n"
    "Message-ID: <m1@acme.test>\r\n"
    "MIME-Version: 1.0\r\n"
    "Content-Type: text/html; charset=utf-8\r\n"
    "\r\n"
    "<html><body><p>Confirm your account</p>"
    "<a href=\"https://acme.test/verify?token=abc123\">Verify</a>"
    "<a href=\"https://acme.test/unsubscribe\">Unsubscribe</a>"
    "</body></html>\r\n"
).encode()

EMAIL_CODE = (
    "From: Acme <noreply@acme.test>\r\n"
    "To: hunter+demo@example.test\r\n"
    "Subject: Your login code\r\n"
    "Message-ID: <m2@acme.test>\r\n"
    "Content-Type: text/plain; charset=utf-8\r\n"
    "\r\n"
    "Your one-time verification code is 483920. It expires in 10 minutes.\r\n"
).encode()

EMAIL_OTHER = (
    "From: Acme <noreply@acme.test>\r\n"
    "To: other@example.test\r\n"
    "Subject: Verify\r\n"
    "Message-ID: <m3@acme.test>\r\n"
    "Content-Type: text/plain\r\n"
    "\r\n"
    "https://acme.test/verify?token=wrong-user\r\n"
).encode()


class ParseTests(unittest.TestCase):
    def test_parse_html_link(self):
        msg = parse_message(EMAIL_LINK, 1)
        self.assertEqual(msg.subject, "Verify your Acme account")
        self.assertIn("acme.test/verify?token=abc123", msg.text)

    def test_extract_prefers_verification_link(self):
        msg = parse_message(EMAIL_LINK, 1)
        token = extract_verification([msg], expected_hosts=["acme.test"], recipient="hunter+demo@example.test")
        self.assertIsNotNone(token)
        self.assertEqual(token.kind, "link")
        self.assertEqual(token.value, "https://acme.test/verify?token=abc123")

    def test_extract_rejects_offscope_link(self):
        msg = parse_message(EMAIL_LINK, 1)
        self.assertIsNone(extract_verification([msg], expected_hosts=["other.test"]))

    def test_extract_code_fallback(self):
        msg = parse_message(EMAIL_CODE, 2)
        token = extract_verification([msg])
        self.assertEqual(token.kind, "code")
        self.assertEqual(token.value, "483920")

    def test_recipient_filter(self):
        msg = parse_message(EMAIL_OTHER, 3)
        self.assertIsNone(extract_verification([msg], recipient="hunter+demo@example.test"))

    def test_newest_message_wins(self):
        old = parse_message(EMAIL_LINK, 1)
        new = parse_message(EMAIL_CODE, 2)
        token = extract_verification([old, new], prefer="code")
        self.assertEqual(token.uid, 2)


class FileSourceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_incremental_poll(self):
        source = FileMailSource(self.dir)
        self.assertEqual(source.current_uid(), 0)
        first = self.dir / "01.eml"
        first.write_bytes(EMAIL_LINK)
        poller = MailPoller(source, poll_interval=0.01, timeout=2.0)
        token = poller.wait_for(expected_hosts=["acme.test"], start_uid=0)
        self.assertEqual(token.kind, "link")

    def test_waits_for_late_mail(self):
        source = FileMailSource(self.dir)
        poller = MailPoller(source, poll_interval=0.01, timeout=2.0)
        calls = {"n": 0}

        def sleeper(_seconds: float) -> None:
            calls["n"] += 1
            if calls["n"] == 2:
                (self.dir / "late.eml").write_bytes(EMAIL_CODE)

        poller._sleep = sleeper
        token = poller.wait_for(start_uid=0)
        self.assertEqual(token.value, "483920")

    def test_timeout_returns_none(self):
        source = FileMailSource(self.dir)
        poller = MailPoller(source, poll_interval=0.01, timeout=0.03)
        self.assertIsNone(poller.wait_for(start_uid=0))


class _FakeIMAP:
    last_select_readonly = None
    last_fetch_arg = None
    messages = {7: EMAIL_CODE}

    def __init__(self, host, port, timeout=None):
        self.host = host
        self.port = port

    def login(self, user, password):
        return ("OK", [b"logged in"])

    def select(self, mailbox, readonly=False):
        type(self).last_select_readonly = readonly
        return ("OK", [b"1"])

    def uid(self, command, *args):
        if command == "SEARCH":
            if args[-1] == "ALL":
                return ("OK", [b"7"])
            return ("OK", [b"7"])  # clamps n:* to the highest message
        if command == "FETCH":
            type(self).last_fetch_arg = args
            return ("OK", [(b"7 (UID 7 BODY[] {123}", self.messages[7]), b")"])
        return ("OK", [b""])

    def close(self):
        return ("OK", [])

    def logout(self):
        return ("BYE", [])


class ImapTests(unittest.TestCase):
    def test_readonly_and_peek(self):
        with mock.patch("reconflow.mailbox.imaplib.IMAP4_SSL", _FakeIMAP):
            source = ImapMailSource("imap.example.test", user="u", password="p")
            source.connect()
            self.assertTrue(_FakeIMAP.last_select_readonly)
            rows = source.fetch_since(6)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0].uid, 7)
            self.assertIn("BODY.PEEK[]", _FakeIMAP.last_fetch_arg[-1])
            source.close()

    def test_clamped_search_never_returns_old_message(self):
        with mock.patch("reconflow.mailbox.imaplib.IMAP4_SSL", _FakeIMAP):
            source = ImapMailSource("imap.example.test", user="u", password="p")
            self.assertEqual(source.fetch_since(7), [])

    def test_plaintext_remote_refused(self):
        with self.assertRaises(ValueError):
            ImapMailSource("imap.example.test", user="u", password="p", ssl=False)


if __name__ == "__main__":
    unittest.main()
