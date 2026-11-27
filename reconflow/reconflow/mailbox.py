"""Deterministic mailbox reader for signup/login verification.

No LLM touches the inbox. The poller opens the mailbox read-only
(``EXAMINE`` / ``BODY.PEEK[]``), extracts the first verification link or OTP with
fixed regular expressions, and returns a typed token. Gmail works through the
same IMAP path with an app password; the built-in file source makes the whole
flow testable and replayable offline.
"""
from __future__ import annotations

import hashlib
import imaplib
import re
import time
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from .core import normalize_host, utcnow

LINK_RE = re.compile(r"https?://[^\s<>\"'()\[\]]+", re.I)
CODE_RE = re.compile(r"(?<!\d)(\d{6})(?!\d)")
CODE_CONTEXT = re.compile(r"(?:code|otp|one[- ]time|verification|verify|pin)", re.I)
VERIFY_HINTS = re.compile(
    r"(?:verify|confirm|activate|validation|validate|magic|token|signin|sign-in|login|reset|unlock)",
    re.I,
)


@dataclass(slots=True)
class Message:
    """One parsed email; bodies are already text (plain preferred)."""

    uid: int
    subject: str
    sender: str
    recipients: str
    text: str
    message_id: str = ""
    date: str = ""

    def digest(self) -> str:
        raw = f"{self.message_id}|{self.subject}|{self.text[:4096]}".encode("utf-8", errors="replace")
        return hashlib.sha256(raw).hexdigest()


@dataclass(slots=True)
class Verification:
    """A token extracted from mail; ``value`` is the secret needed by the flow."""

    kind: str
    value: str
    uid: int
    subject: str = ""
    sender: str = ""
    message_id: str = ""
    extracted_at: str = field(default_factory=utcnow)

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "value": self.value,
            "uid": self.uid,
            "subject": self.subject,
            "sender": self.sender,
            "message_id": self.message_id,
            "extracted_at": self.extracted_at,
        }

    def public(self) -> dict[str, Any]:
        data = self.as_dict()
        data["value"] = "[REDACTED]"
        return data


def _html_to_text(html: str) -> str:
    import html as html_module

    text = re.sub(r"(?is)<(script|style).*?</\1>", " ", html)
    # Keep anchor targets: the verification token usually lives in href, not text.
    text = re.sub(r"(?is)<a\b[^>]*\bhref=[\"\x27]([^\"\x27]+)[\"\x27][^>]*>", r" \1 ", text)
    text = re.sub(r"(?i)<br\s*/?>", "\n", text)
    text = re.sub(r"(?i)</p>", "\n", text)
    text = re.sub(r"<[^>]+>", " ", text)
    return html_module.unescape(text)


def _message_text(msg: Any) -> str:
    if msg.is_multipart():
        plain: list[str] = []
        markup: list[str] = []
        for part in msg.walk():
            kind = part.get_content_type()
            if part.get_content_disposition() == "attachment":
                continue
            if kind == "text/plain":
                plain.append(part.get_content())
            elif kind == "text/html":
                markup.append(part.get_content())
        if plain:
            return "\n".join(plain)
        if markup:
            return _html_to_text("\n".join(markup))
        return ""
    body = msg.get_content()
    if msg.get_content_type() == "text/html":
        return _html_to_text(body)
    return body


def parse_message(raw: bytes, uid: int) -> Message:
    """Parse RFC822 bytes into a :class:`Message` without touching flags."""
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    try:
        text = _message_text(msg)
    except (LookupError, UnicodeDecodeError, KeyError):
        text = ""
    return Message(
        uid=uid,
        subject=str(msg.get("subject", "")),
        sender=str(msg.get("from", "")),
        recipients=str(msg.get("to", "")),
        text=text,
        message_id=str(msg.get("message-id", "")),
        date=str(msg.get("date", "")),
    )


class MailSource(Protocol):
    def current_uid(self) -> int: ...

    def fetch_since(self, uid: int) -> list[Message]: ...

    def close(self) -> None: ...


class ImapMailSource:
    """Read-only IMAP client (Gmail included)."""

    def __init__(
        self,
        host: str,
        *,
        port: int = 993,
        user: str,
        password: str,
        mailbox: str = "INBOX",
        ssl: bool = True,
        timeout: float = 30.0,
        allow_plaintext_localhost: bool = False,
    ) -> None:
        if not ssl and not (allow_plaintext_localhost and host in ("127.0.0.1", "localhost", "::1")):
            raise ValueError("refusing plaintext IMAP to a non-local host")
        self.host = host
        self.port = int(port)
        self.user = user
        self.password = password
        self.mailbox = mailbox
        self.ssl = ssl
        self.timeout = timeout
        self._conn: imaplib.IMAP4 | None = None

    def connect(self) -> "ImapMailSource":
        if self._conn is not None:
            return self
        if self.ssl:
            conn: imaplib.IMAP4 = imaplib.IMAP4_SSL(self.host, self.port, timeout=self.timeout)
        else:
            conn = imaplib.IMAP4(self.host, self.port, timeout=self.timeout)
        try:
            conn.login(self.user, self.password)
            status, _ = conn.select(self.mailbox, readonly=True)
            if status != "OK":
                raise OSError(f"IMAP SELECT {self.mailbox} failed: {status}")
        except Exception:
            try:
                conn.logout()
            except Exception:
                pass
            raise
        self._conn = conn
        return self

    def _require(self) -> imaplib.IMAP4:
        if self._conn is None:
            self.connect()
        assert self._conn is not None
        return self._conn

    def current_uid(self) -> int:
        conn = self._require()
        if hasattr(conn, "status"):
            try:
                status, data = conn.status(self.mailbox, "(UIDNEXT)")
                if status == "OK" and data and data[0]:
                    raw = data[0] if isinstance(data[0], (bytes, bytearray)) else str(data[0]).encode()
                    match = re.search(rb"UIDNEXT\s+(\d+)", raw, re.IGNORECASE)
                    if match:
                        return max(0, int(match.group(1)) - 1)
            except Exception:
                pass
        status, data = conn.uid("SEARCH", None, "ALL")
        if status != "OK" or not data or data[0] is None:
            return 0
        ids = [int(part) for part in bytes(data[0]).split() if part.isdigit()]
        return max(ids) if ids else 0

    def fetch_since(self, uid: int, *, batch_size: int = 50) -> list[Message]:
        conn = self._require()
        start = max(1, int(uid) + 1)
        status, data = conn.uid("SEARCH", None, f"UID {start}:*")
        if status != "OK" or not data or data[0] is None:
            return []
        ids = sorted(int(part) for part in bytes(data[0]).split() if part.isdigit())
        # IMAP clamps "n:*" to the highest message, so filter explicitly.
        ids = [mid for mid in ids if mid > uid]
        if not ids:
            return []
        messages: list[Message] = []
        step = max(1, int(batch_size))
        for offset in range(0, len(ids), step):
            chunk = ids[offset : offset + step]
            seq = ",".join(str(mid) for mid in chunk)
            status, rows = conn.uid("FETCH", seq, "(BODY.PEEK[])")
            if status != "OK" or not rows:
                continue
            fallback_idx = 0
            for row in rows:
                if not (isinstance(row, tuple) and len(row) >= 2 and isinstance(row[1], (bytes, bytearray))):
                    continue
                raw = bytes(row[1])
                if not raw:
                    continue
                header = bytes(row[0]) if isinstance(row[0], (bytes, bytearray)) else str(row[0]).encode()
                m_uid = re.search(rb"\bUID\s+(\d+)", header, re.IGNORECASE)
                if m_uid:
                    mid = int(m_uid.group(1))
                elif fallback_idx < len(chunk):
                    mid = chunk[fallback_idx]
                else:
                    mid = chunk[-1]
                fallback_idx += 1
                if mid > uid:
                    messages.append(parse_message(raw, mid))
        messages.sort(key=lambda m: m.uid)
        return messages

    def close(self) -> None:
        conn, self._conn = self._conn, None
        if conn is None:
            return
        try:
            conn.close()
        except Exception:
            pass
        try:
            conn.logout()
        except Exception:
            pass


class FileMailSource:
    """Read ``*.eml`` files from a directory; uids are stable per file name."""

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory).expanduser()
        self._uids: dict[str, int] = {}
        self._next = 1

    def _ordered(self) -> list[Path]:
        if not self.directory.is_dir():
            return []
        files = [p for p in self.directory.iterdir() if p.is_file() and p.suffix.lower() in (".eml", ".mail", ".txt")]
        return sorted(files, key=lambda p: (p.stat().st_mtime_ns, p.name))

    def _assign(self) -> list[tuple[Path, int]]:
        out: list[tuple[Path, int]] = []
        for path in self._ordered():
            key = path.name
            if key not in self._uids:
                self._uids[key] = self._next
                self._next += 1
            out.append((path, self._uids[key]))
        return out

    def current_uid(self) -> int:
        rows = self._assign()
        return max((uid for _, uid in rows), default=0)

    def fetch_since(self, uid: int) -> list[Message]:
        out: list[Message] = []
        for path, file_uid in self._assign():
            if file_uid <= uid:
                continue
            try:
                out.append(parse_message(path.read_bytes(), file_uid))
            except OSError:
                continue
        return out

    def close(self) -> None:
        return None


def extract_verification(
    messages: list[Message],
    *,
    expected_hosts: list[str] | tuple[str, ...] = (),
    recipient: str = "",
    prefer: str = "link",
) -> Verification | None:
    """Extract one token deterministically from newest to oldest message.

    Links on ``expected_hosts`` win; tracking/unsubscribe links are dropped.
    A six digit OTP is returned only when no usable link exists.
    """
    hosts = [normalize_host(h) for h in expected_hosts if normalize_host(h)]
    recipient_l = (recipient or "").strip().lower()
    ordered = sorted(messages, key=lambda m: m.uid, reverse=True)
    code_fallback: Verification | None = None
    for msg in ordered:
        if recipient_l and recipient_l not in (msg.recipients or "").lower():
            continue
        links = [link.rstrip(".,;:") for link in LINK_RE.findall(msg.text or "")]
        usable: list[tuple[int, str]] = []
        for link in links:
            lower = link.lower()
            if any(bad in lower for bad in ("unsubscribe", "/preferences", "/privacy", "mailto:")):
                continue
            host = normalize_host(urlsplit(link).hostname or "")
            if hosts and not any(host == h or host.endswith("." + h) for h in hosts):
                continue
            score = 2 if VERIFY_HINTS.search(link) else 0
            score += 1 if hosts else 0
            usable.append((score, link))
        if usable and prefer == "link":
            usable.sort(key=lambda item: item[0], reverse=True)
            return Verification("link", usable[0][1], msg.uid, msg.subject, msg.sender, msg.message_id)
        if code_fallback is None:
            for match in CODE_RE.finditer(msg.text or ""):
                window = (msg.text or "")[max(0, match.start() - 80): match.end() + 80]
                if CODE_CONTEXT.search(window):
                    code_fallback = Verification("code", match.group(1), msg.uid, msg.subject, msg.sender, msg.message_id)
                    break
    return code_fallback


class MailPoller:
    """Poll a source for a verification token with a hard wall-clock deadline."""

    def __init__(
        self,
        source: MailSource,
        *,
        poll_interval: float = 5.0,
        timeout: float = 180.0,
        sleeper: Any = time.sleep,
        clock: Any = time.monotonic,
    ) -> None:
        self.source = source
        self.poll_interval = max(0.05, float(poll_interval))
        self.timeout = max(0.0, float(timeout))
        self._sleep = sleeper
        self._clock = clock

    def wait_for(
        self,
        *,
        expected_hosts: list[str] | tuple[str, ...] = (),
        recipient: str = "",
        start_uid: int | None = None,
        prefer: str = "link",
    ) -> Verification | None:
        baseline = self.source.current_uid() if start_uid is None else int(start_uid)
        deadline = self._clock() + self.timeout
        seen: set[str] = set()
        while True:
            for msg in self.source.fetch_since(baseline):
                baseline = max(baseline, msg.uid)
                digest = msg.digest()
                if digest in seen:
                    continue
                seen.add(digest)
                token = extract_verification([msg], expected_hosts=expected_hosts, recipient=recipient, prefer=prefer)
                if token is not None:
                    return token
            if self._clock() >= deadline:
                return None
            self._sleep(min(self.poll_interval, max(0.0, deadline - self._clock())))


__all__ = [
    "FileMailSource",
    "ImapMailSource",
    "MailPoller",
    "MailSource",
    "Message",
    "Verification",
    "extract_verification",
    "parse_message",
]
