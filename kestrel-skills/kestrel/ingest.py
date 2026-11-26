"""Turn captured traffic into packet evidence, so the gate has something to check.

A packet validator is only as good as the records it inspects. Typing requests into
JSON by hand is where honesty dies: the excerpt gets paraphrased, the status gets
guessed, the second arm never happens. So this module reads what actually crossed
the wire — a HAR export, a `curl` line copied out of a terminal, or a raw file —
and produces request records with the response bytes and their hash.

Provenance is recorded on every record (`captured_via`, `captured_at`). A reviewer
can then tell a captured pair from a hand-typed one, which is exactly the
distinction a triager cares about and a model does not feel.

Scope is enforced here too: an out-of-scope host is refused at ingest, not at
report time.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import shlex
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from kestrel.scope import host_in_scope

EXCERPT_LIMIT = 1200

_SKIP_HEADERS = {
    "host",
    "content-length",
    "connection",
    "accept-encoding",
    "user-agent",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
}


class IngestError(ValueError):
    pass


@dataclass
class Capture:
    method: str
    url: str
    status: int | None = None
    request_headers: dict[str, str] | None = None
    request_body: str = ""
    response_excerpt: str = ""
    response_sha256: str = ""
    mime: str = ""
    source: str = ""

    def as_request(self, role: str, *, now: str | None = None) -> dict[str, Any]:
        record: dict[str, Any] = {
            "role": role,
            "method": self.method.upper(),
            "url": self.url,
            "status": self.status,
            "response_excerpt": self.response_excerpt,
            "response_sha256": self.response_sha256,
            "captured_via": self.source,
            "captured_at": now or datetime.now(UTC).isoformat(timespec="seconds"),
        }
        headers = {k: v for k, v in (self.request_headers or {}).items() if k.lower() not in _SKIP_HEADERS}
        if headers:
            record["request_headers"] = headers
        if self.request_body:
            record["request_body"] = self.request_body[:EXCERPT_LIMIT]
        if self.mime:
            record["mime"] = self.mime
        return record


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _excerpt(text: str) -> str:
    text = text.replace("\x00", "")
    return text[:EXCERPT_LIMIT]


# ------------------------------------------------------------------------- HAR
def har_captures(path: str | Path, *, url_contains: str = "") -> list[Capture]:
    data = json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    log = data.get("log") if isinstance(data, dict) else None
    entries = (log or {}).get("entries")
    if not isinstance(entries, list):
        raise IngestError(f"{path}: not a HAR file (no log.entries)")
    out: list[Capture] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        request = entry.get("request") or {}
        response = entry.get("response") or {}
        url = str(request.get("url", ""))
        if not url or (url_contains and url_contains not in url):
            continue
        content = response.get("content") or {}
        text = content.get("text") or ""
        if content.get("encoding") == "base64":
            try:
                text = base64.b64decode(text).decode("utf-8", errors="replace")
            except (ValueError, TypeError):
                text = ""
        body = request.get("postData") or {}
        headers = {str(h.get("name")): str(h.get("value")) for h in request.get("headers", []) if isinstance(h, dict)}
        out.append(
            Capture(
                method=str(request.get("method", "GET")),
                url=url,
                status=response.get("status"),
                request_headers=headers,
                request_body=str(body.get("text", "")),
                response_excerpt=_excerpt(text),
                response_sha256=_sha(text),
                mime=str(content.get("mimeType", "")),
                source=f"har:{Path(path).name}",
            )
        )
    return out


# ------------------------------------------------------------------------ curl
_CURL_VALUE_FLAGS = {
    "-X",
    "--request",
    "-H",
    "--header",
    "-d",
    "--data",
    "--data-raw",
    "--data-binary",
    "--data-urlencode",
    "-b",
    "--cookie",
    "-A",
    "--user-agent",
    "--url",
    "-o",
    "--output",
}


def parse_curl(text: str, *, status: int | None = None, response: str = "") -> Capture:
    """Parse a single ``curl`` command into a capture (response supplied separately)."""
    line = text.strip().rstrip("\\").strip()
    if line.startswith("$"):
        line = line[1:].strip()
    tokens = shlex.split(line)
    if not tokens or tokens[0] not in ("curl", "/usr/bin/curl"):
        raise IngestError("not a curl command")
    method = ""
    headers: dict[str, str] = {}
    body = ""
    url = ""
    i = 1
    while i < len(tokens):
        token = tokens[i]
        value = tokens[i + 1] if i + 1 < len(tokens) else ""
        if token in ("-X", "--request"):
            method = value.upper()
            i += 2
        elif token in ("-H", "--header"):
            key, _, val = value.partition(":")
            if key:
                headers[key.strip()] = val.strip()
            i += 2
        elif token in ("-d", "--data", "--data-raw", "--data-binary", "--data-urlencode"):
            body = value
            i += 2
        elif token in ("-b", "--cookie"):
            headers["Cookie"] = value
            i += 2
        elif token == "--url":
            url = value
            i += 2
        elif token.startswith("-"):
            i += 2 if token in _CURL_VALUE_FLAGS else 1
        else:
            url = token
            i += 1
    if not url:
        raise IngestError("no URL in the curl command")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return Capture(
        method=(method or ("POST" if body else "GET")),
        url=url,
        status=status,
        request_headers=headers,
        request_body=body,
        response_excerpt=_excerpt(response),
        response_sha256=_sha(response) if response else "",
        source="curl",
    )


# ------------------------------------------------------------------- raw http
def parse_raw_request(text: str, *, response: str = "", status: int | None = None) -> Capture:
    """Parse a raw request as pasted from Burp Repeater (request line + headers + body)."""
    lines = text.replace("\r\n", "\n").split("\n")
    if not lines or len(lines[0].split()) < 2:
        raise IngestError("first line is not a request line")
    method, target = lines[0].split()[0], lines[0].split()[1]
    headers: dict[str, str] = {}
    body_lines: list[str] = []
    in_body = False
    for line in lines[1:]:
        if in_body:
            body_lines.append(line)
            continue
        if not line.strip():
            in_body = True
            continue
        key, _, value = line.partition(":")
        headers[key.strip()] = value.strip()
    host = headers.get("Host", "")
    if not host:
        raise IngestError("raw request has no Host header; cannot resolve the URL")
    url = target if target.startswith(("http://", "https://")) else f"https://{host}{target}"
    return Capture(
        method=method,
        url=url,
        status=status,
        request_headers=headers,
        request_body="\n".join(body_lines).strip(),
        response_excerpt=_excerpt(response),
        response_sha256=_sha(response) if response else "",
        source="raw",
    )


# --------------------------------------------------------------------- ingest
@dataclass
class IngestResult:
    added: int = 0
    skipped: list[str] | None = None

    def __post_init__(self) -> None:
        self.skipped = self.skipped or []

    def as_dict(self) -> dict[str, Any]:
        return {"added": self.added, "skipped": self.skipped}


def ingest(
    packet_data: dict[str, Any],
    captures: list[Capture],
    *,
    role: str,
    in_scope: list[str] | None = None,
    out_of_scope: list[str] | None = None,
    limit: int | None = None,
    require_response: bool = True,
) -> IngestResult:
    """Append captures as packet requests, refusing out-of-scope or empty ones."""
    result = IngestResult()
    evidence = packet_data.setdefault("evidence", {})
    requests = evidence.setdefault("requests", [])
    existing = {(r.get("role"), r.get("method"), r.get("url")) for r in requests if isinstance(r, dict)}

    for capture in captures:
        if limit is not None and result.added >= limit:
            result.skipped.append("limit reached")
            break
        if require_response and not capture.response_excerpt and not capture.response_sha256:
            result.skipped.append(f"{capture.method} {capture.url}: no response captured")
            continue
        if in_scope:
            allowed, why = host_in_scope(capture.url, in_scope, out_of_scope or [])
            if not allowed:
                result.skipped.append(f"{capture.url}: {why}")
                continue
        key = (role, capture.method.upper(), capture.url)
        if key in existing:
            result.skipped.append(f"{capture.url}: already in the packet as {role}")
            continue
        requests.append(capture.as_request(role))
        existing.add(key)
        result.added += 1
    return result


def summary(result: IngestResult, *, role: str, packet_id: str = "") -> str:
    lines = [f"ingested {result.added} request(s) as role={role} into {packet_id or 'packet'}"]
    for reason in result.skipped[:10]:
        lines.append(f"  skipped: {reason}")
    if result.added:
        lines.append("  next: re-seal (`kestrel packet seal <file>`) then `kestrel packet check <file>`")
    return "\n".join(lines)


_CLAIM_HINT = re.compile(r"^(GET|POST|PUT|PATCH|DELETE)\s", re.I)


def looks_like_curl(text: str) -> bool:
    return text.strip().lstrip("$ ").startswith("curl")


def looks_like_raw(text: str) -> bool:
    return bool(_CLAIM_HINT.match(text.strip()))
