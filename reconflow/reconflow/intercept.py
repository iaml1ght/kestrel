"""Pull real proxy history from Burp/Caido and import exported captures.

The gatekeeper only sees traffic that traverses it. A tester who already has
Burp or Caido open has history the evidence chain needs, so this module pulls
it through MCP or imports the export formats those tools emit, then normalises
every exchange to the same JSONL record the gatekeeper writes. Imported bodies
keep their SHA-256 so packet evidence still verifies; headers are redacted at
rest with the same fingerprinting scheme; IDs are deterministic so re-importing
a capture does not duplicate evidence.
"""
from __future__ import annotations

import base64
import email.utils
import hashlib
import json
import os
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit, urlunsplit

from .core import utcnow
from .gatekeeper import redact_headers_at_rest
from .mcp_client import MCPClient, MCPError

MAX_FILE_BYTES = 128 * 1024 * 1024
MAX_BODY_BYTES = 8 * 1024 * 1024
MAX_RECORDS = 50_000
MAX_ITEMS = 100_000
HISTORY_HINTS = ("proxy", "history", "http", "request", "traffic", "sitemap", "intercept")
HISTORY_EXCLUDES = ("send", "repeater", "intruder", "scan", "collaborator", "create", "delete", "issue")


class InterceptError(ValueError):
    """A capture cannot be normalized, or a pull failed."""


def _decode_text(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace")


def _read_bytes(source: str | Path | bytes) -> bytes:
    if isinstance(source, bytes):
        raw = source
    else:
        text = str(source)
        head = text.lstrip("\ufeff \t\r\n")[:1]
        if head in ("{", "[", "<"):
            raw = text.encode("utf-8")
        else:
            path = Path(text).expanduser()
            if not path.is_file():
                raise InterceptError(f"file not found: {path}")
            if path.stat().st_size > MAX_FILE_BYTES:
                raise InterceptError(f"{path} exceeds {MAX_FILE_BYTES} bytes")
            raw = path.read_bytes()
    if len(raw) > MAX_FILE_BYTES:
        raise InterceptError(f"input exceeds {MAX_FILE_BYTES} bytes")
    return raw


def _normalise_timestamp(value: Any) -> str:
    if value in (None, ""):
        return utcnow()
    if isinstance(value, (int, float)):
        seconds = float(value)
        if seconds > 10_000_000_000:
            seconds /= 1000.0
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            return utcnow()
    text = str(value).strip()
    if not text:
        return utcnow()
    if text.isdigit():
        return _normalise_timestamp(int(text))
    candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(candidate)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat()
    except ValueError:
        pass
    try:
        parsed = email.utils.parsedate_to_datetime(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat()
    except (TypeError, ValueError):
        pass
    for fmt in ("%a %b %d %H:%M:%S %Z %Y", "%a %b %d %H:%M:%S %Y"):
        try:
            parsed = datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
            return parsed.isoformat()
        except ValueError:
            continue
    return utcnow()


def _normalise_headers(value: Any) -> dict[str, str]:
    if not value:
        return {}
    if isinstance(value, dict):
        out: dict[str, str] = {}
        for key, item in value.items():
            name = str(key).strip()
            if not name:
                continue
            if isinstance(item, (list, tuple)):
                rendered = ", ".join(str(part) for part in item)
            else:
                rendered = str(item)
            out[name] = rendered if name not in out else out[name] + "\n" + rendered
        return out
    if isinstance(value, (list, tuple)):
        out = {}
        for entry in value:
            if isinstance(entry, dict):
                name = str(entry.get("name") or entry.get("key") or "").strip()
                if name:
                    out[name] = str(entry.get("value") if entry.get("value") is not None else "")
            elif isinstance(entry, (list, tuple)) and len(entry) >= 2:
                name = str(entry[0]).strip()
                if name:
                    out[name] = str(entry[1])
            elif isinstance(entry, str):
                name, sep, item = entry.partition(":")
                if sep and name.strip():
                    out[name.strip()] = item.strip()
        return out
    return {}


def _split_head_body(raw: bytes) -> tuple[bytes, bytes]:
    marker = raw.find(b"\r\n\r\n")
    if marker >= 0:
        return raw[:marker], raw[marker + 4 :]
    marker = raw.find(b"\n\n")
    if marker >= 0:
        return raw[:marker], raw[marker + 2 :]
    return raw, b""


def _parse_header_block(block: bytes) -> dict[str, str]:
    headers: dict[str, str] = {}
    last = ""
    for line in _decode_text(block).splitlines():
        if line[:1] in (" ", "\t") and last:
            headers[last] += " " + line.strip()
            continue
        name, sep, item = line.partition(":")
        if not sep:
            continue
        name = name.strip()
        if not name:
            continue
        rendered = item.strip()
        if name in headers:
            headers[name] += "\n" + rendered
        else:
            headers[name] = rendered
        last = name
    return headers


def parse_raw_request(raw: bytes | str, *, scheme: str = "") -> tuple[str, str, dict[str, str]]:
    """Return (method, absolute URL, headers) from an HTTP request capture."""
    blob = raw.encode("utf-8") if isinstance(raw, str) else raw
    head, _body = _split_head_body(blob)
    lines = _decode_text(head).splitlines()
    if not lines:
        raise InterceptError("empty raw HTTP request")
    parts = lines[0].split()
    if len(parts) < 2:
        raise InterceptError("malformed HTTP request line")
    method, target = parts[0].upper(), parts[1]
    headers = _parse_header_block(b"\r\n".join(line.encode("utf-8") for line in lines[1:]))
    if target.startswith(("http://", "https://")):
        return method, target, headers
    host = headers.get("Host") or headers.get("host") or ""
    if not host:
        raise InterceptError("raw request has neither absolute URL nor Host header")
    chosen = scheme or ""
    if not chosen:
        if host.endswith(":443"):
            chosen = "https"
        else:
            chosen = "http"
    path = target if target.startswith("/") else "/" + target
    return method, f"{chosen}://{host}{path}", headers


def parse_raw_response(raw: bytes | str) -> tuple[int, dict[str, str], bytes]:
    """Return (status, headers, body bytes) from an HTTP response capture."""
    blob = raw.encode("utf-8") if isinstance(raw, str) else raw
    head, body = _split_head_body(blob)
    lines = _decode_text(head).splitlines()
    if not lines:
        raise InterceptError("empty raw HTTP response")
    parts = lines[0].split()
    if len(parts) < 2 or not parts[0].startswith("HTTP/"):
        raise InterceptError("raw response does not start with an HTTP status line")
    try:
        status = int(parts[1])
    except ValueError as exc:
        raise InterceptError(f"invalid HTTP status {parts[1]!r}") from exc
    headers = _parse_header_block(b"\r\n".join(line.encode("utf-8") for line in lines[1:]))
    return status, headers, body


def parse_raw_pair(
    request: bytes | str,
    response: bytes | str,
    *,
    scheme: str = "",
    timestamp: Any = "",
) -> dict[str, Any]:
    method, url, req_headers = parse_raw_request(request, scheme=scheme)
    status, resp_headers, body = parse_raw_response(response)
    return build_exchange(
        method=method,
        url=url,
        status=status,
        request_headers=req_headers,
        response_headers=resp_headers,
        response_body=body,
        timestamp=timestamp,
        source="raw",
    )


def parse_raw_http(raw: bytes | str) -> dict[str, Any]:
    """Parse a combined request-then-response capture (as copied from Burp)."""
    blob = raw.encode("utf-8") if isinstance(raw, str) else raw
    request_head, rest = _split_head_body(blob)
    if request_head.startswith(b"HTTP/"):
        raise InterceptError("capture contains a response but no request")
    marker = rest.find(b"HTTP/")
    if marker < 0:
        raise InterceptError("capture has no HTTP response after the request")
    request_raw = request_head + b"\r\n\r\n" + rest[:marker].rstrip(b"\r\n")
    response_raw = rest[marker:]
    return parse_raw_pair(request_raw, response_raw)


def build_exchange(
    *,
    method: str,
    url: str,
    status: int | str | None = None,
    request_headers: Any = None,
    response_headers: Any = None,
    response_body: bytes | str = b"",
    timestamp: Any = "",
    source: str = "import",
    source_id: str = "",
    max_body: int = MAX_BODY_BYTES,
) -> dict[str, Any]:
    """Build one gatekeeper-schema exchange with a deterministic ID."""
    parts = urlsplit(str(url or "").strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise InterceptError(f"not an absolute http(s) URL: {url!r}")
    body = response_body.encode("utf-8") if isinstance(response_body, str) else bytes(response_body)
    if len(body) > max_body:
        raise InterceptError(f"response body of {len(body)} bytes exceeds {max_body}")
    status_number = 0
    try:
        if status is not None and str(status).strip():
            status_number = int(status)
    except (TypeError, ValueError):
        status_number = 0
    if not 0 <= status_number <= 999:
        status_number = 0
    ts = _normalise_timestamp(timestamp)
    identity_ts = "" if timestamp in (None, "") else ts
    body_hash = hashlib.sha256(body).hexdigest()
    host = parts.hostname or ""
    identity = "|".join([
        source, str(source_id or ""), method.upper(), parts.geturl(), str(status_number),
        identity_ts, body_hash,
    ])
    exchange_id = "ex-" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:12]
    return {
        "id": exchange_id,
        "timestamp": ts,
        "method": method.upper() or "GET",
        "url": urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, "")),
        "host": host,
        "status": status_number,
        "request_headers": redact_headers_at_rest(_normalise_headers(request_headers)),
        "response_headers": redact_headers_at_rest(_normalise_headers(response_headers)),
        "response_body": body.decode("utf-8", errors="replace"),
        "response_sha256": body_hash,
        "response_len": len(body),
    }


@dataclass(slots=True)
class ImportResult:
    records: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    skipped: int = 0
    source: str = ""
    _ids: set[str] = field(default_factory=set, repr=False)

    def add(self, record: dict[str, Any]) -> bool:
        exchange_id = str(record.get("id") or "")
        if not exchange_id or exchange_id in self._ids:
            self.skipped += 1
            return False
        if len(self.records) >= MAX_RECORDS:
            return False
        self._ids.add(exchange_id)
        self.records.append(record)
        return True

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "records": len(self.records),
            "skipped": self.skipped,
            "warnings": list(self.warnings),
        }


def _response_body(response: dict[str, Any]) -> tuple[bytes, str]:
    content = response.get("content")
    if isinstance(content, dict):
        text = content.get("text")
        encoding = str(content.get("encoding") or "").lower()
        if text is not None:
            if encoding == "base64":
                try:
                    return base64.b64decode(str(text), validate=False), encoding
                except (ValueError, TypeError) as exc:
                    raise InterceptError(f"invalid base64 response body: {exc}") from exc
            return str(text).encode("utf-8"), encoding
    for key in ("body", "response_body", "responseBody", "data"):
        value = response.get(key)
        if isinstance(value, bytes):
            return value, ""
        if isinstance(value, str):
            return value.encode("utf-8"), ""
    return b"", ""


def _timestamp_from(item: dict[str, Any], request: dict[str, Any], response: dict[str, Any]) -> Any:
    for container in (item, request, response):
        for key in ("timestamp", "time", "startedDateTime", "started_at", "createdAt", "created_at", "date"):
            if container.get(key) not in (None, ""):
                return container[key]
    return ""


def _source_id(item: dict[str, Any], request: dict[str, Any]) -> str:
    for container in (item, request):
        for key in ("id", "uuid", "requestId", "request_id"):
            if container.get(key) not in (None, ""):
                return str(container[key])
    return ""


def _record_from_item(item: dict[str, Any], *, source: str, index: int) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise InterceptError(f"item {index} is not an object")
    request = item.get("request") if isinstance(item.get("request"), dict) else {}
    response = item.get("response") if isinstance(item.get("response"), dict) else {}
    method = str(
        item.get("method") or request.get("method") or item.get("requestMethod") or "GET"
    ).upper()
    url = str(
        item.get("url") or request.get("url") or request.get("uri") or request.get("href") or ""
    )
    request_headers = (
        item.get("request_headers") or item.get("req_headers") or item.get("requestHeaders")
        or request.get("headers")
    )
    response_headers = (
        item.get("response_headers") or item.get("resp_headers") or item.get("responseHeaders")
        or response.get("headers")
    )
    status = (
        item.get("status") if item.get("status") is not None else
        item.get("statusCode") if item.get("statusCode") is not None else
        response.get("status") if response.get("status") is not None else
        response.get("statusCode") if response.get("statusCode") is not None else
        response.get("code")
    )
    body: bytes = b""
    timestamp = _timestamp_from(item, request, response)
    source_id = _source_id(item, request)
    raw_request = ""
    if isinstance(item.get("request"), str):
        raw_request = item["request"]
    elif isinstance(item.get("raw_request"), str):
        raw_request = item["raw_request"]
    elif isinstance(request.get("raw"), str):
        raw_request = request["raw"]
    if not url and raw_request and not raw_request.lstrip().startswith(("HTTP/", "{")):
        try:
            method, url, parsed_headers = parse_raw_request(raw_request)
            request_headers = request_headers or parsed_headers
        except InterceptError as exc:
            raise InterceptError(f"item {index}: {exc}") from exc
    if not url:
        raise InterceptError(f"item {index} has no URL")
    raw_response = ""
    if isinstance(item.get("response"), str):
        raw_response = item["response"]
    elif isinstance(item.get("raw_response"), str):
        raw_response = item["raw_response"]
    elif isinstance(response.get("raw"), str):
        raw_response = response["raw"]
    if raw_response:
        if raw_response.lstrip().startswith("HTTP/"):
            status, parsed_headers, body = parse_raw_response(raw_response)
            response_headers = parsed_headers
        else:
            body = raw_response.encode("utf-8")
    elif response:
        body, _encoding = _response_body(response)
    else:
        for key in ("response_body", "responseBody", "body"):
            value = item.get(key)
            if isinstance(value, bytes):
                body = value
                break
            if isinstance(value, str) and key != "body":
                body = value.encode("utf-8")
                break
    return build_exchange(
        method=method,
        url=url,
        status=status if status is not None else 0,
        request_headers=request_headers,
        response_headers=response_headers,
        response_body=body,
        timestamp=timestamp,
        source=source,
        source_id=source_id,
    )


def _extract_items(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in ("requests", "items", "history", "exchanges", "entries", "results", "data"):
            value = payload.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
            if isinstance(value, dict):
                nested = _extract_items(value)
                if nested:
                    return nested
        if any(key in payload for key in ("url", "method", "request", "response")):
            return [payload]
    return []


def import_generic(source: str | Path | bytes | dict[str, Any] | list[Any], *, source_name: str = "json") -> ImportResult:
    """Import a generic JSON/JSONL proxy export using field aliases."""
    if isinstance(source, (dict, list)):
        payload = source
    else:
        raw = _read_bytes(source)
        text = _decode_text(raw)
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            payload = None
            result = ImportResult(source=source_name)
            for line_number, line in enumerate(text.splitlines(), 1):
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError as exc:
                    result.warnings.append(f"line {line_number}: {exc}")
                    continue
                for item in _extract_items(row):
                    try:
                        record = _record_from_item(item, source=source_name, index=line_number)
                    except InterceptError as exc:
                        result.warnings.append(str(exc))
                        result.skipped += 1
                        continue
                    result.add(record)
            if not result.records and not result.warnings:
                raise InterceptError("input is neither JSON nor JSONL")
            return result
    result = ImportResult(source=source_name)
    for index, item in enumerate(_extract_items(payload)):
        try:
            record = _record_from_item(item, source=source_name, index=index)
        except InterceptError as exc:
            result.warnings.append(str(exc))
            result.skipped += 1
            continue
        result.add(record)
    if not result.records and not result.warnings:
        raise InterceptError("no request/response objects found in JSON")
    return result


def import_har(source: str | Path | bytes | dict[str, Any]) -> ImportResult:
    """Import a HAR 1.2 archive."""
    if isinstance(source, dict):
        payload = source
    else:
        try:
            payload = json.loads(_decode_text(_read_bytes(source)))
        except json.JSONDecodeError as exc:
            raise InterceptError(f"HAR is not valid JSON: {exc}") from exc
    entries = ((payload.get("log") or {}).get("entries")) if isinstance(payload, dict) else None
    if not isinstance(entries, list):
        raise InterceptError("HAR has no log.entries array")
    result = ImportResult(source="har")
    for index, entry in enumerate(entries[:MAX_ITEMS]):
        if not isinstance(entry, dict):
            result.skipped += 1
            continue
        try:
            request = entry.get("request") or {}
            response = entry.get("response") or {}
            body, _encoding = _response_body(response)
            record = build_exchange(
                method=str(request.get("method") or "GET"),
                url=str(request.get("url") or ""),
                status=response.get("status"),
                request_headers=request.get("headers"),
                response_headers=response.get("headers"),
                response_body=body,
                timestamp=entry.get("startedDateTime") or "",
                source="har",
                source_id=str(entry.get("pageref") or ""),
            )
        except InterceptError as exc:
            result.warnings.append(f"entries[{index}]: {exc}")
            result.skipped += 1
            continue
        result.add(record)
    return result


def _tag(element: ET.Element) -> str:
    return element.tag.rsplit("}", 1)[-1] if "}" in element.tag else element.tag


def _looks_like_http_request(raw: str) -> bool:
    first = raw.splitlines()[0] if raw.splitlines() else ""
    parts = first.split()
    return len(parts) >= 3 and parts[0].isalpha() and parts[2].startswith("HTTP/")


def import_burp_xml(source: str | Path | bytes) -> ImportResult:
    """Import Burp Suite XML export (base64 bodies handled, DTD rejected)."""
    raw = _read_bytes(source)
    prefix = raw[:8192].lower()
    if b"<!doctype" in prefix or b"<!entity" in prefix:
        raise InterceptError("Burp XML contains a DTD/ENTITY declaration; refusing to parse")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise InterceptError(f"Burp XML is not well-formed: {exc}") from exc
    if _tag(root) not in ("items", "burp"):
        raise InterceptError(f"root element is {_tag(root)!r}, expected items")
    result = ImportResult(source="burp")
    items = [element for element in root.iter() if _tag(element) == "item"]
    for index, element in enumerate(items[:MAX_ITEMS]):
        children = {_tag(child): child for child in element}
        try:
            url_element = children.get("url")
            protocol = ""
            host = ""
            port = ""
            path = "/"
            if url_element is not None:
                for child in url_element:
                    key = _tag(child)
                    if key == "protocol":
                        protocol = (child.text or "").strip()
                    elif key == "host":
                        host = (child.text or "").strip()
                        host = host or str(child.get("ip") or "")
                    elif key == "port":
                        port = (child.text or "").strip()
                    elif key == "path":
                        path = (child.text or "/").strip() or "/"
            method = (children.get("method").text if children.get("method") is not None else "GET") or "GET"
            status_text = children.get("status").text if children.get("status") is not None else ""
            request_headers: Any = None
            request_raw = ""
            request_element = children.get("request")
            if request_element is not None and request_element.text:
                request_raw = request_element.text
                if str(request_element.get("base64") or "").lower() == "true":
                    try:
                        request_raw = base64.b64decode(request_raw).decode("utf-8", errors="replace")
                    except (ValueError, TypeError) as exc:
                        raise InterceptError(f"invalid base64 request: {exc}") from exc
                if _looks_like_http_request(request_raw):
                    parsed_method, parsed_url, request_headers = parse_raw_request(request_raw, scheme=protocol)
                    method = parsed_method
                    parts = urlsplit(parsed_url)
                    host = parts.hostname or host
                    port = str(parts.port) if parts.port else port
                    path = urlunsplit(("", "", parts.path or "/", parts.query, ""))
            response_headers: Any = None
            body: bytes = b""
            response_element = children.get("response")
            if response_element is not None and response_element.text:
                if str(response_element.get("base64") or "").lower() == "true":
                    try:
                        decoded = base64.b64decode(response_element.text, validate=False)
                    except (ValueError, TypeError) as exc:
                        raise InterceptError(f"invalid base64 response: {exc}") from exc
                    if decoded.lstrip().startswith(b"HTTP/"):
                        parsed_status, response_headers, body = parse_raw_response(decoded)
                        status_text = str(parsed_status)
                    else:
                        body = decoded
                else:
                    response_raw = response_element.text
                    if response_raw.lstrip().startswith("HTTP/"):
                        parsed_status, response_headers, body = parse_raw_response(response_raw)
                        status_text = str(parsed_status)
                    else:
                        body = response_raw.encode("utf-8")
            if not host:
                raise InterceptError(f"item {index} has no host")
            scheme = protocol or ("https" if port == "443" else "http")
            netloc = host if not port or (scheme == "http" and port == "80") or (scheme == "https" and port == "443") else f"{host}:{port}"
            url = f"{scheme}://{netloc}" + (path if path.startswith("/") else "/" + path)
            record = build_exchange(
                method=method,
                url=url,
                status=status_text,
                request_headers=request_headers,
                response_headers=response_headers,
                response_body=body,
                timestamp=children.get("time").text if children.get("time") is not None else "",
                source="burp",
                source_id=str(element.get("id") or ""),
            )
        except InterceptError as exc:
            result.warnings.append(f"item {index}: {exc}")
            result.skipped += 1
            continue
        result.add(record)
    if not result.records and not result.warnings:
        result.warnings.append("no <item> entries found")
    return result


def import_auto(source: str | Path | bytes) -> ImportResult:
    """Detect Burp XML, HAR, generic JSON, or JSONL and import it."""
    raw = _read_bytes(source)
    text = _decode_text(raw)
    stripped = text.lstrip("\ufeff \t\r\n")
    if stripped.startswith("<"):
        return import_burp_xml(raw)
    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError:
        result = import_generic(raw)
        if not result.records:
            detail = "; ".join(result.warnings[:3]) or "no exchange objects found"
            raise InterceptError(f"capture contained no parseable exchanges: {detail}")
        return result
    if isinstance(payload, dict) and isinstance((payload.get("log") or {}), dict):
        if isinstance((payload.get("log") or {}).get("entries"), list):
            return import_har(payload)
    result = import_generic(payload)
    result.source = "json"
    if not result.records:
        detail = "; ".join(result.warnings[:3]) or "no exchange objects found"
        raise InterceptError(f"capture contained no parseable exchanges: {detail}")
    return result


def write_exchanges(
    path: str | Path,
    records: Iterable[dict[str, Any]],
    *,
    append: bool = True,
) -> dict[str, Any]:
    """Append exchanges with 0600 permissions, skipping IDs already on disk."""
    destination = Path(path).expanduser()
    destination.parent.mkdir(parents=True, exist_ok=True)
    existing: set[str] = set()
    if append and destination.is_file():
        try:
            with destination.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    try:
                        row = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(row, dict) and row.get("id"):
                        existing.add(str(row["id"]))
        except OSError as exc:
            raise InterceptError(f"cannot read {destination}: {exc}") from exc
    written = 0
    record_list = list(records)
    pending = [
        record for record in record_list
        if record.get("id") and str(record["id"]) not in existing
    ]
    duplicates = len(record_list) - len(pending)
    for record in pending:
        existing.add(str(record["id"]))
    if pending or not append:
        flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_TRUNC)
        fd = os.open(destination, flags, 0o600)
        try:
            for record in pending:
                line = (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8")
                view = memoryview(line)
                while view:
                    written_now = os.write(fd, view)
                    if written_now <= 0:
                        raise InterceptError(f"short write while appending to {destination}")
                    view = view[written_now:]
                written += 1
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        finally:
            os.close(fd)
    return {"path": str(destination), "written": written, "duplicates": duplicates}


def import_to_session(
    session: str | Path,
    source: str | Path | bytes,
    *,
    exchange_log: str | Path | None = None,
    append: bool = True,
) -> dict[str, Any]:
    """Import a capture into a session and report counts plus warnings."""
    root = Path(session).expanduser()
    result = import_auto(source)
    destination = Path(exchange_log).expanduser() if exchange_log else root / "exchanges.jsonl"
    written = write_exchanges(destination, result.records, append=append)
    return {**result.as_dict(), **written, "session": str(root)}


@dataclass(slots=True)
class HistoryTool:
    name: str
    description: str = ""
    score: int = 100

    def as_dict(self) -> dict[str, Any]:
        return {"name": self.name, "description": self.description, "score": self.score}


def discover_history_tools(client: MCPClient) -> list[HistoryTool]:
    """Rank a server's tools by how likely they read proxy history."""
    ranked: list[HistoryTool] = []
    for tool in client.list_tools():
        name = str(tool.get("name") or "").strip()
        if not name:
            continue
        lowered = name.lower()
        if any(bad in lowered for bad in HISTORY_EXCLUDES):
            continue
        score = 100
        if "history" in lowered:
            score = 0
        elif "proxy" in lowered:
            score = 1
        elif any(hint in lowered for hint in HISTORY_HINTS):
            score = 10
        if score >= 100:
            continue
        ranked.append(HistoryTool(
            name=name,
            description=str(tool.get("description") or ""),
            score=score,
        ))
    ranked.sort(key=lambda tool: (tool.score, tool.name))
    return ranked


def tool_payload(result: dict[str, Any]) -> Any:
    """Extract JSON from an MCP tools/call result (structured or text content)."""
    structured = result.get("structuredContent")
    if isinstance(structured, (dict, list)):
        return structured
    chunks: list[str] = []
    for block in result.get("content") or []:
        if isinstance(block, dict) and block.get("type") == "text":
            chunks.append(str(block.get("text") or ""))
    text = "\n".join(chunks).strip()
    if not text:
        raise InterceptError("tool returned no JSON content")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        rows: list[Any] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        if rows:
            return rows
    raise InterceptError("tool content is not JSON; pass a tool that returns JSON history")


def _next_cursor(payload: Any, arguments: dict[str, Any], cursor_arg: str, count: int) -> str:
    if not isinstance(payload, dict) or not cursor_arg:
        return ""
    for key in ("nextCursor", "next_cursor"):
        value = payload.get(key)
        if value not in (None, ""):
            return str(value)
    if payload.get("has_more") or payload.get("hasMore"):
        if payload.get("cursor") not in (None, ""):
            return str(payload["cursor"])
        if cursor_arg in ("offset", "start"):
            try:
                return str(int(arguments.get(cursor_arg) or 0) + count)
            except (TypeError, ValueError):
                return ""
    return ""


@dataclass(slots=True)
class PullResult:
    tool: str = ""
    records: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    pages: int = 0
    skipped: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "records": len(self.records),
            "pages": self.pages,
            "skipped": self.skipped,
            "warnings": list(self.warnings),
        }


class HistoryPuller:
    """Call a Burp/Caido history tool, follow cursors, and normalize the rows."""

    def __init__(
        self,
        client: MCPClient,
        *,
        tool: str = "",
        arguments: dict[str, Any] | None = None,
        cursor_arg: str = "cursor",
        max_records: int = 5000,
        max_pages: int = 20,
        source: str = "mcp",
    ) -> None:
        self.client = client
        self.tool = tool
        self.arguments = dict(arguments or {})
        self.cursor_arg = cursor_arg
        self.max_records = max(1, int(max_records))
        self.max_pages = max(1, int(max_pages))
        self.source = source

    def choose_tool(self) -> str:
        if self.tool:
            return self.tool
        ranked = discover_history_tools(self.client)
        if not ranked:
            raise InterceptError(
                "no history tool found; run 'intercept tools' and pass --tool NAME"
            )
        return ranked[0].name

    def pull(self) -> PullResult:
        name = self.choose_tool()
        available = {str(tool.get("name") or "") for tool in self.client.list_tools()}
        if name not in available:
            raise InterceptError(f"tool {name!r} is not exposed by this MCP server")
        result = PullResult(tool=name)
        arguments = dict(self.arguments)
        for page in range(self.max_pages):
            try:
                payload = tool_payload(self.client.call_tool(name, arguments))
            except MCPError as exc:
                raise InterceptError(f"{name} failed on page {page + 1}: {exc}") from exc
            items = _extract_items(payload)
            result.pages += 1
            new_records = 0
            known_ids = {row.get("id") for row in result.records}
            for index, item in enumerate(items):
                try:
                    record = _record_from_item(item, source=self.source, index=index)
                except InterceptError as exc:
                    result.warnings.append(str(exc))
                    result.skipped += 1
                    continue
                if record["id"] not in known_ids:
                    known_ids.add(record["id"])
                    result.records.append(record)
                    new_records += 1
                if len(result.records) >= self.max_records:
                    result.warnings.append(f"stopped at {self.max_records} records")
                    return result
            cursor = _next_cursor(payload, arguments, self.cursor_arg, len(items))
            if not cursor or not new_records:
                break
            arguments[self.cursor_arg] = cursor
        return result


def pull_history(
    client: MCPClient,
    *,
    tool: str = "",
    arguments: dict[str, Any] | None = None,
    cursor_arg: str = "cursor",
    max_records: int = 5000,
    max_pages: int = 20,
    source: str = "mcp",
) -> PullResult:
    return HistoryPuller(
        client,
        tool=tool,
        arguments=arguments,
        cursor_arg=cursor_arg,
        max_records=max_records,
        max_pages=max_pages,
        source=source,
    ).pull()


__all__ = [
    "HistoryPuller",
    "HistoryTool",
    "ImportResult",
    "InterceptError",
    "PullResult",
    "build_exchange",
    "discover_history_tools",
    "import_auto",
    "import_burp_xml",
    "import_generic",
    "import_har",
    "import_to_session",
    "parse_raw_http",
    "parse_raw_pair",
    "parse_raw_request",
    "parse_raw_response",
    "pull_history",
    "tool_payload",
    "write_exchanges",
]
