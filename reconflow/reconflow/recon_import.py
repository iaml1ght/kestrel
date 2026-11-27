"""Import real ffuf JSON and nmap XML into the session surface board.

Recon tools already found the hosts and routes; retyping them loses the status,
length, and service facts that make triage cheap. These parsers keep the facts
(status, size, redirect target, port, product, version), refuse a document that
is not the format it claims to be, accept nmap's standard `<!DOCTYPE nmaprun>`
while rejecting entity declarations or external/internal subsets, and merge the
result into `priority-ranking.json` +
`coverage.json` without clobbering a PROVEN row. Every URL is checked against
the engagement scope; anything outside is counted and dropped.
"""
from __future__ import annotations

import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .core import Config, Scope, ScopeError, utcnow

MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_HITS = 200_000
DTD_RE = re.compile(rb"<!DOCTYPE\b[^>]*>", re.IGNORECASE)
SAFE_NMAP_DTD_RE = re.compile(rb"<!DOCTYPE\s+nmaprun\s*>", re.IGNORECASE)
WEB_SERVICES = {
    "http", "https", "http-alt", "http-proxy", "ssl/http", "https-alt",
    "nginx", "apache", "gunicorn", "tomcat",
}
HTTPS_PORTS = {443, 8443, 9443, 10443}
HTTP_PORTS = {80, 8000, 8008, 8080, 8081, 8088, 8888, 3000, 5000, 9000}


class ReconImportError(ValueError):
    """The file is not the format it claims to be, or is unsafe to parse."""


def _read_source(source: str | Path | bytes, *, xml: bool) -> bytes:
    if isinstance(source, bytes):
        raw = source
    else:
        text = str(source)
        head = text.lstrip("\ufeff \t\r\n")[:1]
        if (xml and head == "<") or (not xml and head in ("{", "[")):
            raw = text.encode("utf-8")
        else:
            path = Path(text).expanduser()
            if not path.is_file():
                raise ReconImportError(f"file not found: {path}")
            size = path.stat().st_size
            if size > MAX_FILE_BYTES:
                raise ReconImportError(f"{path} is larger than {MAX_FILE_BYTES} bytes")
            raw = path.read_bytes()
    if len(raw) > MAX_FILE_BYTES:
        raise ReconImportError(f"input is larger than {MAX_FILE_BYTES} bytes")
    return raw


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _duration_or_none(value: Any) -> float | None:
    """ffuf encodes duration as [seconds, nanoseconds]; plain seconds also work."""
    if isinstance(value, (list, tuple)):
        if len(value) < 2:
            return None
        try:
            return round(float(value[0]) + float(value[1]) / 1_000_000_000, 9)
        except (TypeError, ValueError):
            return None
    try:
        return round(float(value), 6)
    except (TypeError, ValueError):
        return None


def _normalise_url(raw: str) -> str:
    try:
        parts = urlsplit((raw or "").strip())
        hostname = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise ReconImportError(f"malformed URL {raw!r}: {exc}") from exc
    if parts.scheme not in ("http", "https") or not hostname:
        raise ReconImportError(f"not an absolute http(s) URL: {raw!r}")
    host = hostname.lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = host if port is None else f"{host}:{port}"
    return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, ""))


@dataclass(slots=True)
class FfufHit:
    url: str
    input: str = ""
    position: int = 0
    status: int | None = None
    length: int | None = None
    words: int | None = None
    lines: int | None = None
    content_type: str = ""
    redirect_location: str = ""
    duration: float | None = None
    method: str = "GET"

    def as_surface(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "method": self.method,
            "status": self.status,
            "source": "ffuf",
            "input": self.input,
            "position": self.position,
            "length": self.length,
            "words": self.words,
            "lines": self.lines,
            "content_type": self.content_type,
            "redirect_location": self.redirect_location,
            "duration": self.duration,
        }


@dataclass(slots=True)
class FfufReport:
    hits: list[FfufHit] = field(default_factory=list)
    commandline: str = ""
    version: str = ""
    warnings: list[str] = field(default_factory=list)


def parse_ffuf(source: str | Path | bytes | dict[str, Any]) -> FfufReport:
    """Parse `ffuf -of json` output. Malformed rows are warned, not guessed."""
    if isinstance(source, dict):
        data = source
    else:
        raw = _read_source(source, xml=False)
        try:
            data = json.loads(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            raise ReconImportError(f"ffuf output is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ReconImportError("ffuf JSON must be an object")
    raw_results = data.get("results")
    if not isinstance(raw_results, list):
        raise ReconImportError("ffuf JSON has no results[] array")
    report = FfufReport(
        commandline=str(data.get("commandline") or ""),
        version=str(data.get("version") or ""),
    )
    seen: set[tuple[str, str]] = set()
    for index, row in enumerate(raw_results):
        if index >= MAX_HITS:
            report.warnings.append(f"truncated at {MAX_HITS} ffuf results")
            break
        if not isinstance(row, dict):
            report.warnings.append(f"results[{index}] is not an object; skipped")
            continue
        try:
            url = _normalise_url(str(row.get("url") or ""))
        except ReconImportError as exc:
            report.warnings.append(f"results[{index}]: {exc}")
            continue
        method = str(row.get("method") or "GET").upper()
        key = (method, url)
        if key in seen:
            report.warnings.append(f"results[{index}]: duplicate {method} {url}")
            continue
        seen.add(key)
        report.hits.append(FfufHit(
            url=url,
            input=str(row.get("input") or ""),
            position=_int_or_none(row.get("position")) or 0,
            status=_int_or_none(row.get("status")),
            length=_int_or_none(row.get("length")),
            words=_int_or_none(row.get("words")),
            lines=_int_or_none(row.get("lines")),
            content_type=str(row.get("content-type") or row.get("content_type") or ""),
            redirect_location=str(row.get("redirectlocation") or row.get("redirect_location") or ""),
            duration=_duration_or_none(row.get("duration")),
            method=method,
        ))
    return report


@dataclass(slots=True)
class NmapPort:
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = ""
    product: str = ""
    version: str = ""
    tunnel: str = ""
    scripts: dict[str, str] = field(default_factory=dict)

    @property
    def web(self) -> bool:
        return (
            self.state == "open"
            and (
                self.service.lower() in WEB_SERVICES
                or self.port in HTTP_PORTS
                or self.port in HTTPS_PORTS
                or self.tunnel == "ssl"
            )
        )

    def scheme(self) -> str:
        if self.tunnel == "ssl" or self.port in HTTPS_PORTS or self.service.lower().startswith("https"):
            return "https"
        return "http"

    def as_dict(self) -> dict[str, Any]:
        return {
            "port": self.port,
            "protocol": self.protocol,
            "state": self.state,
            "service": self.service,
            "product": self.product,
            "version": self.version,
            "tunnel": self.tunnel,
            "scripts": dict(self.scripts),
        }


@dataclass(slots=True)
class NmapHost:
    addresses: list[str] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    ports: list[NmapPort] = field(default_factory=list)

    @property
    def name(self) -> str:
        if self.hostnames:
            return self.hostnames[0]
        if self.addresses:
            address = self.addresses[0]
            return f"[{address}]" if ":" in address else address
        return ""

    def urls(self) -> list[str]:
        host = self.name
        if not host:
            return []
        urls: list[str] = []
        for port in self.ports:
            if not port.web:
                continue
            scheme = port.scheme()
            default = (scheme == "http" and port.port == 80) or (scheme == "https" and port.port == 443)
            netloc = host if default else f"{host}:{port.port}"
            urls.append(f"{scheme}://{netloc}/")
        return urls


@dataclass(slots=True)
class NmapReport:
    hosts: list[NmapHost] = field(default_factory=list)
    scanner_version: str = ""
    warnings: list[str] = field(default_factory=list)

    def surfaces(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for host in self.hosts:
            for port in host.ports:
                if not port.web:
                    continue
                host_label = host.name
                if not host_label:
                    continue
                scheme = port.scheme()
                default = (scheme == "http" and port.port == 80) or (scheme == "https" and port.port == 443)
                netloc = host_label if default else f"{host_label}:{port.port}"
                rows.append({
                    "url": f"{scheme}://{netloc}/",
                    "method": "GET",
                    "status": None,
                    "source": "nmap",
                    "ip": host.addresses[0] if host.addresses else "",
                    "hostname": host.hostnames[0] if host.hostnames else "",
                    "port": port.port,
                    "service": port.service,
                    "product": port.product,
                    "version": port.version,
                })
        return rows


def _tag(element: ET.Element) -> str:
    return element.tag.rsplit("}", 1)[-1] if "}" in element.tag else element.tag


def parse_nmap(source: str | Path | bytes) -> NmapReport:
    """Parse `nmap -oX` output; only nmap's bare DOCTYPE is stripped, other DTDs refused."""
    raw = _read_source(source, xml=True)
    prolog = raw[:65536]
    lowered = prolog.lower()
    if b"<!entity" in lowered:
        raise ReconImportError("nmap XML contains an ENTITY declaration; refusing to parse")
    declarations = list(DTD_RE.finditer(prolog))
    if declarations:
        # nmap always writes `<!DOCTYPE nmaprun>`; anything with a SYSTEM id,
        # an internal subset, or a different root name is not accepted. Strip all
        # harmless declarations before parsing so ElementTree never sees a DTD.
        if not all(SAFE_NMAP_DTD_RE.fullmatch(match.group(0)) for match in declarations):
            raise ReconImportError("nmap XML contains an unsupported DTD declaration; refusing to parse")
        for match in reversed(declarations):
            raw = raw[:match.start()] + raw[match.end():]
    elif b"<!doctype" in lowered:
        raise ReconImportError("nmap XML has a malformed DTD declaration; refusing to parse")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ReconImportError(f"nmap XML is not well-formed: {exc}") from exc
    if _tag(root) != "nmaprun":
        raise ReconImportError(f"root element is {_tag(root)!r}, expected nmaprun")
    report = NmapReport(scanner_version=str(root.get("version") or ""))
    for host_element in root.iter():
        if _tag(host_element) != "host":
            continue
        status = None
        for child in host_element:
            if _tag(child) == "status":
                status = str(child.get("state") or "")
        if status == "down":
            continue
        host = NmapHost()
        for child in host_element:
            tag = _tag(child)
            if tag == "address":
                if str(child.get("addrtype") or "").lower() == "mac":
                    continue
                address = str(child.get("addr") or "").strip()
                if address and address not in host.addresses:
                    host.addresses.append(address)
            elif tag == "hostnames":
                for name_element in child:
                    if _tag(name_element) != "hostname":
                        continue
                    name = str(name_element.get("name") or "").strip()
                    if name and name not in host.hostnames:
                        host.hostnames.append(name)
            elif tag == "ports":
                for port_element in child:
                    if _tag(port_element) != "port":
                        continue
                    port_number = _int_or_none(port_element.get("portid"))
                    if port_number is None or not 0 < port_number < 65536:
                        report.warnings.append(f"skipped port with invalid portid {port_element.get('portid')!r}")
                        continue
                    state = "unknown"
                    service = ""
                    product = ""
                    version = ""
                    tunnel = ""
                    scripts: dict[str, str] = {}
                    for port_child in port_element:
                        port_tag = _tag(port_child)
                        if port_tag == "state":
                            state = str(port_child.get("state") or "unknown")
                        elif port_tag == "service":
                            service = str(port_child.get("name") or "")
                            product = str(port_child.get("product") or "")
                            version = str(port_child.get("version") or "")
                            tunnel = str(port_child.get("tunnel") or "")
                        elif port_tag == "script":
                            script_id = str(port_child.get("id") or "").strip()
                            output = str(port_child.get("output") or "")
                            if script_id and output:
                                scripts[script_id] = output[:4096]
                    host.ports.append(NmapPort(
                        port=port_number,
                        protocol=str(port_element.get("protocol") or "tcp"),
                        state=state,
                        service=service,
                        product=product,
                        version=version,
                        tunnel=tunnel,
                        scripts=scripts,
                    ))
        if not host.addresses and not host.hostnames:
            report.warnings.append("skipped host with neither address nor hostname")
            continue
        report.hosts.append(host)
    if not report.hosts:
        report.warnings.append("no host elements found; empty nmap scan?")
    return report


def _scope_check(scope: Scope, url: str) -> None:
    scope.check_url(url)
    host = urlsplit(url).hostname or ""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return
    scope.check_ip(str(address))


def _load_json(path: Path, default: Any) -> Any:
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def import_recon(
    session: str | Path,
    *,
    config: Config | None = None,
    nmap: str | Path | bytes | None = None,
    ffuf: str | Path | bytes | None = None,
    kestrel_bin: str | None = None,
) -> dict[str, Any]:
    """Merge ffuf/nmap surfaces into a session, scope-filtered and deduped."""
    from .bridge import route_skill, score_surface

    root = Path(session).expanduser()
    root.mkdir(parents=True, exist_ok=True)
    warnings: list[str] = []
    rows: list[dict[str, Any]] = []
    sources: list[str] = []
    if ffuf is not None:
        report = parse_ffuf(ffuf)
        sources.append("ffuf")
        warnings.extend(f"ffuf: {warning}" for warning in report.warnings)
        rows.extend(hit.as_surface() for hit in report.hits)
    if nmap is not None:
        report = parse_nmap(nmap)
        sources.append("nmap")
        warnings.extend(f"nmap: {warning}" for warning in report.warnings)
        rows.extend(report.surfaces())
    if not sources:
        raise ReconImportError("nothing to import: pass ffuf= and/or nmap=")

    out_of_scope: list[str] = []
    kept: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for row in rows:
        try:
            url = _normalise_url(str(row.get("url") or ""))
        except ReconImportError as exc:
            warnings.append(str(exc))
            continue
        if config is not None:
            try:
                _scope_check(config.scope, url)
            except ScopeError as exc:
                if len(out_of_scope) < 200:
                    out_of_scope.append(f"{url} ({exc})")
                continue
        method = str(row.get("method") or "GET").upper()
        key = (method, url)
        if key in seen:
            continue
        seen.add(key)
        kept.append({**row, "url": url, "method": method})

    ranking_path = root / "priority-ranking.json"
    coverage_path = root / "coverage.json"
    existing = _load_json(ranking_path, [])
    ranking: list[dict[str, Any]] = list(existing) if isinstance(existing, list) else []
    index: dict[str, dict[str, Any]] = {}
    for item in ranking:
        if isinstance(item, dict) and item.get("url"):
            surface_key = str(item.get("method") or "GET").upper() + " " + str(item["url"])
            index[surface_key] = item
    added = 0
    updated = 0
    for row in kept:
        surface_key = str(row["method"]) + " " + str(row["url"])
        surface = urlsplit(str(row["url"])).path or "/"
        if surface_key in index:
            target_row = index[surface_key]
            for field_name, value in row.items():
                if field_name in ("url", "method"):
                    continue
                if value not in (None, "", 0.0) and target_row.get(field_name) in (None, "", 0.0):
                    target_row[field_name] = value
            target_row["last_imported_at"] = utcnow()
            updated += 1
            continue
        score = score_surface(
            str(row["url"]),
            status=row.get("status") if isinstance(row.get("status"), int) else None,
            method=str(row["method"]),
            has_auth_diff=False,
        )
        item = {
            "surface": surface,
            "url": row["url"],
            "method": row["method"],
            "status": row.get("status"),
            "source": row.get("source") or ",".join(sources),
            "has_auth_diff": False,
            "score": score,
            "skill": route_skill(str(row["method"]) + " " + surface, kestrel_bin=kestrel_bin),
            "imported_at": utcnow(),
        }
        for field_name in (
            "input", "length", "words", "lines", "content_type", "redirect_location",
            "duration", "ip", "hostname", "port", "service", "product", "version",
        ):
            if row.get(field_name) not in (None, ""):
                item[field_name] = row[field_name]
        ranking.append(item)
        index[surface_key] = item
        added += 1
    ranking.sort(key=lambda item: (-(item.get("score") or 0), str(item.get("url") or "")))
    ranking_path.write_text(json.dumps(ranking, indent=2) + "\n", encoding="utf-8")

    coverage = _load_json(coverage_path, {})
    if not isinstance(coverage, dict):
        coverage = {}
    entries = coverage.get("entries")
    if not isinstance(entries, list):
        entries = []
    covered = {
        str(entry.get("surface") or "").strip().lower()
        for entry in entries
        if isinstance(entry, dict)
    }
    seeded = 0
    for row in kept:
        label = f"{row['method']} {urlsplit(str(row['url'])).path or '/'}"
        surface = label.lower()
        if surface in covered:
            continue
        entries.append({
            "surface": label,
            "status": "NOT_TESTED",
            "reason": f"imported from {row.get('source') or ','.join(sources)}; not probed yet",
        })
        covered.add(surface)
        seeded += 1
    coverage["target"] = coverage.get("target") or (
        urlsplit(str(kept[0]["url"])).hostname if kept else ""
    )
    coverage["updated_at"] = utcnow()
    coverage["entries"] = entries
    coverage_path.write_text(json.dumps(coverage, indent=2) + "\n", encoding="utf-8")

    summary = {
        "session": str(root),
        "sources": sources,
        "imported_at": utcnow(),
        "parsed": len(rows),
        "kept": len(kept),
        "ranked_added": added,
        "ranked_updated": updated,
        "coverage_seeded": seeded,
        "out_of_scope": len(out_of_scope),
        "out_of_scope_examples": out_of_scope[:50],
        "warnings": warnings[:200],
        "ranking_path": str(ranking_path),
        "coverage_path": str(coverage_path),
    }
    (root / "recon-import.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    with (root / "tool-surfaces.jsonl").open("w", encoding="utf-8") as handle:
        for row in kept:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    return summary


__all__ = [
    "FfufHit",
    "FfufReport",
    "NmapHost",
    "NmapPort",
    "NmapReport",
    "ReconImportError",
    "import_recon",
    "parse_ffuf",
    "parse_nmap",
]
