"""SARIF 2.1.0 export for Kestrel packets.

CI and code-scanning dashboards speak SARIF, not Markdown. This exporter maps
each packet to one SARIF result, one rule per CWE (or per stable finding slug),
and a fingerprint so re-imports update instead of duplicating. Only packets
whose evidence passed the packet gate should be exported; the caller decides,
and refuted packets stay out by default because a scanner that reports killed
hypotheses trains reviewers to ignore it.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

from .bridge import verify_exchange_evidence
from .core import utcnow
from .digest import classify_severity
from .scoring import normalise_cvss

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_NAME = "kestrel-hunt"
LEVELS = {"error", "warning", "note", "none"}
VERDICT_LEVELS = {
    "CONFIRMED": "error",
    "VERIFIED": "error",
    "NEEDS_MORE_EVIDENCE": "warning",
    "SUSPECT": "warning",
    "HYPOTHESIS": "note",
    "NOT_TESTED": "note",
    "REFUTED": "none",
    "KILLED": "none",
    "DISPROVED": "none",
}
SKIPPED_VERDICTS = {"REFUTED", "KILLED", "DISPROVED"}
SEVERITY_TO_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}
CWE_RE = re.compile(r"^CWE[-_ ]?(\d{1,5})$", re.I)
SLUG_RE = re.compile(r"[^a-z0-9._-]+")


class SarifError(ValueError):
    """A packet cannot be represented, or the produced SARIF is invalid."""


def _slug(value: str, *, fallback: str = "finding") -> str:
    text = SLUG_RE.sub("-", (value or "").strip().lower()).strip("-")
    return text[:80] or fallback


def cwe_number(raw: Any) -> int | None:
    match = CWE_RE.fullmatch(str(raw or "").strip())
    return int(match.group(1)) if match else None


def _rule_for(packet: dict[str, Any]) -> dict[str, Any]:
    impact = packet.get("impact") or {}
    cwe = cwe_number(impact.get("cwe"))
    title = str(packet.get("title") or packet.get("id") or "finding")
    if cwe is not None:
        rule_id = f"kestrel/cwe-{cwe}"
        name = f"cwe-{cwe}"
        description = f"CWE-{cwe}: {title}"
        help_uri = f"https://cwe.mitre.org/data/definitions/{cwe}.html"
        tags = ["security", f"external/cwe/cwe-{cwe}"]
    else:
        name = _slug(str(packet.get("id") or title))
        rule_id = f"kestrel/{name}"
        description = title
        help_uri = ""
        tags = ["security"]
    rule: dict[str, Any] = {
        "id": rule_id,
        "name": name,
        "shortDescription": {"text": title[:1024] or rule_id},
        "fullDescription": {"text": description[:4096]},
        "defaultConfiguration": {"level": "warning"},
        "properties": {"tags": tags, "precision": "high"},
    }
    if help_uri:
        rule["helpUri"] = help_uri
        rule["help"] = {"text": f"See {help_uri} for remediation guidance."}
    return rule


def _level(packet: dict[str, Any], cvss: dict[str, Any]) -> str:
    verdict = str(packet.get("verdict") or "UNKNOWN").upper()
    if verdict in VERDICT_LEVELS:
        return VERDICT_LEVELS[verdict]
    if cvss.get("valid") and cvss.get("severity"):
        return SEVERITY_TO_LEVEL.get(str(cvss["severity"]).upper(), "warning")
    severity, _reason = classify_severity(packet)
    return SEVERITY_TO_LEVEL.get(severity, "warning")


def _message(packet: dict[str, Any]) -> str:
    title = str(packet.get("title") or packet.get("id") or "finding").strip()
    claims = packet.get("claims") or []
    observed: list[str] = []
    for claim in claims:
        if isinstance(claim, dict):
            text = str(claim.get("observed") or "").strip()
            if text:
                observed.append(text[:300])
    impact = packet.get("impact") or {}
    data = str(impact.get("data") or "").strip()
    body = title
    if observed:
        body += " — " + "; ".join(observed[:3])
    if data:
        body += f" (impact: {data[:300]})"
    return body[:4096]


def _artifact_uri(packet: dict[str, Any]) -> str:
    asset = packet.get("asset") or {}
    for key in ("target", "surface"):
        value = str(asset.get(key) or "").strip()
        if value:
            if "://" in value:
                return value
            target = str(asset.get("target") or "").strip()
            if target.startswith(("http://", "https://")):
                return target.rstrip("/") + "/" + value.lstrip("/")
            return value
    requests = (packet.get("evidence") or {}).get("requests") or []
    for req in requests:
        url = str(req.get("url") or "").strip() if isinstance(req, dict) else ""
        if url:
            return url
    return "unknown://no-asset"


def _fingerprint(packet: dict[str, Any], uri: str) -> str:
    identity = "|".join([
        str(packet.get("id") or ""),
        uri,
        str(packet.get("title") or ""),
    ])
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


@dataclass(slots=True)
class SarifResult:
    doc: dict[str, Any]
    exported: int
    skipped: int
    notifications: list[dict[str, Any]]

    def as_dict(self) -> dict[str, Any]:
        return {
            "doc": self.doc,
            "exported": self.exported,
            "skipped": self.skipped,
            "notifications": list(self.notifications),
        }


def build_sarif(
    packets: Iterable[dict[str, Any]],
    *,
    program: str = "",
    target: str = "",
    include_refuted: bool = False,
    tool_version: str = "1.0.0",
    verify: bool = False,
    exchanges: dict[str, dict[str, Any]] | None = None,
) -> SarifResult:
    """Convert packets to one SARIF run. Invalid packets become notifications."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    notifications: list[dict[str, Any]] = []
    skipped = 0
    for index, packet in enumerate(packets):
        if not isinstance(packet, dict):
            notifications.append({
                "level": "error",
                "message": {"text": f"packets[{index}] is not a JSON object; skipped"},
            })
            skipped += 1
            continue
        verdict = str(packet.get("verdict") or "UNKNOWN").upper()
        if verdict in SKIPPED_VERDICTS and not include_refuted:
            skipped += 1
            continue
        if verify:
            ok, problems = verify_exchange_evidence(packet, exchanges=exchanges)
            if not ok:
                skipped += 1
                notifications.append({
                    "level": "warning",
                    "message": {
                        "text": f"packet {packet.get('id')!r} failed evidence verification: "
                        + "; ".join(problems)[:1000],
                    },
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": _artifact_uri(packet)}}}],
                })
                continue
        rule = _rule_for(packet)
        if rule["id"] not in rules:
            rules[rule["id"]] = rule
        rule_index = list(rules).index(rule["id"])
        cvss = normalise_cvss((packet.get("impact") or {}).get("cvss"))
        severity, severity_reason = classify_severity(packet)
        uri = _artifact_uri(packet)
        exchange_ids = [
            str(req.get("http_exchange_id") or "")
            for req in (packet.get("evidence") or {}).get("requests") or []
            if isinstance(req, dict) and req.get("http_exchange_id")
        ]
        result: dict[str, Any] = {
            "ruleId": rule["id"],
            "ruleIndex": rule_index,
            "level": _level(packet, cvss),
            "message": {"text": _message(packet)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                },
                "logicalLocations": [{
                    "name": str((packet.get("asset") or {}).get("component") or urlsplit(uri).path or "/"),
                    "kind": "resource",
                }],
            }],
            "partialFingerprints": {"kestrelFindingV1": _fingerprint(packet, uri)},
            "properties": {
                "packetId": str(packet.get("id") or ""),
                "verdict": verdict,
                "target": str((packet.get("asset") or {}).get("target") or target),
                "program": str((packet.get("scope") or {}).get("program") or program),
                "cwe": str((packet.get("impact") or {}).get("cwe") or ""),
                "severity": severity,
                "severityReason": severity_reason,
                "cvss": cvss.get("score") if cvss.get("valid") else None,
                "cvssVector": cvss.get("vector") if cvss.get("valid") else "",
                "httpExchangeIds": exchange_ids,
            },
        }
        if (
            cvss.get("valid") and cvss.get("score") is not None
            and result["level"] == "none" and verdict not in SKIPPED_VERDICTS
        ):
            result["level"] = SEVERITY_TO_LEVEL.get(str(cvss.get("severity") or ""), "warning")
        results.append(result)

    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "version": tool_version,
                "rules": list(rules.values()),
            }
        },
        "invocations": [{
            "executionSuccessful": True,
            "endTimeUtc": utcnow(),
            "toolExecutionNotifications": notifications,
        }],
        "results": results,
        "columnKind": "utf16CodeUnits",
        "properties": {
            "program": program,
            "target": target,
            "exportedAt": utcnow(),
        },
    }
    doc = {"version": SARIF_VERSION, "$schema": SARIF_SCHEMA, "runs": [run]}
    return SarifResult(doc=doc, exported=len(results), skipped=skipped, notifications=notifications)


def validate_sarif(doc: dict[str, Any]) -> list[str]:
    """Structural checks that catch the mistakes SARIF consumers reject."""
    problems: list[str] = []
    if doc.get("version") != SARIF_VERSION:
        problems.append(f"version must be {SARIF_VERSION}")
    if "sarif-2.1.0" not in str(doc.get("$schema") or ""):
        problems.append("$schema must reference sarif-2.1.0")
    runs = doc.get("runs")
    if not isinstance(runs, list) or not runs:
        problems.append("runs must be a non-empty list")
        return problems
    for run_index, run in enumerate(runs):
        if not isinstance(run, dict):
            problems.append(f"runs[{run_index}] is not an object")
            continue
        driver = ((run.get("tool") or {}).get("driver") or {})
        if not driver.get("name"):
            problems.append(f"runs[{run_index}].tool.driver.name is missing")
        rules = driver.get("rules") or []
        ids = [str(rule.get("id") or "") for rule in rules if isinstance(rule, dict)]
        if any(not rule_id for rule_id in ids):
            problems.append(f"runs[{run_index}] has a rule without id")
        if len(set(ids)) != len(ids):
            problems.append(f"runs[{run_index}] has duplicate rule ids")
        for result_index, result in enumerate(run.get("results") or []):
            if not isinstance(result, dict):
                problems.append(f"runs[{run_index}].results[{result_index}] is not an object")
                continue
            rule_id = str(result.get("ruleId") or "")
            rule_index = result.get("ruleIndex")
            if rule_id not in ids:
                problems.append(f"result {rule_index} ruleId {rule_id!r} is not in rules")
            elif not isinstance(rule_index, int) or not 0 <= rule_index < len(ids):
                problems.append(f"result ruleIndex {rule_index!r} is out of range")
            elif ids[rule_index] != rule_id:
                problems.append(f"result ruleIndex {rule_index} points at {ids[rule_index]!r}, not {rule_id!r}")
            if result.get("level") not in LEVELS:
                problems.append(f"result {rule_index} has invalid level {result.get('level')!r}")
            message = (result.get("message") or {}).get("text")
            if not message:
                problems.append(f"result {rule_index} has no message.text")
            locations = result.get("locations") or []
            if not locations:
                problems.append(f"result {rule_index} has no locations")
            else:
                uri = (((locations[0] or {}).get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri")
                if not uri:
                    problems.append(f"result {rule_index} has no artifactLocation.uri")
            if not (result.get("partialFingerprints") or {}).get("kestrelFindingV1"):
                problems.append(f"result {rule_index} has no kestrelFindingV1 fingerprint")
    return problems


def load_packets(root: str | Path) -> list[dict[str, Any]]:
    """Read ``<root>/packets/*.json`` in stable filename order."""
    packets_dir = Path(root).expanduser() / "packets"
    if not packets_dir.is_dir():
        return []
    packets: list[dict[str, Any]] = []
    for path in sorted(packets_dir.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(data, dict):
            packets.append(data)
    return packets


def _read_program(root: Path) -> str:
    scope = root / "scope.toml"
    if not scope.is_file():
        return ""
    try:
        import tomllib

        with scope.open("rb") as handle:
            data = tomllib.load(handle)
    except (OSError, ValueError):
        return ""
    return str((data.get("program") or {}).get("name") or "")


def export_session_sarif(
    root: str | Path,
    out: str | Path | None = None,
    *,
    include_refuted: bool = False,
    verify: bool = False,
    exchange_log: str | Path | None = None,
) -> SarifResult:
    """Export a session's packets, optionally verifying evidence and writing JSON."""
    session = Path(root).expanduser()
    packets = load_packets(session)
    exchanges: dict[str, dict[str, Any]] | None = None
    if verify and exchange_log is not None:
        exchanges = {}
        from .bridge import iter_jsonl

        for row in iter_jsonl(Path(exchange_log).expanduser()):
            exchange_id = str(row.get("id") or "")
            if exchange_id:
                exchanges[exchange_id] = row
    result = build_sarif(
        packets,
        program=_read_program(session),
        target=session.name,
        include_refuted=include_refuted,
        verify=verify,
        exchanges=exchanges,
    )
    problems = validate_sarif(result.doc)
    if problems:
        raise SarifError("generated SARIF is invalid: " + "; ".join(problems))
    if out is not None:
        destination = Path(out).expanduser()
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(result.doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return result


__all__ = [
    "LEVELS",
    "SARIF_SCHEMA",
    "SARIF_VERSION",
    "SarifError",
    "SarifResult",
    "build_sarif",
    "export_session_sarif",
    "load_packets",
    "validate_sarif",
]
