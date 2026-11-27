"""Data bridge (recon-to-kestrel) and deterministic replay/exchange verifier."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .core import Scope, utcnow
from .gatekeeper import ExchangeStore
from .net import RateLimiter, fetch

API_HINTS = ("/api/", "/graphql", "/v1/", "/v2/", "/admin", "/internal", "/auth", "/token", "/user", "/invoice", "/room")


def score_surface(url: str, status: int | None = None, method: str = "GET", has_auth_diff: bool = False) -> int:
    """Deterministic Web/API priority score."""
    score = 10
    lower = url.lower()
    if any(h in lower for h in API_HINTS):
        score += 25
    if method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
        score += 15
    if status in (200, 201, 401, 403):
        score += 10
    if status in (401, 403):
        score += 10
    if has_auth_diff:
        score += 35
    if "?" in url:
        score += 8
    return score


def _route_skill(query: str, kestrel_bin: str | None = None) -> str:
    """Invoke kestrel route if available, otherwise return deterministic fallback."""
    if kestrel_bin:
        try:
            proc = subprocess.run(
                [kestrel_bin, "route", query, "--limit", "1", "--json"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                rows = json.loads(proc.stdout)
                if isinstance(rows, list) and rows:
                    skill = rows[0].get("skill") or rows[0]
                    if isinstance(skill, dict) and skill.get("name"):
                        return str(skill["name"])
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    q = query.lower()
    if "graphql" in q:
        return "hunt-graphql"
    if any(k in q for k in ("invoice", "user", "account", "room", "order")):
        return "idor"
    if any(k in q for k in ("auth", "login", "token", "session")):
        return "authentication-jwt"
    if any(k in q for k in ("search", "query", "filter")):
        return "sql-injection"
    return "hunt-spa-api"


def route_skill(query: str, kestrel_bin: str | None = None) -> str:
    """Public wrapper: deterministic skill routing for a surface or finding."""
    return _route_skill(query, kestrel_bin=kestrel_bin)


def iter_jsonl(path: Path):
    """Stream JSON objects line-by-line without loading the entire file into RAM."""
    if not path.is_file():
        return
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    obj = json.loads(stripped)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    yield obj
    except OSError:
        return


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    return list(iter_jsonl(path))


def recon_to_kestrel(
    report_jsonl: Path,
    *,
    exchange_log: Path | None = None,
    out_dir: Path,
    target: str = "",
    kestrel_bin: str | None = None,
) -> dict[str, Any]:
    """Read report-*.jsonl + proxy exchange log, seed coverage.json (NOT_TESTED), and rank surfaces."""
    surfaces: dict[str, dict[str, Any]] = {}

    for row in load_jsonl(report_jsonl):
        url = str(row.get("url") or row.get("matched_at") or "")
        if not url:
            continue
        status = row.get("status")
        method = str(row.get("method") or "GET").upper()
        has_diff = row.get("template") == "auth-differential"
        key = f"{method} {url}"
        surfaces[key] = {
            "surface": urlsplit(url).path or "/",
            "url": url,
            "method": method,
            "status": status if isinstance(status, int) else None,
            "source": str(row.get("source") or "reconflow"),
            "has_auth_diff": has_diff,
        }

    if exchange_log is not None:
        for ex in load_jsonl(exchange_log):
            url = str(ex.get("url") or "")
            if not url:
                continue
            method = str(ex.get("method") or "GET").upper()
            key = f"{method} {url}"
            if key not in surfaces:
                surfaces[key] = {
                    "surface": urlsplit(url).path or "/",
                    "url": url,
                    "method": method,
                    "status": ex.get("status"),
                    "source": "proxy",
                    "has_auth_diff": False,
                }
            surfaces[key]["http_exchange_id"] = ex.get("id")

    ranked: list[dict[str, Any]] = []
    entries: list[dict[str, Any]] = []
    for item in surfaces.values():
        score = score_surface(
            item["url"],
            status=item.get("status"),
            method=item["method"],
            has_auth_diff=bool(item.get("has_auth_diff")),
        )
        skill = _route_skill(f"{item['method']} {item['surface']}", kestrel_bin=kestrel_bin)
        ranked_item = {
            **item,
            "score": score,
            "skill": skill,
        }
        ranked.append(ranked_item)
        entries.append({
            "surface": f"{item['method']} {item['surface']}",
            "status": "NOT_TESTED",
            "reason": f"seeded from {item['source']} (skill={skill}, score={score})",
        })

    ranked.sort(key=lambda x: (-x["score"], x["url"]))
    out_dir.mkdir(parents=True, exist_ok=True)
    coverage = {
        "target": target or (urlsplit(ranked[0]["url"]).hostname if ranked else ""),
        "updated_at": utcnow(),
        "entries": entries,
    }
    coverage_path = out_dir / "coverage.json"
    ranking_path = out_dir / "priority-ranking.json"
    coverage_path.write_text(json.dumps(coverage, indent=2) + "\n", encoding="utf-8")
    ranking_path.write_text(json.dumps(ranked, indent=2) + "\n", encoding="utf-8")
    return {
        "coverage_path": str(coverage_path),
        "ranking_path": str(ranking_path),
        "count": len(ranked),
        "ranked": ranked,
    }


def verify_exchange_evidence(
    packet_data: dict[str, Any],
    *,
    store: ExchangeStore | None = None,
    exchange_log: Path | None = None,
    exchanges: dict[str, dict[str, Any]] | None = None,
) -> tuple[bool, list[str]]:
    """Verify every request in packet.evidence.requests against recorded proxy exchanges.

    Checks:
    1) http_exchange_id exists in proxy store/log
    2) response_excerpt is an exact substring of the recorded response_body
    3) response_sha256 (if present) matches hashlib.sha256(recorded_body)
    """
    problems: list[str] = []
    requests = (packet_data.get("evidence") or {}).get("requests") or []
    if not requests:
        problems.append("NO_REQUEST_EVIDENCE: packet has no evidence.requests")
        return False, problems

    needed_ids = {
        str(req.get("http_exchange_id") or "").strip()
        for req in requests
        if isinstance(req, dict) and str(req.get("http_exchange_id") or "").strip()
    }

    index: dict[str, dict[str, Any]]
    if exchanges is not None:
        index = exchanges
    else:
        index = {}
        if exchange_log is not None and needed_ids:
            for row in iter_jsonl(exchange_log):
                rid = str(row.get("id") or "")
                if rid and rid in needed_ids:
                    index[rid] = row
        if store is not None and needed_ids:
            for rid in needed_ids:
                row = store.get(rid)
                if row is not None:
                    index[rid] = row

    for idx, req in enumerate(requests):
        ex_id = str(req.get("http_exchange_id") or "").strip()
        if not ex_id:
            problems.append(f"MISSING_EXCHANGE_ID: evidence.requests[{idx}] missing http_exchange_id")
            continue
        recorded = index.get(ex_id)
        if recorded is None and store is not None:
            recorded = store.get(ex_id)
        if recorded is None:
            problems.append(f"UNKNOWN_EXCHANGE_ID: {ex_id} not found in proxy history")
            continue
        body_text = str(recorded.get("response_body") or "")
        excerpt = str(req.get("response_excerpt") or "")
        if excerpt and excerpt not in body_text:
            problems.append(
                f"EXCERPT_MISMATCH: evidence.requests[{idx}] response_excerpt is not an exact substring of {ex_id}"
            )
        expected_sha = str(req.get("response_sha256") or "").strip()
        actual_sha = str(
            recorded.get("response_sha256")
            or hashlib.sha256(body_text.encode("utf-8")).hexdigest()
        )
        if expected_sha and expected_sha != actual_sha:
            problems.append(
                f"SHA256_MISMATCH: evidence.requests[{idx}] expected {expected_sha}, got {actual_sha}"
            )
    return len(problems) == 0, problems


def replay_2x2(
    url: str,
    scope: Scope,
    *,
    expected_status: int,
    expected_substring: str,
    headers: dict[str, str] | None = None,
    limiter: RateLimiter | None = None,
) -> tuple[bool, str, list[dict[str, Any]]]:
    """Replay a GET request twice cleanly; returns (ok, stability_str, runs)."""
    lim = limiter or RateLimiter(5.0)
    runs: list[dict[str, Any]] = []
    passed = 0
    for _ in range(2):
        resp = fetch(url, scope, limiter=lim, headers=headers)
        ok = (
            resp.error is None
            and resp.status == expected_status
            and (not expected_substring or expected_substring in resp.text)
        )
        if ok:
            passed += 1
        runs.append({
            "url": url,
            "status": resp.status,
            "error": resp.error,
            "sha256": hashlib.sha256(resp.body).hexdigest(),
            "ok": ok,
        })
    return passed == 2, f"{passed}/2", runs
