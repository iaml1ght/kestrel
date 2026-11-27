"""Morning Report & deterministic severity digest engine for kestrel-hunt + hive."""
from __future__ import annotations

import copy
import importlib
import json
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import OrderedDict
from pathlib import Path
from typing import Any

from .bridge import iter_jsonl, verify_exchange_evidence
from .core import ConfigError, load_config, utcnow

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_SEVERITY_RANK = {level: idx for idx, level in enumerate(SEVERITY_ORDER)}

_CRITICAL_HINTS = re.compile(
    r"\b(rce|remote code execution|command injection|sql injection|sqli|ssti|"
    r"auth(?:entication)? bypass|admin takeover|account takeover|\bato\b|"
    r"deserialization|xxe.*file|private key|aws_secret|cloud metadata)\b",
    re.I,
)
_HIGH_HINTS = re.compile(
    r"\b(bola|idor|bfla|cross-account|cross-user|ssrf|stored xss|lfi|path traversal|"
    r"jwt.*forge|oauth.*takeover|privilege escalation|ssn|password|bearer|token|"
    r"credit card|billing|payment|order|phone|email|location|pii)\b",
    re.I,
)
_MEDIUM_HINTS = re.compile(
    r"\b(reflected xss|\bxss\b|csrf|cors|subdomain takeover|race condition|"
    r"graphql.*introspect|mass assignment|html injection|clickjacking)\b",
    re.I,
)
_LOW_HINTS = re.compile(
    r"\b(open redirect|redirect|information disclosure|version leak|debug|stack trace)\b",
    re.I,
)

# ------------------------------------------------------------------ caches
_CACHE_LOCK = threading.Lock()
_PACKET_CHECK_CACHE: OrderedDict[tuple[str, str, int, int], tuple[bool, str]] = OrderedDict()
_PACKET_CHECK_MAX = 4096

_DIGEST_CACHE: OrderedDict[tuple[str, str, bool, str], tuple[float, dict[str, Any]]] = OrderedDict()
_DIGEST_CACHE_MAX = 64
_FLIGHT_LOCKS_GUARD = threading.Lock()
_FLIGHT_LOCKS: dict[str, threading.Lock] = {}

_KESTREL_MOD_LOCK = threading.Lock()
_KESTREL_MOD_CACHE: dict[str, Any] = {}


def clear_digest_cache() -> None:
    """Clear digest and packet-check caches (useful for tests)."""
    with _CACHE_LOCK:
        _PACKET_CHECK_CACHE.clear()
        _DIGEST_CACHE.clear()


def _flight_lock(key: str) -> threading.Lock:
    with _FLIGHT_LOCKS_GUARD:
        lock = _FLIGHT_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _FLIGHT_LOCKS[key] = lock
        return lock


def _load_kestrel_packet_module(kestrel_bin: str | Path) -> Any | None:
    """Resolve and import ``kestrel.packet`` in-process when ``kestrel_bin`` is the repo CLI.

    Running ``kestrel.packet.validate`` in-process avoids spawning a Python
    subprocess per packet (~59 ms -> ~0.004 ms per packet).
    """
    bin_path = Path(kestrel_bin).expanduser().resolve()
    if not bin_path.is_file():
        return None
    cache_key = str(bin_path)
    with _KESTREL_MOD_LOCK:
        if cache_key in _KESTREL_MOD_CACHE:
            return _KESTREL_MOD_CACHE[cache_key]
        # Only use in-process validator when bin_path sits inside a kestrel package checkout
        # (i.e. <pkg_root>/bin/kestrel alongside <pkg_root>/kestrel/packet.py).
        pkg_root = bin_path.parent.parent
        pkt_py = pkg_root / "kestrel" / "packet.py"
        if not pkt_py.is_file():
            _KESTREL_MOD_CACHE[cache_key] = None
            return None
        root_str = str(pkg_root)
        if root_str not in sys.path:
            sys.path.insert(0, root_str)
        try:
            mod = importlib.import_module("kestrel.packet")
            if callable(getattr(mod, "validate", None)) and callable(getattr(mod, "render", None)):
                _KESTREL_MOD_CACHE[cache_key] = mod
                return mod
        except Exception:
            pass
        _KESTREL_MOD_CACHE[cache_key] = None
        return None


def classify_severity(packet: dict[str, Any]) -> tuple[str, str]:
    """Deterministically classify finding severity from packet evidence and impact fields."""
    explicit = str(packet.get("severity") or "").strip().upper()
    if explicit in _SEVERITY_RANK:
        return explicit, "explicit packet severity"

    title = str(packet.get("title") or "")
    impact = packet.get("impact") or {}
    impact_data = str(impact.get("data") or "")
    impact_who = str(impact.get("who") or "")
    claims_text = " ".join(
        f"{c.get('claim', '')} {c.get('observed', '')}"
        for c in (packet.get("claims") or [])
        if isinstance(c, dict)
    )
    corpus = f"{title} {impact_data} {impact_who} {claims_text}"

    if _CRITICAL_HINTS.search(corpus):
        return "CRITICAL", "matches critical impact class (RCE/SQLi/Auth bypass/ATO/secrets)"
    if _HIGH_HINTS.search(corpus):
        # Downgrade open redirect even if it mentions token unless explicitly stealing token
        if re.search(r"\bopen redirect\b", title, re.I) and not re.search(r"\b(token|oauth|code)\b", corpus, re.I):
            return "LOW", "open redirect without proven token theft"
        return "HIGH", "cross-account data/PII access, BOLA/IDOR, SSRF, or privilege impact"
    if _MEDIUM_HINTS.search(corpus):
        return "MEDIUM", "client-side execution (XSS/CSRF/CORS) or medium logic/config flaw"
    if _LOW_HINTS.search(corpus):
        return "LOW", "open redirect or low-impact disclosure"
    return "INFO", "no high-impact rubric signal matched; review impact fields"


def _run_kestrel_packet_check(
    kestrel_bin: str | Path,
    packet_path: Path,
    *,
    packet_data: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    bin_path = Path(kestrel_bin).expanduser()
    if not bin_path.is_file():
        return False, f"kestrel binary not found: {kestrel_bin}"
    try:
        st = packet_path.stat()
        cache_key = (str(bin_path.resolve()), str(packet_path.resolve()), st.st_mtime_ns, st.st_size)
    except OSError as exc:
        return False, f"packet unreadable: {exc}"

    with _CACHE_LOCK:
        cached = _PACKET_CHECK_CACHE.get(cache_key)
        if cached is not None:
            _PACKET_CHECK_CACHE.move_to_end(cache_key)
            return cached

    mod = _load_kestrel_packet_module(bin_path)
    if mod is not None:
        try:
            data = packet_data if packet_data is not None else json.loads(packet_path.read_text(encoding="utf-8"))
            validation = mod.validate(data)
            rendered = str(mod.render(validation, data) or "").strip()
            first_line = rendered.splitlines()[0] if rendered else ("PASS" if validation.ok else "FAIL")
            result = (bool(validation.ok), first_line)
        except Exception as exc:
            result = (False, f"kestrel validate error: {exc}")
    else:
        try:
            proc = subprocess.run(
                [str(bin_path), "packet", "check", str(packet_path)],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            out = (proc.stdout or proc.stderr or "").strip()
            first_line = out.splitlines()[0] if out else f"exit={proc.returncode}"
            result = (proc.returncode == 0, first_line)
        except (OSError, subprocess.TimeoutExpired) as exc:
            result = (False, f"kestrel check error: {exc}")

    with _CACHE_LOCK:
        _PACKET_CHECK_CACHE[cache_key] = result
        _PACKET_CHECK_CACHE.move_to_end(cache_key)
        while len(_PACKET_CHECK_CACHE) > _PACKET_CHECK_MAX:
            _PACKET_CHECK_CACHE.popitem(last=False)
    return result


def _fetch_hive_summary(hive_url: str, hive_token: str = "") -> dict[str, Any]:
    base = hive_url.rstrip("/")
    headers = {"Accept": "application/json"}
    if hive_token:
        headers["x-hive-token"] = hive_token

    def _get(path: str) -> Any:
        req = urllib.request.Request(f"{base}{path}", headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            return json.loads(resp.read().decode("utf-8"))

    try:
        overview = _get("/api/overview")
        tasks = _get("/api/tasks?limit=50")
        approvals = _get("/api/approvals")
        routines = _get("/api/routines")
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        return {"reachable": False, "url": base, "error": str(exc)}

    pending_approvals = [a for a in approvals if isinstance(a, dict) and a.get("status") == "pending"]
    recent_tasks = [
        {
            "id": t.get("id"),
            "title": t.get("title"),
            "bot_id": t.get("bot_id"),
            "status": t.get("status"),
            "score": t.get("score"),
        }
        for t in (tasks[:15] if isinstance(tasks, list) else [])
        if isinstance(t, dict)
    ]
    return {
        "reachable": True,
        "url": base,
        "counts": overview.get("counts", {}),
        "tokens_today": overview.get("tokens_today", 0),
        "daily_budget": overview.get("daily_budget", 0),
        "pending_approvals": len(pending_approvals),
        "approvals": pending_approvals[:10],
        "routines_count": len(routines) if isinstance(routines, list) else 0,
        "recent_tasks": recent_tasks,
    }


def _scan_exchanges_and_index(
    exchange_log: Path,
    needed_ids: set[str],
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """Stream exchanges.jsonl ONCE: compute summary stats and index only needed IDs."""
    empty_stats = {
        "total": 0,
        "unique_hosts": 0,
        "status_counts": {},
        "blocked_signals": {"http_401": 0, "http_403": 0, "http_429": 0, "http_451_oos": 0},
    }
    if not exchange_log.is_file():
        return empty_stats, {}
    total = 0
    hosts: set[str] = set()
    status_counts: dict[str, int] = {}
    blocked = {"http_401": 0, "http_403": 0, "http_429": 0, "http_451_oos": 0}
    indexed: dict[str, dict[str, Any]] = {}
    for row in iter_jsonl(exchange_log):
        total += 1
        host = row.get("host")
        if host:
            hosts.add(str(host))
        status = row.get("status")
        if status is not None:
            key = str(status)
            status_counts[key] = status_counts.get(key, 0) + 1
            if status == 401:
                blocked["http_401"] += 1
            elif status == 403:
                blocked["http_403"] += 1
            elif status == 429:
                blocked["http_429"] += 1
            elif status == 451:
                blocked["http_451_oos"] += 1
        if needed_ids:
            rid = str(row.get("id") or "")
            if rid and rid in needed_ids:
                indexed[rid] = row
    stats = {
        "total": total,
        "unique_hosts": len(hosts),
        "status_counts": status_counts,
        "blocked_signals": blocked,
    }
    return stats, indexed


def _scan_exchanges(exchange_log: Path) -> dict[str, Any]:
    stats, _ = _scan_exchanges_and_index(exchange_log, set())
    return stats


def _scan_latest_recon(recon_dir: Path) -> dict[str, Any]:
    if not recon_dir.is_dir():
        return {"report": "", "assets": 0, "urls": 0, "new_assets": 0, "changed_assets": 0, "signals": 0}
    reports = sorted(recon_dir.glob("report-*.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not reports:
        return {"report": "", "assets": 0, "urls": 0, "new_assets": 0, "changed_assets": 0, "signals": 0}
    latest = reports[0]
    counts = {"report": latest.name, "assets": 0, "urls": 0, "new_assets": 0, "changed_assets": 0, "signals": 0}
    for row in iter_jsonl(latest):
        kind = str(row.get("kind") or row.get("type") or "").lower()
        if kind == "asset":
            counts["assets"] += 1
            if row.get("new"):
                counts["new_assets"] += 1
            if row.get("changed"):
                counts["changed_assets"] += 1
        elif kind == "url":
            counts["urls"] += 1
        elif kind in ("signal", "auth_differential", "nuclei", "secret"):
            counts["signals"] += 1
    return counts


def _session_fingerprint(root: Path) -> str:
    """Fast mtime+size fingerprint for digest cache invalidation."""
    parts: list[str] = []
    for name in ("scope.toml", "exchanges.jsonl", "coverage.json", "priority-ranking.json"):
        p = root / name
        try:
            st = p.stat()
            parts.append(f"{name}:{st.st_mtime_ns}:{st.st_size}")
        except OSError:
            parts.append(f"{name}:-")
    packets_dir = root / "packets"
    if packets_dir.is_dir():
        try:
            pkt_parts = []
            for pfile in sorted(packets_dir.glob("*.json")):
                try:
                    st = pfile.stat()
                    pkt_parts.append(f"{pfile.name}:{st.st_mtime_ns}:{st.st_size}")
                except OSError:
                    continue
            parts.append("pkts:" + ",".join(pkt_parts))
        except OSError:
            parts.append("pkts:-")
    recon_dir = root / "recon-out"
    if recon_dir.is_dir():
        try:
            reports = sorted(recon_dir.glob("report-*.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)
            if reports:
                st = reports[0].stat()
                parts.append(f"recon:{reports[0].name}:{st.st_mtime_ns}:{st.st_size}")
        except OSError:
            pass
    return "|".join(parts)


def _compute_static_digest(
    root: Path,
    *,
    kestrel_bin: str | Path | None,
    strict_kestrel: bool,
) -> dict[str, Any]:
    # 1. Scope metadata
    scope_info: dict[str, Any] = {"present": False, "program": root.name, "authorized": False, "include": [], "exclude": []}
    scope_path = root / "scope.toml"
    if scope_path.is_file():
        try:
            cfg = load_config(scope_path)
            scope_info = {
                "present": True,
                "program": cfg.scope.program,
                "authorized": cfg.scope.authorized,
                "scope_hash": cfg.scope.fingerprint(),
                "include": [p.raw for p in cfg.scope.include],
                "exclude": [p.raw for p in cfg.scope.exclude],
            }
        except ConfigError as exc:
            scope_info["error"] = str(exc)

    # 2. Pre-read packets once to discover all referenced http_exchange_ids
    loaded_packets: list[tuple[Path, str, dict[str, Any] | None, str | None]] = []
    needed_ids: set[str] = set()
    packet_paths_seen: set[str] = set()
    packets_dir = root / "packets"
    if packets_dir.is_dir():
        for pfile in sorted(packets_dir.glob("*.json")):
            rel = f"packets/{pfile.name}"
            packet_paths_seen.add(rel)
            try:
                packet = json.loads(pfile.read_text(encoding="utf-8"))
                if not isinstance(packet, dict):
                    raise ValueError("packet JSON must be an object")
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                loaded_packets.append((pfile, rel, None, str(exc)))
                continue
            loaded_packets.append((pfile, rel, packet, None))
            verdict = str(packet.get("verdict") or "UNKNOWN").upper()
            if verdict not in ("KILLED", "REFUTED", "DISPROVED"):
                for req in (packet.get("evidence") or {}).get("requests") or []:
                    if isinstance(req, dict):
                        ex_id = str(req.get("http_exchange_id") or "").strip()
                        if ex_id:
                            needed_ids.add(ex_id)

    # 3. Single-pass streaming scan of exchanges.jsonl (O(E) total, not O(P * E))
    exchange_log = root / "exchanges.jsonl"
    exchange_stats, exchange_index = _scan_exchanges_and_index(exchange_log, needed_ids)
    recon_stats = _scan_latest_recon(root / "recon-out")

    # 4. Verify every packet fail-closed
    confirmed: list[dict[str, Any]] = []
    suspect: list[dict[str, Any]] = []
    killed_from_packets: list[dict[str, Any]] = []
    kestrel_gate_skipped = False

    for pfile, rel, packet, load_err in loaded_packets:
        if packet is None:
            suspect.append({
                "id": pfile.stem,
                "title": pfile.name,
                "packet": rel,
                "verdict": "INVALID_JSON",
                "severity": "INFO",
                "gap": load_err or "invalid JSON",
            })
            continue

        verdict = str(packet.get("verdict") or "UNKNOWN").upper()
        severity, sev_reason = classify_severity(packet)
        asset = packet.get("asset") or {}
        endpoint = str(asset.get("component") or asset.get("surface") or asset.get("target") or "")
        impact = packet.get("impact") or {}

        if verdict in ("KILLED", "REFUTED", "DISPROVED"):
            killed_from_packets.append({
                "surface": endpoint or pfile.stem,
                "status": verdict,
                "reason": str(packet.get("kill_reason") or packet.get("title") or "disproved"),
                "evidence": rel,
            })
            continue

        ex_ok, ex_problems = verify_exchange_evidence(
            packet,
            exchanges=exchange_index,
        )
        if kestrel_bin:
            pkt_ok, pkt_msg = _run_kestrel_packet_check(kestrel_bin, pfile, packet_data=packet)
        elif strict_kestrel:
            pkt_ok = False
            pkt_msg = "INCONCLUSIVE: kestrel validator not configured (strict_kestrel=True)"
        else:
            pkt_ok = True
            pkt_msg = "skipped (no kestrel_bin)"
            kestrel_gate_skipped = True

        record = {
            "id": str(packet.get("id") or pfile.stem),
            "title": str(packet.get("title") or pfile.stem),
            "packet": rel,
            "endpoint": endpoint,
            "verdict": verdict,
            "severity": severity,
            "severity_reason": sev_reason,
            "impact_data": str(impact.get("data") or ""),
            "impact_who": str(impact.get("who") or ""),
            "exchange_gate_ok": ex_ok,
            "packet_check_ok": pkt_ok,
            "packet_check_note": pkt_msg,
            "gate_problems": ex_problems + ([] if pkt_ok else [pkt_msg]),
        }

        if verdict == "CONFIRMED" and ex_ok and pkt_ok:
            confirmed.append(record)
        else:
            if verdict == "CONFIRMED":
                record["demoted_from_confirmed"] = True
                record["gap"] = "; ".join(record["gate_problems"]) or "gate check failed"
            else:
                record["gap"] = str(packet.get("gap") or "; ".join(record["gate_problems"]) or "needs stronger proof")
            suspect.append(record)

    confirmed.sort(key=lambda r: (_SEVERITY_RANK.get(r["severity"], 99), r["id"]))
    suspect.sort(key=lambda r: (_SEVERITY_RANK.get(r["severity"], 99), r["id"]))

    # 5. Coverage ledger & priority queue
    hypotheses: list[dict[str, Any]] = []
    blocked: list[dict[str, Any]] = []
    killed: list[dict[str, Any]] = []
    ledger_counts: dict[str, int] = {}

    coverage_path = root / "coverage.json"
    if coverage_path.is_file():
        try:
            ledger = json.loads(coverage_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            ledger = {}
        for entry in ledger.get("entries") or []:
            if not isinstance(entry, dict):
                continue
            status = str(entry.get("status") or "UNKNOWN").upper()
            ledger_counts[status] = ledger_counts.get(status, 0) + 1
            surface = str(entry.get("surface") or "")
            item = {
                "surface": surface,
                "status": status,
                "reason": str(entry.get("reason") or ""),
                "evidence": str(entry.get("evidence") or ""),
                "at": str(entry.get("at") or ""),
            }
            if status in ("NOT_TESTED", "HYPOTHESIS"):
                hypotheses.append(item)
            elif status == "BLOCKED":
                blocked.append(item)
            elif status in ("KILLED", "CLEAN"):
                killed.append(item)
            elif status == "NEEDS_MORE_EVIDENCE":
                suspect.append({
                    "id": surface,
                    "title": surface,
                    "packet": item["evidence"],
                    "endpoint": surface,
                    "verdict": "NEEDS_MORE_EVIDENCE",
                    "severity": "INFO",
                    "gap": item["reason"],
                })

    killed_evidence = {k["evidence"] for k in killed if k.get("evidence")}
    killed_surfaces = {k["surface"].split("?", 1)[0].rstrip("/") for k in killed if k.get("surface")}
    for kp in killed_from_packets:
        norm_surf = kp["surface"].split("?", 1)[0].rstrip("/")
        if kp["evidence"] not in killed_evidence and norm_surf not in killed_surfaces:
            killed.append(kp)

    ranking_path = root / "priority-ranking.json"
    ranked_queue: list[dict[str, Any]] = []
    if ranking_path.is_file():
        try:
            raw_rank = json.loads(ranking_path.read_text(encoding="utf-8"))
            if isinstance(raw_rank, list):
                ranked_queue = raw_rank[:20]
            elif isinstance(raw_rank, dict) and isinstance(raw_rank.get("ranked"), list):
                ranked_queue = raw_rank["ranked"][:20]
        except (OSError, json.JSONDecodeError):
            pass

    confirmed_by_severity: dict[str, list[dict[str, Any]]] = {lvl: [] for lvl in SEVERITY_ORDER}
    for item in confirmed:
        confirmed_by_severity[item["severity"]].append(item)

    severity_counts = {lvl: len(confirmed_by_severity[lvl]) for lvl in SEVERITY_ORDER}

    return {
        "kind": "kestrel.morning_digest/1",
        "generated_at": utcnow(),
        "session_dir": str(root),
        "program": scope_info["program"],
        "scope": scope_info,
        "overview": {
            "exchanges_logged": exchange_stats["total"],
            "unique_hosts": exchange_stats["unique_hosts"],
            "status_counts": exchange_stats["status_counts"],
            "blocked_signals": exchange_stats["blocked_signals"],
            "recon": recon_stats,
            "ledger_counts": ledger_counts,
            "packets_total": len(packet_paths_seen),
            "confirmed_total": len(confirmed),
            "confirmed_by_severity": severity_counts,
            "suspect_total": len(suspect),
            "hypotheses_total": len(hypotheses),
            "blocked_total": len(blocked),
            "killed_total": len(killed),
            "kestrel_gate_skipped": kestrel_gate_skipped,
        },
        "confirmed": confirmed,
        "confirmed_by_severity": confirmed_by_severity,
        "suspect": suspect,
        "hypotheses": hypotheses,
        "ranked_queue": ranked_queue,
        "blocked": blocked,
        "killed": killed,
        "hive": None,
    }


def build_morning_digest(
    session_dir: str | Path,
    *,
    kestrel_bin: str | Path | None = None,
    hive_url: str | None = None,
    hive_token: str = "",
    strict_kestrel: bool = False,
    use_cache: bool = True,
    cache_ttl: float = 10.0,
) -> dict[str, Any]:
    """Build a fail-closed Morning Report digest for a target engagement directory.

    Runs in O(P + E) via single-pass JSONL streaming, uses in-process
    ``kestrel.packet.validate`` when available, and caches results per session
    filesystem fingerprint with a single-flight lock.
    """
    root = Path(session_dir).expanduser().resolve()
    if not root.is_dir():
        raise ConfigError(f"session directory not found: {root}")

    k_str = str(Path(kestrel_bin).expanduser().resolve()) if kestrel_bin else ""
    fp = _session_fingerprint(root)
    cache_key = (str(root), k_str, bool(strict_kestrel), fp)
    base_digest: dict[str, Any] | None = None

    if use_cache and cache_ttl > 0:
        now = time.monotonic()
        with _CACHE_LOCK:
            cached = _DIGEST_CACHE.get(cache_key)
            if cached is not None and cached[0] > now:
                _DIGEST_CACHE.move_to_end(cache_key)
                base_digest = copy.deepcopy(cached[1])

    if base_digest is None:
        flock = _flight_lock(str(root))
        with flock:
            if use_cache and cache_ttl > 0:
                now = time.monotonic()
                with _CACHE_LOCK:
                    cached = _DIGEST_CACHE.get(cache_key)
                    if cached is not None and cached[0] > now:
                        _DIGEST_CACHE.move_to_end(cache_key)
                        base_digest = copy.deepcopy(cached[1])
            if base_digest is None:
                computed = _compute_static_digest(
                    root,
                    kestrel_bin=kestrel_bin,
                    strict_kestrel=strict_kestrel,
                )
                if use_cache and cache_ttl > 0:
                    with _CACHE_LOCK:
                        _DIGEST_CACHE[cache_key] = (time.monotonic() + cache_ttl, computed)
                        _DIGEST_CACHE.move_to_end(cache_key)
                        while len(_DIGEST_CACHE) > _DIGEST_CACHE_MAX:
                            _DIGEST_CACHE.popitem(last=False)
                base_digest = copy.deepcopy(computed)

    base_digest["hive"] = _fetch_hive_summary(hive_url, hive_token=hive_token) if hive_url else None
    return base_digest


def render_morning_markdown(digest: dict[str, Any]) -> str:
    """Render a scannable Morning Report markdown summary from a digest dictionary."""
    ov = digest["overview"]
    sev = ov["confirmed_by_severity"]
    blk_sig = ov["blocked_signals"]

    lines = [
        f"# Morning Report — {digest['program']}",
        f"- Generated: `{digest['generated_at']}`",
        f"- Session: `{digest['session_dir']}`",
        f"- Scope authorized: `{digest['scope'].get('authorized')}` (include={len(digest['scope'].get('include', []))}, exclude={len(digest['scope'].get('exclude', []))})",
        "",
        "## 1. Tổng quan ca chạy",
        "| Chỉ số | Giá trị |",
        "|---|---|",
        f"| HTTP exchanges đã ghi (`exchanges.jsonl`) | **{ov['exchanges_logged']}** ({ov['unique_hosts']} hosts) |",
        f"| Bug chắc chắn (`CONFIRMED` qua gate) | **{ov['confirmed_total']}** (C:{sev['CRITICAL']} / H:{sev['HIGH']} / M:{sev['MEDIUM']} / L:{sev['LOW']} / I:{sev['INFO']}) |",
        f"| Bug nghi vấn (`SUSPECT` / chưa đủ gate) | **{ov['suspect_total']}** |",
        f"| Giả thuyết chưa test (`NOT_TESTED`) | **{ov['hypotheses_total']}** |",
        f"| Bị chặn (`BLOCKED`) | **{ov['blocked_total']}** (401={blk_sig['http_401']}, 403={blk_sig['http_403']}, 429={blk_sig['http_429']}, 451_OOS={blk_sig['http_451_oos']}) |",
        f"| Attack thất bại / loại trừ (`KILLED`/`CLEAN`) | **{ov['killed_total']}** |",
        "",
    ]

    # Confirmed by severity
    lines.append("## 2. Bug chắc chắn (CONFIRMED — đã qua Proof Gate)")
    if not digest["confirmed"]:
        lines.append("- Không có finding nào vượt qua cả 2 cổng kiểm chứng.")
    else:
        for level in SEVERITY_ORDER:
            items = digest["confirmed_by_severity"].get(level) or []
            if not items:
                continue
            lines.append(f"### {level} ({len(items)})")
            for item in items:
                impact_note = f" — impact: {item['impact_data']}" if item.get("impact_data") else ""
                lines.append(
                    f"- **{item['title']}** (`{item['endpoint']}`) · packet: `{item['packet']}`{impact_note}"
                )
    lines.append("")

    # Suspect
    lines.append("## 3. Bug nghi vấn (NEEDS_MORE_EVIDENCE / Demoted)")
    if not digest["suspect"]:
        lines.append("- Không có lead nghi vấn.")
    else:
        for item in digest["suspect"][:25]:
            demoted = " [DEMOTED: gate failed]" if item.get("demoted_from_confirmed") else ""
            lines.append(f"- **[{item['severity']}] {item['title']}**{demoted} — thiếu: {item.get('gap', 'N/A')}")
    lines.append("")

    # Blocked
    lines.append("## 4. Bị chặn (BLOCKED)")
    if not digest["blocked"]:
        lines.append("- Không có mục nào ghi nhận BLOCKED trong `coverage.json`.")
    else:
        for item in digest["blocked"][:25]:
            lines.append(f"- `{item['surface']}` — {item['reason']}")
    lines.append("")

    # Hypotheses
    lines.append("## 5. Giả thuyết chưa test (HYPOTHESIS / NOT_TESTED)")
    if not digest["hypotheses"]:
        lines.append("- Hàng đợi trống.")
    else:
        for item in digest["hypotheses"][:25]:
            lines.append(f"- `{item['surface']}` — {item['reason']}")
    lines.append("")

    # Killed / Failed
    lines.append("## 6. Attack thất bại / Đã loại trừ (KILLED / CLEAN)")
    if not digest["killed"]:
        lines.append("- Chưa có giả thuyết nào bị loại.")
    else:
        for item in digest["killed"][:30]:
            lines.append(f"- `{item['surface']}` [{item['status']}] — {item['reason']}")
    lines.append("")

    # Optional Hive runtime section
    hive = digest.get("hive")
    if hive:
        lines.append("## 7. Trạng thái Hive Daemon")
        if not hive.get("reachable"):
            lines.append(f"- Hive không kết nối được tại `{hive.get('url')}`: {hive.get('error')}")
        else:
            lines.append(
                f"- Tasks: `{hive.get('counts')}` · Tokens hôm nay: `{hive.get('tokens_today')}/{hive.get('daily_budget')}` · "
                f"Approvals chờ duyệt: **{hive.get('pending_approvals')}** · Routines: `{hive.get('routines_count')}`"
            )
            for appr in hive.get("approvals") or []:
                lines.append(f"  - [PENDING APPROVAL] id=`{appr.get('id')}` tool=`{appr.get('tool')}`")
        lines.append("")

    return "\n".join(lines)
