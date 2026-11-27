"""Web chain planner: rank the cheapest legal probe that could prove impact.

Recon output is a list of surfaces, not a plan. This module reads those
surfaces plus recorded exchanges, extracts the signals that make a specific
bug class plausible (object ids, OAuth redirects, URL-fetch parameters, cache
headers, JWT-shaped tokens), and ranks chain hypotheses by expected value per
request. Every hypothesis carries a read-only probe, explicit kill criteria,
and the evidence roles a packet must fill, so a tester spends the next hour on
the surface most likely to produce a confirmed, in-scope finding.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlsplit

from .bridge import iter_jsonl
from .core import Config, ScopeError, utcnow

SCHEMA = "kestrel.hunt-plan/1"
SEVERITY_WEIGHT = {"critical": 45, "high": 32, "medium": 20, "low": 10}
STATIC_SUFFIXES = (
    ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".woff", ".woff2", ".ttf", ".eot", ".webp", ".mp4", ".pdf",
)
OBJECT_RE = re.compile(r"/(?:\d{1,12}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,})(?=/|$)")
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
TAKEOVER_MARKERS = (
    "NoSuchBucket", "There isn't a GitHub Pages site here", "Repository not found",
    "This domain is not configured", "project not found", "Unrecognized domain",
    "The specified bucket does not exist", "no such app",
)
ID_KEYS = {
    "id", "user", "user_id", "uid", "account", "account_id", "order", "order_id",
    "invoice", "booking", "tenant", "org", "organization", "project", "file_id",
    "message_id", "ticket", "customer",
}
REDIRECT_KEYS = {"redirect", "redirect_uri", "next", "return", "returnurl", "return_url", "continue", "dest", "destination", "callback"}
SSRF_KEYS = {"url", "uri", "target", "webhook", "callback", "image", "avatar", "fetch", "proxy", "feed", "host", "domain", "site"}
XSS_KEYS = {"q", "query", "search", "message", "comment", "name", "bio", "title", "description", "lang", "error"}
SQLI_KEYS = {"id", "filter", "sort", "order", "search", "q", "query", "category", "where"}
TRAVERSAL_KEYS = {"file", "path", "page", "template", "download", "filename", "dir", "folder"}
MASS_KEYS = {"role", "roles", "is_admin", "admin", "permissions", "plan", "credits", "balance"}
RACE_MARKERS = ("payment", "checkout", "redeem", "coupon", "transfer", "withdraw", "balance", "refund", "purchase", "claim")
SECRET_MARKERS = (".git", ".env", "swagger", "openapi", "backup", ".bak", "config", "actuator", "debug", "phpinfo")
AUTH_MARKERS = ("login", "logout", "signin", "sign_in", "oauth", "token", "session", "sso", "register", "password", "reset")
HOST_HEADER_MARKERS = ("reset", "forgot", "password", "email", "invite", "magic")
ADMIN_MARKERS = ("admin", "internal", "manage", "superuser", "root", "debug")
GRAPHQL_MARKERS = ("graphql", "gql")
UPLOAD_MARKERS = ("upload", "avatar", "attachment", "import", "image")
CACHE_HEADERS = ("x-cache", "cf-cache-status", "age", "via", "x-served-by", "cdn-cache-control")


@dataclass(frozen=True, slots=True)
class ChainTemplate:
    id: str
    title: str
    cwe: str
    severity: str
    signals: tuple[str, ...]
    cost: int
    risk: str
    accounts: str
    probe: str
    kill: tuple[str, ...]
    evidence: tuple[str, ...]
    require_all: bool = False
    note: str = ""


CATALOG: tuple[ChainTemplate, ...] = (
    ChainTemplate(
        "idor-object", "Object-level authorization bypass", "CWE-639", "high", ("idor",), 2, "low",
        "one low-privilege account",
        "With your own session, request the object you own, then one adjacent object id of the same shape. Compare owner/account fields; GET or HEAD only.",
        ("403/401 for the adjacent id", "identical owner field", "the id is a public catalogue key"),
        ("baseline exchange", "probe exchange", "owner-field comparison"),
    ),
    ChainTemplate(
        "idor-to-ato", "Cross-account object read could lead to takeover", "CWE-639", "critical", ("idor", "auth"), 4, "medium",
        "two consented test accounts",
        "Read account B's object with account A's session once; only after written approval, test one profile-email mutation on B. Never touch a real user.",
        ("no cross-account object read", "mutation rejected", "tenant boundary enforced server-side"),
        ("baseline A exchange", "cross-account exchange", "account A/B ownership proof", "mutation exchange if approved"),
        require_all=True,
    ),
    ChainTemplate(
        "bfla-admin", "Function-level authorization bypass", "CWE-285", "high", ("admin", "auth"), 2, "low",
        "one low-privilege account",
        "Replay one admin GET with the low-privilege session; stop at the first 401/403 and do not enumerate admin routes.",
        ("403/401 on every admin route", "admin route only reachable from a separate origin"),
        ("low-priv exchange", "admin-route exchange", "status comparison"),
        require_all=True,
    ),
    ChainTemplate(
        "oauth-redirect", "OAuth redirect_uri allows code or token theft", "CWE-601", "high", ("oauth", "redirect"), 2, "medium",
        "one test account",
        "Change redirect_uri to the engaged callback host only; check whether the authorization code or token is delivered there. Never use a third-party domain.",
        ("strict redirect allowlist", "state mismatch rejected", "code bound to client and redirect"),
        ("authorize request/response", "redirect target exchange", "state and code binding proof"),
        require_all=True,
    ),
    ChainTemplate(
        "jwt-forge", "JWT signature or algorithm confusion", "CWE-347", "high", ("jwt",), 2, "medium",
        "one test account",
        "Decode your own JWT, then test alg:none or a key-confusion variant against your own session only. Stop once the server rejects the modified token.",
        ("signature verified", "algorithm pinned", "modified token rejected"),
        ("original token metadata (redacted)", "modified-token exchange", "rejection or acceptance proof"),
    ),
    ChainTemplate(
        "ssrf-metadata", "Server-side request forgery to internal metadata", "CWE-918", "high", ("ssrf",), 2, "medium",
        "one low-privilege account",
        "Send your OOB listener URL first. Request 127.0.0.1 or a cloud metadata address only when the program explicitly allows internal SSRF testing; no port scanning.",
        ("URL validation rejects the listener", "DNS pinning blocks rebinding", "program forbids internal targets"),
        ("OOB callback log", "request exchange", "target-side fetch proof"),
    ),
    ChainTemplate(
        "host-header-reset", "Host header poisons password-reset links", "CWE-640", "high", ("host_header",), 2, "medium",
        "one test account",
        "Trigger one password-reset email for your own account with Host set to your OOB host; inspect the link only. Do not mail another person.",
        ("link uses canonical host", "Host ignored by mailer", "token invalid for the altered host"),
        ("reset request exchange", "received email headers/body", "link host comparison"),
    ),
    ChainTemplate(
        "exposed-secrets", "Exposed config, VCS, or debug endpoint", "CWE-538", "high", ("secrets",), 1, "low",
        "none",
        "GET the candidate path once with a cache-buster and compare against a known-404 baseline. Do not download databases or private keys.",
        ("uniform 404/403", "path is a decoy", "content is a public file with no secret"),
        ("baseline 404 exchange", "candidate exchange", "body hash or redacted excerpt"),
    ),
    ChainTemplate(
        "xss-session", "Reflected or stored XSS in an authenticated surface", "CWE-79", "medium", ("xss",), 2, "low",
        "one test account",
        "Inject a benign canary (khxss plus random digits) into one reflected parameter; verify encoding and context. No cookie-stealing payloads.",
        ("canary is encoded in every context", "response is JSON and not rendered", "CSP blocks inline execution"),
        ("baseline exchange", "canary exchange", "response context excerpt"),
    ),
    ChainTemplate(
        "sqli-error", "SQL injection through a filter or id parameter", "CWE-89", "high", ("sqli",), 2, "low",
        "one test account",
        "Append a single quote to one parameter and compare status, length, and error text with the baseline. No UNION or time-based payloads before an error signal.",
        ("identical response and no error", "parameter is numeric-cast", "WAF blocks every variant"),
        ("baseline exchange", "quote exchange", "error or length delta"),
    ),
    ChainTemplate(
        "graphql-idor", "GraphQL node lookup leaks other objects", "CWE-639", "medium", ("graphql",), 2, "low",
        "one low-privilege account",
        "POST one introspection query; if enabled, query node(id:) for an object you own and one sibling id. Read-only, one request each.",
        ("introspection disabled", "node resolver enforces ownership", "global ids are signed and unguessable"),
        ("introspection exchange", "owned-node exchange", "sibling-node exchange"),
    ),
    ChainTemplate(
        "mass-assignment", "Mass assignment elevates a profile field", "CWE-915", "high", ("mass_assignment",), 2, "medium",
        "one test account",
        "PATCH your own profile with one non-privileged field (for example role: user) plus is_admin: false; check whether the server accepts it. Never escalate another account.",
        ("unknown fields are rejected", "role changes require an admin route", "response echoes but ignores the field"),
        ("baseline profile exchange", "PATCH exchange", "field echo or persistence proof"),
    ),
    ChainTemplate(
        "upload-stored", "Uploaded file is served as active content", "CWE-434", "high", ("upload",), 3, "medium",
        "one test account",
        "Upload a harmless SVG or HTML file with a canary under your account, fetch it back, and inspect Content-Type, Content-Disposition, and CSP. No executable payload.",
        ("file is served as attachment", "content type is forced", "separate download origin"),
        ("upload exchange", "fetch-back exchange", "stored response headers"),
    ),
    ChainTemplate(
        "path-traversal", "Path traversal reads a local file", "CWE-22", "high", ("traversal",), 2, "medium",
        "one low-privilege account",
        "Replace one path segment with ../../etc/hostname; stop as soon as the response is not a file read. Do not target secrets.",
        ("path is normalized", "response is a template 404", "allowlist restricts to one directory"),
        ("baseline exchange", "traversal exchange", "file-content excerpt"),
    ),
    ChainTemplate(
        "cors-credentials", "Credentialed CORS reflects an arbitrary origin", "CWE-942", "medium", ("cors",), 2, "low",
        "one test account",
        "Send Origin: https://your-canary.invalid on an authenticated GET; check whether Access-Control-Allow-Origin reflects it with credentials true. Do not exfiltrate data.",
        ("no ACAO reflection", "wildcard without credentials", "origin allowlist enforced"),
        ("request headers", "response ACAO/ACAC headers", "authenticated body proof"),
    ),
    ChainTemplate(
        "cache-poison", "Unkeyed header poisons a shared cache", "CWE-525", "medium", ("cache",), 2, "medium",
        "none",
        "Add one unkeyed header (X-Forwarded-Host: canary) with a cache-buster; confirm HIT twice. Do not poison a shared production cache beyond your own URL.",
        ("no cache or MISS every time", "header is keyed", "cache ignores the response"),
        ("MISS exchange", "HIT exchange", "poisoned response headers/body"),
    ),
    ChainTemplate(
        "race-redeem", "Single-use token or credit is redeemable twice", "CWE-362", "medium", ("race",), 3, "medium",
        "one test account",
        "Sequential replay first; only if the program permits, fire two parallel requests for a single-use token you own. No financial transactions.",
        ("second use rejected", "idempotency key enforced", "balance unchanged"),
        ("first-use exchange", "replay exchange", "balance/credit delta"),
    ),
    ChainTemplate(
        "subdomain-takeover", "Dangling DNS points at an unclaimed service", "CWE-350", "medium", ("takeover",), 1, "low",
        "none",
        "Resolve the CNAME and request the host once; claim only if the service page says unclaimed and the program allows it.",
        ("CNAME points to owned infrastructure", "service is claimed", "program excludes takeover testing"),
        ("DNS CNAME record", "HTTP response body fingerprint", "ownership proof"),
    ),
)
CATALOG_BY_ID = {template.id: template for template in CATALOG}
CATALOG_BY_SIGNAL: dict[str, list[ChainTemplate]] = {}
for _template in CATALOG:
    for _signal in _template.signals:
        CATALOG_BY_SIGNAL.setdefault(_signal, []).append(_template)


def _lower_headers(headers: Any) -> dict[str, str]:
    if not isinstance(headers, dict):
        return {}
    return {str(key).lower(): str(value) for key, value in headers.items()}


def _host_key(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def _query_keys(url: str) -> list[str]:
    return [key.lower() for key, _value in parse_qsl(urlsplit(url).query, keep_blank_values=True)]


def _exchange_observations(exchanges: Iterable[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    observations: dict[str, dict[str, Any]] = {}
    for exchange in exchanges:
        url = str(exchange.get("url") or "")
        host = _host_key(url)
        if not host:
            continue
        info = observations.setdefault(host, {
            "cache": False, "cors": False, "jwt": False, "takeover": False,
            "auth_cookie": False, "server": "",
            "cache_urls": set(), "cors_urls": set(), "jwt_urls": set(),
        })
        headers = _lower_headers(exchange.get("response_headers"))
        if any(name in headers for name in CACHE_HEADERS):
            info["cache"] = True
            info["cache_urls"].add(url)
        if "access-control-allow-origin" in headers:
            info["cors"] = True
            info["cors_urls"].add(url)
        if headers.get("server"):
            info["server"] = headers["server"][:80]
        request_headers = _lower_headers(exchange.get("request_headers"))
        authorization = request_headers.get("authorization", "")
        if authorization.lower().startswith("bearer ") and JWT_RE.search(authorization):
            info["jwt"] = True
            info["jwt_urls"].add(url)
        set_cookie = headers.get("set-cookie", "")
        if "httponly" in set_cookie.lower() and ("session" in set_cookie.lower() or "auth" in set_cookie.lower()):
            info["auth_cookie"] = True
        body = str(exchange.get("response_body") or "")[:65536]
        if any(marker in body for marker in TAKEOVER_MARKERS):
            info["takeover"] = True
    return observations


def extract_signals(surface: dict[str, Any], observations: dict[str, dict[str, Any]] | None = None) -> dict[str, dict[str, Any]]:
    """Return proof-relevant signals for one surface, keyed by chain signal."""
    url = str(surface.get("url") or "")
    parts = urlsplit(url)
    path = (parts.path or "/").lower()
    query = parts.query.lower()
    keys = _query_keys(url)
    method = str(surface.get("method") or "GET").upper()
    haystack = f"{path}?{query}"
    signals: dict[str, dict[str, Any]] = {}
    object_match = OBJECT_RE.search(parts.path or "")
    id_param = next((key for key in keys if key in ID_KEYS), "")
    if object_match or id_param:
        signals["idor"] = {
            "object": object_match.group(0).strip("/") if object_match else "1",
            "param": id_param,
        }
    if any(marker in haystack for marker in AUTH_MARKERS) or (observations or {}).get(_host_key(url), {}).get("auth_cookie"):
        signals["auth"] = {}
    if any(marker in haystack for marker in ("oauth", "authorize", "consent", "client_id", "redirect_uri")):
        signals["oauth"] = {}
    redirect_param = next((key for key in keys if key in REDIRECT_KEYS), "")
    if redirect_param or any(marker in path for marker in ("redirect", "callback", "return")):
        signals["redirect"] = {"param": redirect_param or "redirect_uri"}
    ssrf_param = next((key for key in keys if key in SSRF_KEYS), "")
    if ssrf_param:
        signals["ssrf"] = {"param": ssrf_param}
    xss_param = next((key for key in keys if key in XSS_KEYS), "")
    if xss_param:
        signals["xss"] = {"param": xss_param}
    sqli_param = next((key for key in keys if key in SQLI_KEYS), "")
    if sqli_param:
        signals["sqli"] = {"param": sqli_param}
    traversal_param = next((key for key in keys if key in TRAVERSAL_KEYS), "")
    if traversal_param:
        signals["traversal"] = {"param": traversal_param}
    if any(marker in haystack for marker in GRAPHQL_MARKERS):
        signals["graphql"] = {}
    if any(marker in path for marker in UPLOAD_MARKERS):
        signals["upload"] = {}
    if any(marker in path for marker in ADMIN_MARKERS):
        signals["admin"] = {}
    if any(marker in haystack for marker in HOST_HEADER_MARKERS) and any(marker in haystack for marker in ("reset", "forgot", "email", "invite")):
        signals["host_header"] = {}
    if any(marker in path for marker in SECRET_MARKERS):
        signals["secrets"] = {}
    if any(marker in haystack for marker in RACE_MARKERS):
        signals["race"] = {}
    content_type = str(surface.get("content_type") or "").lower()
    profile_path = any(marker in path for marker in ("profile", "settings", "account", "user"))
    if method in ("PATCH", "PUT") or (method == "POST" and "json" in content_type and profile_path):
        if any(key in keys for key in MASS_KEYS) or method in ("PATCH", "PUT") or profile_path:
            signals["mass_assignment"] = {"method": method}
    info = (observations or {}).get(_host_key(url), {})
    if url in info.get("cache_urls", set()):
        signals["cache"] = {}
    if url in info.get("cors_urls", set()):
        signals["cors"] = {}
    if url in info.get("jwt_urls", set()) or any(key in ("jwt", "token", "access_token") for key in keys):
        signals["jwt"] = {}
    if info.get("takeover"):
        signals["takeover"] = {}
    return signals


def _is_static(url: str) -> bool:
    return (urlsplit(url).path or "").lower().endswith(STATIC_SUFFIXES)


def _surface_score(surface: dict[str, Any]) -> float:
    try:
        return float(surface.get("score") or 0)
    except (TypeError, ValueError):
        return 0.0


def _render_probe(template: ChainTemplate, surface: dict[str, Any], signals: dict[str, dict[str, Any]]) -> dict[str, Any]:
    url = str(surface.get("url") or "")
    parts = urlsplit(url)
    param = ""
    for name in template.signals:
        detail = signals.get(name) or {}
        param = str(detail.get("param") or detail.get("object") or "")
        if param:
            break
    if not param:
        keys = _query_keys(url)
        param = keys[0] if keys else "id"
    instruction = (template.probe
        .replace("%URL%", url)
        .replace("%PARAM%", param)
        .replace("%HOST%", parts.hostname or "")
        .replace("%OBJECT%", str((signals.get("idor") or {}).get("object") or "1")))
    return {
        "method": "GET" if template.id in ("exposed-secrets", "subdomain-takeover") else str(surface.get("method") or "GET").upper(),
        "url": url,
        "param": param,
        "instruction": instruction,
        "accounts": template.accounts,
        "risk": template.risk,
        "requests": template.cost,
    }


def _score_hypothesis(template: ChainTemplate, surface: dict[str, Any], matched: list[str]) -> float:
    score = SEVERITY_WEIGHT.get(template.severity, 10)
    score += 6 * len(matched)
    score += min(_surface_score(surface), 60.0) * 0.25
    if template.require_all:
        score += 8 if len(matched) == len(template.signals) else -20
    status = surface.get("status")
    if status in (200, 201, 202, 204):
        score += 5
    elif status in (401, 403):
        score += 3
    elif status == 404:
        score -= 5
    if str(surface.get("method") or "GET").upper() == "GET":
        score += 3
    if template.risk == "medium":
        score -= 4
    return round(score, 1)


def build_hunt_plan(
    surfaces: Iterable[dict[str, Any]],
    *,
    exchanges: Iterable[dict[str, Any]] | None = None,
    top: int = 12,
    target: str = "",
    generated_at: str = "",
) -> dict[str, Any]:
    """Rank chain hypotheses across surfaces; deterministic for identical input."""
    exchange_list = list(exchanges or [])
    surface_list = list(surfaces)
    observations = _exchange_observations(exchange_list)
    candidates: list[dict[str, Any]] = []
    seen_surfaces: set[str] = set()
    static_skipped = 0
    for surface in surface_list:
        url = str(surface.get("url") or "").strip()
        if not url.startswith(("http://", "https://")):
            continue
        key = f"{str(surface.get('method') or 'GET').upper()} {url}"
        if key in seen_surfaces:
            continue
        seen_surfaces.add(key)
        if _is_static(url):
            static_skipped += 1
            continue
        signals = extract_signals(surface, observations)
        if not signals:
            continue
        for template in CATALOG:
            matched = [name for name in template.signals if name in signals]
            if not matched:
                continue
            if template.require_all and len(matched) != len(template.signals):
                continue
            score = _score_hypothesis(template, surface, matched)
            if score <= 0:
                continue
            candidates.append({
                "chain": template.id,
                "title": template.title,
                "cwe": template.cwe,
                "severity": template.severity,
                "score": score,
                "surface": f"{str(surface.get('method') or 'GET').upper()} {url}",
                "url": url,
                "status": surface.get("status"),
                "why": [f"{name} signal on {urlsplit(url).path or '/'}" for name in matched],
                "probe": _render_probe(template, surface, signals),
                "kill_criteria": list(template.kill),
                "evidence_required": list(template.evidence),
                "matched_signals": matched,
                "scope": "in-scope",
                "note": template.note,
            })
    signal_map = {
        f"{str(surface.get('method') or 'GET').upper()} {str(surface.get('url') or '')}": extract_signals(surface, observations)
        for surface in surface_list
    }
    candidates.sort(key=lambda item: (-item["score"], item["chain"], item["surface"]))
    selected: list[dict[str, Any]] = []
    per_url: dict[str, int] = {}
    per_chain: dict[str, int] = {}
    for candidate in candidates:
        if per_url.get(candidate["url"], 0) >= 2:
            continue
        if per_chain.get(candidate["chain"], 0) >= 3:
            continue
        candidate["rank"] = len(selected) + 1
        selected.append(candidate)
        per_url[candidate["url"]] = per_url.get(candidate["url"], 0) + 1
        per_chain[candidate["chain"]] = per_chain.get(candidate["chain"], 0) + 1
        if len(selected) >= max(1, int(top)):
            break
    coverage_gaps = _coverage_gaps(surface_list, selected, signal_map)
    return {
        "schema": SCHEMA,
        "generated_at": generated_at or utcnow(),
        "target": (target or _host_key(selected[0]["url"])) if selected else target,
        "surfaces_analyzed": len(seen_surfaces),
        "exchanges_analyzed": len(exchange_list),
        "static_skipped": static_skipped,
        "hypotheses": selected,
        "coverage_gaps": coverage_gaps,
        "notes": [
            "Probes are read-only by default; mutation or parallel requests need written program approval.",
            "An unconfirmed hypothesis is not a finding: attach baseline and probe exchanges to the packet.",
        ],
    }


def _coverage_gaps(
    surfaces: Iterable[dict[str, Any]],
    selected: list[dict[str, Any]],
    signal_map: dict[str, dict[str, dict[str, Any]]],
) -> list[dict[str, Any]]:
    planned_paths = {urlsplit(item["url"]).path or "/" for item in selected}
    gaps: list[dict[str, Any]] = []
    for surface in surfaces:
        url = str(surface.get("url") or "")
        path = urlsplit(url).path or "/"
        if not path or path in planned_paths:
            continue
        if path in ("/", "/health", "/favicon.ico", "/robots.txt"):
            continue
        if _is_static(url):
            continue
        key = f"{str(surface.get('method') or 'GET').upper()} {url}"
        local_signals = {name for name in (signal_map.get(key) or {}) if name != "auth"}
        if local_signals:
            continue
        gaps.append({"surface": f"{str(surface.get('method') or 'GET').upper()} {path}", "reason": "no chain signal; probe manually or archive"})
        if len(gaps) >= 15:
            break
    return gaps


def render_hunt_markdown(plan: dict[str, Any]) -> str:
    lines = [
        f"# Hunt plan - {plan.get('target') or 'engagement'}",
        "",
        f"Generated: {plan.get('generated_at')}",
        f"Surfaces analyzed: {plan.get('surfaces_analyzed')} | Exchanges: {plan.get('exchanges_analyzed')} | "
        f"Static skipped: {plan.get('static_skipped')}",
        "",
        "## Ranked hypotheses",
    ]
    hypotheses = plan.get("hypotheses") or []
    if not hypotheses:
        lines.append("- No chain signal found. Import proxy history or add surfaces, then rerun.")
    for item in hypotheses:
        lines.extend([
            "",
            f"### {item['rank']}. {item['title']} - {item['severity'].upper()} ({item['cwe']})",
            f"- Surface: `{item['surface']}`",
            f"- Score: {item['score']}",
            f"- Why: {'; '.join(item['why'])}",
            f"- Probe ({item['probe']['method']} {item['probe']['url']}): {item['probe']['instruction']}",
            f"- Accounts: {item['probe']['accounts']} | Requests: {item['probe']['requests']} | Risk: {item['probe']['risk']}",
            f"- Kill if: {'; '.join(item['kill_criteria'])}",
            f"- Evidence required: {', '.join(item['evidence_required'])}",
        ])
    gaps = plan.get("coverage_gaps") or []
    if gaps:
        lines.extend(["", "## Coverage gaps", ""])
        for gap in gaps:
            lines.append(f"- `{gap['surface']}` - {gap['reason']}")
    notes = plan.get("notes") or []
    if notes:
        lines.extend(["", "## Rules", ""])
        lines.extend(f"- {note}" for note in notes)
    return "\n".join(lines).rstrip() + "\n"


def load_surfaces(session: str | Path) -> list[dict[str, Any]]:
    root = Path(session).expanduser()
    ranking_path = root / "priority-ranking.json"
    surfaces: list[dict[str, Any]] = []
    if ranking_path.is_file():
        try:
            data = json.loads(ranking_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = []
        if isinstance(data, list):
            surfaces = [row for row in data if isinstance(row, dict) and row.get("url")]
    if not surfaces:
        tool_path = root / "tool-surfaces.jsonl"
        if tool_path.is_file():
            surfaces = [row for row in iter_jsonl(tool_path) if row.get("url")]
    if not surfaces:
        exchange_path = root / "exchanges.jsonl"
        seen: set[str] = set()
        for row in iter_jsonl(exchange_path):
            url = str(row.get("url") or "")
            method = str(row.get("method") or "GET").upper()
            key = f"{method} {url}"
            if not url or key in seen:
                continue
            seen.add(key)
            surfaces.append({
                "url": url,
                "method": method,
                "status": row.get("status"),
                "source": "exchange",
            })
    return surfaces


def load_exchanges(session: str | Path, *, limit: int = 20000) -> list[dict[str, Any]]:
    path = Path(session).expanduser() / "exchanges.jsonl"
    rows: list[dict[str, Any]] = []
    for row in iter_jsonl(path):
        rows.append(row)
        if len(rows) >= limit:
            break
    return rows


def plan_from_session(
    session: str | Path,
    *,
    config: Config | None = None,
    top: int = 12,
    write: bool = True,
    generated_at: str = "",
) -> dict[str, Any]:
    """Build a hunt plan from a session; scope-gate every surface if config is given."""
    root = Path(session).expanduser()
    surfaces = load_surfaces(root)
    exchanges = load_exchanges(root)
    # Ranking is the primary queue, but proxy history often contains endpoints
    # the crawler never saw. Merge exchange-only rows with a neutral score so a
    # real OAuth/IDOR surface is not invisible just because it was browsed by
    # hand; build_hunt_plan still caps and scores it below high-priority rows.
    seen = {
        f"{str(row.get('method') or 'GET').upper()} {row.get('url')}"
        for row in surfaces
    }
    for exchange in exchanges:
        url = str(exchange.get("url") or "")
        method = str(exchange.get("method") or "GET").upper()
        key = f"{method} {url}"
        if not url or key in seen:
            continue
        seen.add(key)
        surfaces.append({
            "url": url,
            "method": method,
            "status": exchange.get("status"),
            "source": "exchange",
            "score": 12,
        })
    if config is not None:
        in_scope: list[dict[str, Any]] = []
        dropped = 0
        for surface in surfaces:
            try:
                config.scope.check_url(str(surface.get("url") or ""))
            except ScopeError:
                dropped += 1
                continue
            in_scope.append(surface)
        surfaces = in_scope
    else:
        dropped = 0
    plan = build_hunt_plan(
        surfaces,
        exchanges=exchanges,
        top=top,
        target=root.name,
        generated_at=generated_at,
    )
    plan["out_of_scope_dropped"] = dropped
    if write:
        (root / "hunt-plan.json").write_text(
            json.dumps(plan, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        (root / "hunt-plan.md").write_text(render_hunt_markdown(plan), encoding="utf-8")
    return plan


__all__ = [
    "CATALOG",
    "CATALOG_BY_ID",
    "ChainTemplate",
    "SCHEMA",
    "build_hunt_plan",
    "extract_signals",
    "load_exchanges",
    "load_surfaces",
    "plan_from_session",
    "render_hunt_markdown",
]
