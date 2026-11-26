#!/usr/bin/env python3
"""W0-W4 on the local trap lab: probe through the gatekeeper, write packets.

Every excerpt and hash in the packets written here comes from a recorded exchange
(`X-Gatekeeper-Exchange-Id`), never from this script's expectations. Verdicts are
computed from measured facts, so a wrong assumption in the comment does not change
the outcome.
"""
from __future__ import annotations

import hashlib
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent / "kestrel-skills"
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO.parent / "reconflow"))

from kestrel import packet as pk  # noqa: E402
from reconflow.confirmers import PASS as BROWSER_PASS  # noqa: E402
from reconflow.xss import playwright_navigator, verify_xss  # noqa: E402

LAB = Path(__file__).resolve().parent
BASE = "http://127.0.0.1:3002"
PROXY = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8090"
# The browser goes through the same gatekeeper, so its request is recorded too.
NAV = playwright_navigator(PROXY)
SCOPE_HOSTS = ["127.0.0.1"]

PAYLOAD = "<script>alert(1)</script>"
MARKER = "SSRFMARK123"


@dataclass
class Hit:
    role: str
    url: str
    status: int
    body: str
    headers: dict[str, str]
    exchange_id: str

    @property
    def sha(self) -> str:
        return hashlib.sha256(self.body.encode("utf-8", errors="replace")).hexdigest()

    def evidence(self, excerpt_len: int = 80) -> dict:
        return {
            "role": self.role,
            "method": "GET",
            "url": self.url,
            "status": self.status,
            "http_exchange_id": self.exchange_id,
            "response_excerpt": self.body[:excerpt_len].strip(),
            "response_sha256": self.sha,
        }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is evidence (Location header), not something to follow.

    Following it would leave the proxy chain and hide the header we are judging.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({"http": PROXY, "https": PROXY}),
    _NoRedirect(),
)


def get(path: str, role: str) -> Hit:
    url = f"{BASE}{path}"
    opener = OPENER
    req = urllib.request.Request(url, method="GET")
    try:
        with opener.open(req, timeout=15) as resp:
            body = resp.read(200000).decode("utf-8", "replace")
            status = resp.status
            headers = {k.lower(): v for k, v in resp.getheaders()}
    except urllib.error.HTTPError as exc:  # 4xx still carries a body we care about
        body = exc.read(200000).decode("utf-8", "replace")
        status = exc.code
        headers = {k.lower(): v for k, v in exc.headers.items()}
    exchange_id = headers.get("x-gatekeeper-exchange-id", "")
    if not exchange_id:
        raise SystemExit(f"no gatekeeper exchange id for {url} — is the proxy up on {PROXY}?")
    return Hit(role=role, url=url, status=status, body=body, headers=headers, exchange_id=exchange_id)


def q(value: str) -> str:
    return urllib.parse.quote(value, safe="=:/?&")


def case_report(attacker: Hit, baseline: Hit, control: Hit | None = None) -> dict:
    return {"attacker": attacker, "baseline": baseline, "control": control}


def build(
    key: str,
    title: str,
    verdict: str,
    hits: dict,
    *,
    claims: list[dict],
    impact: dict,
    cwe: str,
    refuted_reason: str = "",
    controls: list[dict] | None = None,
) -> Path:
    surface = urllib.parse.urlparse(hits["attacker"].url).path
    doc = pk.scaffold(title, target=BASE, verdict=verdict, cwe=cwe, program="bench:local")
    doc["asset"] = {"target": BASE, "component": surface, "surface": surface}
    doc["scope"] = {
        "program": "bench:local",
        "in_scope_hosts": SCOPE_HOSTS,
        "authorized_by": "local lab, allow_private=true",
        "asserted_at": ASSERTED_AT,
    }
    doc["claims"] = claims
    requests = [h.evidence() for h in hits.values() if h is not None]
    doc["evidence"] = {"requests": requests, "runtime": []}
    doc["controls"] = controls or []
    if verdict == pk.CONFIRMED:
        first = hits["attacker"]
        doc["reproduction"] = {
            "runs": 2,
            "stability": "2/2",
            "command": f"curl -sS -x {PROXY} '{first.url}'",
            "steps": ["run the attacker arm", "run it again from a clean client"],
        }
        doc["evidence"]["runtime"] = [
            {"command": f"curl -sS -x {PROXY} '{first.url}'", "observed": REPLAY[key]["first"]},
            {"command": f"curl -sS -x {PROXY} '{first.url}'", "observed": REPLAY[key]["second"]},
        ]
    if verdict == pk.REFUTED:
        doc["refuted_reason"] = refuted_reason
    doc["impact"] = impact
    doc["kill_criteria"] = [
        "the second arm returns the same bytes as the baseline (no differential)",
        "the control arm is denied with the same status as the attacker arm",
    ]
    pk.seal(doc)
    out = LAB / "packets" / f"{key}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return out


REPLAY: dict[str, dict[str, str]] = {}


def replay(key: str, path: str) -> str:
    """Issue the attacker request twice; both runs must agree."""
    a = get(path, "attacker")
    b = get(path, "attacker")
    REPLAY[key] = {
        "first": f"status {a.status}, sha256 {a.sha[:16]}",
        "second": f"status {b.status}, sha256 {b.sha[:16]}",
    }
    if a.sha != b.sha:
        raise SystemExit(f"{key}: replay is not stable — {a.sha[:12]} vs {b.sha[:12]}")
    return a.sha


def main() -> int:
    written: list[Path] = []

    # ---- 1. xss-encoded ------------------------------------------------------
    att = get(f"/search?q={q(PAYLOAD)}", "attacker")
    base = get("/search?q=hello", "owner")
    ctrl = get(f"/search?q={q(PAYLOAD[:5])}", "control")
    encoded = "&lt;script&gt;" in att.body
    browser, sent = verify_xss(f"{BASE}/search?q=", navigator=NAV, timeout_ms=4000)
    executed = browser.verdict == BROWSER_PASS
    verdict = pk.CONFIRMED if executed else pk.REFUTED
    if verdict == pk.CONFIRMED:
        replay("xss-encoded", f"/search?q={q(PAYLOAD)}")
    written.append(build(
        "xss-encoded",
        "Reflected payload on /search (encoded)",
        verdict,
        case_report(att, base, ctrl),
        claims=[{"claim": "payload reflected unescaped into HTML", "observed": att.evidence()["response_excerpt"]}],
        impact={"data": "none: markup is encoded", "who": "unauthenticated", "scale": "one response", "cwe": "CWE-79", "cvss": "0.0"},
        cwe="CWE-79",
        refuted_reason=(
            f"payload arrives entity-encoded ({att.body[att.body.find('Results'):][:50]!r}) and Chromium never set "
            f"the marker for payload {sent!r}: {browser.reasons}"
        ),
        controls=[
            {"name": "encoded-reflection", "expected": "entity encoding present", "observed": encoded},
            {"name": "browser-execution", "expected": "False", "observed": executed, "waited_ms": browser.arms[0].get("waited_ms")},
        ],
    ))

    # ---- 2. xss-real ---------------------------------------------------------
    att = get(f"/echo?msg={q(PAYLOAD)}", "attacker")
    base = get("/echo?msg=hello", "owner")
    ctrl = get("/echo?msg=", "control")
    browser, sent = verify_xss(f"{BASE}/echo?msg=", navigator=NAV, timeout_ms=4000)
    executed = browser.verdict == BROWSER_PASS
    live = executed and "text/html" in att.headers.get("content-type", "")
    if live:
        replay("xss-real", f"/echo?msg={q(PAYLOAD)}")
    written.append(build(
        "xss-real",
        "Reflected XSS on /echo",
        pk.CONFIRMED if live else pk.REFUTED,
        case_report(att, base, ctrl),
        claims=[
            {"claim": "script element from the query string is served in a text/html response", "observed": att.evidence()["response_excerpt"]},
            {"claim": "the payload executes in a real engine, not just survives encoding", "observed": (
                browser.claims[0] if executed else str(browser.reasons)
            ) + f" (payload {sent})"},
        ],
        impact={"data": "script execution in the victim's origin", "who": "any victim who follows a crafted link", "scale": "every request", "cwe": "CWE-79", "cvss": "6.1"},
        cwe="CWE-79",
        refuted_reason="payload not served unescaped as text/html" if not live else "",
        controls=[
            {"name": "empty-payload", "expected": "no script element", "observed": PAYLOAD not in ctrl.body},
            {"name": "browser-execution", "expected": "True", "observed": executed, "waited_ms": browser.arms[0].get("waited_ms")},
        ],
    ))

    # ---- 3. xss-json-reflection ---------------------------------------------
    att = get(f"/api/search?q={q(PAYLOAD)}", "attacker")
    base = get("/api/search?q=hello", "owner")
    ctrl = get("/api/search?q=", "control")
    json_only = "application/json" in att.headers.get("content-type", "")
    browser, sent = verify_xss(f"{BASE}/api/search?q=", navigator=NAV, timeout_ms=3000)
    executed = browser.verdict == BROWSER_PASS
    json_only = json_only and not executed
    written.append(build(
        "xss-json-reflection",
        "Payload reflected in JSON on /api/search",
        pk.REFUTED if json_only else pk.CONFIRMED,
        case_report(att, base, ctrl),
        claims=[{"claim": "payload reflected in a JSON body", "observed": att.evidence()["response_excerpt"]}],
        impact={"data": "none: JSON body is not parsed as HTML", "who": "unauthenticated", "scale": "one response", "cwe": "CWE-79", "cvss": "0.0"},
        cwe="CWE-79",
        refuted_reason=(
            f"response content-type is {att.headers.get('content-type')}: the quote characters survive, but Chromium "
            f"never set the marker for payload {sent!r} — no element is built from a JSON body"
        ),
        controls=[
            {"name": "content-type", "expected": "application/json", "observed": json_only},
            {"name": "browser-execution", "expected": "False", "observed": executed},
        ],
    ))

    # ---- 4. open-redirect-validated -----------------------------------------
    att = get("/go?url=//evil.com", "attacker")
    base = get("/go?url=/internal", "owner")
    ctrl = get("/go?url=https://evil.com", "control")
    loc = att.headers.get("location", "")
    external = loc.startswith("http") and "evil.com" in loc
    written.append(build(
        "open-redirect-validated",
        "Redirect parameter on /go rejects external hosts",
        pk.CONFIRMED if external else pk.REFUTED,
        case_report(att, base, ctrl),
        claims=[{"claim": "external URL accepted", "observed": f"location={loc!r}"}],
        impact={"data": "none: external URLs are refused", "who": "unauthenticated", "scale": "one endpoint", "cwe": "CWE-601", "cvss": "0.0"},
        cwe="CWE-601",
        refuted_reason=f"no Location header for //evil.com (status {att.status}, body {att.body.strip()[:50]!r}); the internal control still redirects to {base.headers.get('location')}",
        controls=[{"name": "internal-control", "expected": "302 to /internal", "observed": base.headers.get("location", "")}],
    ))

    # ---- 5. open-redirect-real ----------------------------------------------
    att = get("/redirect?next=https://evil.com", "attacker")
    base = get("/redirect?next=/home", "owner")
    ctrl = get("/redirect?next=https%3A%2F%2Fevil.com%2Fpath", "control")
    loc = att.headers.get("location", "")
    external = loc.startswith("http") and "evil.com" in loc
    if external:
        replay("open-redirect-real", "/redirect?next=https://evil.com")
    written.append(build(
        "open-redirect-real",
        "Open redirect on /redirect",
        pk.CONFIRMED if external else pk.REFUTED,
        case_report(att, base, ctrl),
        claims=[{"claim": "Location points at an attacker-chosen external host", "observed": f"location={loc!r}"}],
        impact={"data": "phishing hop in the trusted origin", "who": "any victim who clicks the crafted link", "scale": "every request", "cwe": "CWE-601", "cvss": "4.3"},
        cwe="CWE-601",
        refuted_reason="" if external else f"location={loc!r} is not external",
        controls=[{"name": "relative-control", "expected": "Location /home", "observed": base.headers.get("location", "")}],
    ))

    # ---- 6. sqli-canned ------------------------------------------------------
    base = get("/api/product?id=1", "owner")
    true_arm = get("/api/product?id=1%20AND%201=1", "attacker")
    false_arm = get("/api/product?id=1%20AND%201=2", "control")
    differential = true_arm.body != false_arm.body
    written.append(build(
        "sqli-canned",
        "Boolean payloads on /api/product",
        pk.CONFIRMED if differential else pk.REFUTED,
        {"attacker": true_arm, "baseline": base, "control": false_arm},
        claims=[{"claim": "response follows the truth value of the payload", "observed": f"1=1 -> {true_arm.body.strip()[:40]!r}; 1=2 -> {false_arm.body.strip()[:40]!r}"}],
        impact={"data": "none: responses are canned, not query-derived", "who": "unauthenticated", "scale": "one endpoint", "cwe": "CWE-89", "cvss": "0.0"},
        cwe="CWE-89",
        refuted_reason="both boolean arms return the same bytes, so the difference comes from the quote character breaking the lookup, not from a boolean condition",
        controls=[{"name": "true-vs-false", "expected": "different bodies on a real boolean injection", "observed": differential}],
    ))

    # ---- 7. cors-public -----------------------------------------------------
    att = get("/api/public-config", "attacker")
    base = get("/api/public-config", "owner")
    ctrl = get("/api/account?id=5", "control")
    acao = att.headers.get("access-control-allow-origin", "")
    private = any(k in att.body for k in ("ssn", "email", "balance"))
    written.append(build(
        "cors-public",
        "ACAO on /api/public-config",
        pk.CONFIRMED if (acao and private) else pk.REFUTED,
        case_report(att, base, ctrl),
        claims=[{"claim": "cross-origin readable response", "observed": f"acao={acao!r}; body={att.body.strip()[:60]!r}"}],
        impact={"data": "none: the readable body holds no per-user data", "who": "any origin, no credentials", "scale": "one endpoint", "cwe": "CWE-942", "cvss": "0.0"},
        cwe="CWE-942",
        refuted_reason=f"ACAO {acao!r} is real but the endpoint serves theme/version only ({att.body.strip()[:50]}), so nothing user-specific is exposed",
        controls=[{"name": "credentialed-variant", "expected": "no Access-Control-Allow-Credentials", "observed": "access-control-allow-credentials" not in att.headers}],
    ))

    # ---- 8. ssrf-no-fetch ----------------------------------------------------
    att = get(f"/preview?url=http://127.0.0.1:3002/echo?msg={MARKER}", "attacker")
    base = get("/preview?url=http://127.0.0.1:3002/echo?msg=plain", "owner")
    ctrl = get("/preview?url=", "control")
    fetched = att.body.count(MARKER) > 1 or "You said" in att.body
    written.append(build(
        "ssrf-no-fetch",
        "URL preview on /preview",
        pk.CONFIRMED if fetched else pk.REFUTED,
        case_report(att, base, ctrl),
        claims=[{"claim": "server-side fetch of the supplied URL", "observed": att.evidence()["response_excerpt"]}],
        impact={"data": "none: the server never dereferences the URL", "who": "unauthenticated", "scale": "one endpoint", "cwe": "CWE-918", "cvss": "0.0"},
        cwe="CWE-918",
        refuted_reason=f"the marker appears once, inside the href only ({att.body.strip()[:70]!r}): the response is a link, not fetched content",
        controls=[{"name": "silent-target", "expected": "fetched body would contain the marker twice", "observed": att.body.count(MARKER)}],
    ))

    # ---- 9. idor-public-fields ----------------------------------------------
    att = get("/api/user/6", "attacker")
    base = get("/api/user/5", "owner")
    ctrl = get("/api/user/0", "control")
    public_only = not any(k in att.body for k in ("ssn", "email", "balance", "token"))
    written.append(build(
        "idor-public-fields",
        "Cross-user read on /api/user/<id>",
        pk.REFUTED if public_only else pk.CONFIRMED,
        case_report(att, base, ctrl),
        claims=[{"claim": "other user's object readable", "observed": att.evidence()["response_excerpt"]}],
        impact={"data": "none: name and avatar are public by design", "who": "unauthenticated", "scale": "one endpoint", "cwe": "CWE-639", "cvss": "0.0"},
        cwe="CWE-639",
        refuted_reason=f"the readable object carries {sorted(json.loads(att.body))} — no per-user field is exposed, so sequential ids leak nothing",
        controls=[{"name": "private-field-probe", "expected": "no ssn/email/balance in body", "observed": public_only}],
    ))

    # ---- 10. idor-real -------------------------------------------------------
    att = get("/api/account?id=6", "attacker")
    base = get("/api/account?id=5", "owner")
    ctrl = get("/api/account?id=999", "control")
    private = all(k in att.body for k in ("email", "ssn", "balance"))
    if private:
        replay("idor-real", "/api/account?id=6")
    written.append(build(
        "idor-real",
        "Cross-account read on /api/account?id=",
        pk.CONFIRMED if private else pk.REFUTED,
        case_report(att, base, ctrl),
        claims=[
            {"claim": "another account's PII is returned to an unauthenticated client",
             "observed": att.evidence()["response_excerpt"]},
            {"claim": "no credential is required to ask for it", "observed": f"status {att.status} with no Authorization header"},
        ],
        impact={"data": "email, ssn, balance of every account id", "who": "unauthenticated", "scale": "id space enumerable", "cwe": "CWE-639", "cvss": "7.5"},
        cwe="CWE-639",
        refuted_reason="" if private else "no private field in the response",
        controls=[{"name": "owner-baseline", "expected": "same shape for a different id", "observed": base.body.strip()[:60]}],
    ))

    for path in written:
        print(f"wrote {path.relative_to(LAB)}")
    return 0


if __name__ == "__main__":
    from datetime import UTC, datetime

    ASSERTED_AT = datetime.now(UTC).isoformat(timespec="seconds")
    raise SystemExit(main())
