#!/usr/bin/env python3
"""Import third-party skill packs into the Kestrel format, with gates attached.

Two sources, two jobs. The Strix/Kestrel knowledge tree is *operator* writing: short,
imperative, method-first. The public hunter packs (Claude-BugHunter and friends) are
*tradecraft*: 600+ disclosed-report patterns, payload tables, chain templates, program
quirks. Neither replaces the other, so this importer keeps the tradecraft and bolts the
same proof gate onto it that every other skill in this bundle carries.

What the import actually changes (and what CC BY 4.0 requires us to say):

* frontmatter is regenerated for routing (name, description, triggers, platform);
* a **proof gate** section is appended — the class-specific oracle when we have one,
  otherwise the four-step gate;
* nothing is deleted from the body. The upstream text is the value.

License: Claude-BugHunter is MIT for code and CC BY 4.0 for skill content. Imported
files keep `license: CC-BY-4.0`, `sources: claude-bughunter`, `upstream: <path>`, and
`modified: true` in their frontmatter; `NOTICE.md` carries the attribution block.

Usage::

    python3 tools/import_cbh.py --source /tmp/bughunter --clean
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import build_skills as bs  # noqa: E402  (same-directory generator, shared gate renderer)

BUNDLE = HERE.parent
SOURCE_TAG = "claude-bughunter"
SOURCE_LICENSE = "CC-BY-4.0"

#: upstream skill -> (bundle category, gate key or None, tradecraft twin or None)
#:
#: The twin is the gate-first skill in this bundle that covers the same class. Naming it
#: means a reader who lands here first is one line away from the oracle.
IMPORT: dict[str, tuple[str, str | None, str | None]] = {
    # ---------------------------------------------------------- web/API classes
    "hunt-idor": ("vulnerabilities", "idor", "idor"),
    "hunt-ssrf": ("vulnerabilities", "ssrf", "ssrf"),
    "hunt-xss": ("vulnerabilities", "xss", "xss"),
    "hunt-dom": ("vulnerabilities", "xss", "xss"),
    "hunt-html-injection": ("vulnerabilities", "xss", "xss"),
    "hunt-sqli": ("vulnerabilities", "sqli", "sql-injection"),
    "hunt-nosqli": ("vulnerabilities", "nosql-injection", "nosql-injection"),
    "hunt-ldap": ("vulnerabilities", "query-language-injection", "query-language-injection"),
    "hunt-ssti": ("vulnerabilities", "ssti", "ssti"),
    "hunt-xxe": ("vulnerabilities", "xxe", "xxe"),
    "hunt-rce": ("vulnerabilities", "rce", "rce"),
    "hunt-lfi": ("vulnerabilities", "path-traversal-lfi-rfi", "path-traversal-lfi-rfi"),
    "hunt-open-redirect": ("vulnerabilities", "open-redirect", "open-redirect"),
    "hunt-csrf": ("vulnerabilities", "csrf", "csrf"),
    "hunt-cors": ("vulnerabilities", "browser-security", "browser-security"),
    "hunt-cache-poison": ("vulnerabilities", "header-injection", "header-injection"),
    "hunt-host-header": ("vulnerabilities", "header-injection", "header-injection"),
    "hunt-http-smuggling": ("vulnerabilities", "http-request-smuggling", "http-request-smuggling"),
    "hunt-deserialization": (
        "vulnerabilities",
        "insecure-deserialization",
        "insecure-deserialization",
    ),
    "hunt-file-upload": ("vulnerabilities", "insecure-file-uploads", "insecure-file-uploads"),
    "hunt-business-logic": ("vulnerabilities", "business-logic", "business-logic"),
    "hunt-race-condition": ("vulnerabilities", "race-conditions", "race-conditions"),
    "hunt-jwt-crypto": ("vulnerabilities", "authentication-jwt", "authentication-jwt"),
    "hunt-brute-force": (
        "vulnerabilities",
        "weak-password-detection",
        "weak-password-detection",
    ),
    "hunt-api-misconfig": (
        "vulnerabilities",
        "broken-function-level-authorization",
        "broken-function-level-authorization",
    ),
    "hunt-source-leak": ("vulnerabilities", "information-disclosure", "information-disclosure"),
    "hunt-ntlm-info": ("vulnerabilities", "information-disclosure", "information-disclosure"),
    "hunt-subdomain": ("vulnerabilities", "subdomain-takeover", "subdomain-takeover"),
    "hunt-llm-ai": ("vulnerabilities", "llm-prompt-injection", "llm-prompt-injection"),
    "hunt-rag-vector": ("vulnerabilities", "llm-prompt-injection", "llm-prompt-injection"),
    # chains and auth flows: no class oracle, still a packet
    "hunt-ato": ("vulnerabilities", None, None),
    "hunt-auth-bypass": ("vulnerabilities", None, "authentication-jwt"),
    "hunt-mfa-bypass": ("vulnerabilities", None, "authentication-jwt"),
    "hunt-session": ("vulnerabilities", None, None),
    "hunt-forgot-password": ("vulnerabilities", None, None),
    "hunt-oauth": ("vulnerabilities", None, None),
    "hunt-saml": ("vulnerabilities", None, None),
    "hunt-captcha-bypass": ("vulnerabilities", None, None),
    "hunt-clickjacking": ("vulnerabilities", None, None),
    "hunt-exceptional-conditions": ("vulnerabilities", None, None),
    # protocols and API shapes
    "hunt-graphql": ("protocols", None, None),
    "hunt-grpc": ("protocols", None, None),
    "hunt-websocket": ("protocols", None, None),
    "hunt-spa-api": ("api", None, None),
    "hunt-shadow-api": ("api", None, None),
    "hunt-fintech-graphql": ("protocols", None, None),
    # stacks
    "hunt-aspnet": ("frameworks", None, None),
    "hunt-nextjs": ("frameworks", None, None),
    "hunt-nodejs": ("frameworks", None, None),
    "hunt-springboot": ("frameworks", None, None),
    "hunt-laravel": ("frameworks", None, None),
    "hunt-sharepoint": ("technologies", None, None),
    # cloud / supply chain / infra
    "hunt-k8s": ("cloud", None, "kubernetes"),
    "hunt-cloud-misconfig": ("cloud", None, None),
    "hunt-cicd": ("supply-chain", None, None),
    "cloud-iam-deep": ("cloud", None, None),
    "supply-chain-attack-recon": ("supply-chain", None, "dependency-cve-scanning"),
    "hunt-tls-network": ("infrastructure", None, None),
    "vmware-vcenter-attack": ("infrastructure", None, None),
    "enterprise-vpn-attack": ("infrastructure", None, None),
    # identity
    "m365-entra-attack": ("identity", None, None),
    "okta-attack": ("identity", None, None),
    # mobile + web3
    "apk-redteam-pipeline": ("mobile", None, "android-surface-map"),
    "ios-redteam-pipeline": ("mobile", None, None),
    "web3-audit": ("web3", None, None),
    "meme-coin-audit": ("web3", None, None),
    # recon, method, reporting
    "web2-recon": ("reconnaissance", None, "asset-discovery"),
    "offensive-osint": ("reconnaissance", None, None),
    "osint-methodology": ("reconnaissance", None, None),
    "redteam-mindset": ("core", None, "hunt-brief"),
    "triage-validation": ("core", None, "proof-discipline"),
    "evidence-hygiene": ("core", None, "proof-discipline"),
}

#: Deliberately not imported: orchestration shells that would collide with this
#: bundle's own entry points and route noise into every query.
SKIP = {
    "bb-methodology",
    "bug-bounty",
    "bb-local-toolkit",
    "hunt-dispatch",
    "hunt-misc",
    "recon-scope-triage",
    "report-writing",
    "security-arsenal",
}

#: Extra routing vocabulary for imported names, keyed by the imported skill name.
ALIASES: dict[str, list[str]] = {
    "hunt-ato": ["account takeover", "ato", "session takeover"],
    "hunt-mfa-bypass": ["2fa bypass", "otp bypass", "mfa fatigue"],
    "hunt-saml": ["saml", "xml signature", "assertion"],
    "hunt-session": ["session fixation", "cookie scope", "logout"],
    "hunt-forgot-password": ["password reset", "reset token", "recovery"],
    "hunt-captcha-bypass": ["captcha", "bot protection"],
    "hunt-clickjacking": ["clickjacking", "frame", "ui redress"],
    "hunt-exceptional-conditions": ["edge case", "error handling", "unexpected input"],
    "hunt-shadow-api": ["undocumented api", "hidden endpoint", "mobile api"],
    "hunt-spa-api": ["spa", "javascript bundle", "api discovery"],
    "hunt-tls-network": ["tls", "certificate", "network boundary"],
    "offensive-osint": ["osint", "recon", "breach", "dork", "secret scan"],
    "redteam-mindset": ["mindset", "operator discipline", "red team"],
    "triage-validation": ["7 question gate", "triage", "validate finding"],
    "evidence-hygiene": ["evidence", "redaction", "screenshot hygiene"],
    "web3-audit": ["smart contract", "solidity", "web3", "defi"],
    "meme-coin-audit": ["token audit", "memecoin", "rug"],
    "okta-attack": ["okta", "sso", "identity provider"],
    "m365-entra-attack": ["entra", "azure ad", "m365", "office 365"],
}

_FM_RE = bs.FRONTMATTER_RE


def _description(meta: dict[str, str], name: str, category: str, gate: str | None, twin: str | None) -> str:
    base = (meta.get("description") or "").strip()
    base = re.sub(r"\s+", " ", base)
    if not base:
        base = f"Tradecraft for {name.replace('hunt-', '').replace('-', ' ')}."
    tail = []
    if twin:
        tail.append(f"Gate-first twin: {category}/{twin}.")
    tail.append(
        "Tradecraft detail: payload tables, bypass patterns, disclosed-report chains."
    )
    tail.append(
        "Ends with the class proof gate (two arms, control, replay, packet)."
        if gate
        else "Ends with the four-step evidence gate (two arms, control, replay, packet)."
    )
    text = " ".join([base.rstrip(), *tail])
    if len(text) > 1000:
        text = text[:997].rsplit(" ", 1)[0] + "…"
    return text


def _triggers(name: str, meta: dict[str, str], twin: str | None = None) -> list[str]:
    words = [w for w in name.replace("hunt-", "").split("-") if len(w) > 2]
    topic = " ".join(words)
    out: list[str] = [name]
    if twin:
        # A tradecraft file must not compete with the gate-first twin for the bare class
        # keyword. It answers a different question: "what does the payload look like",
        # "how do people bypass it", "which reports paid".
        out.extend(
            [
                f"{topic} payloads",
                f"{topic} bypass",
                f"{topic} chain",
                f"{topic} report patterns",
                "tradecraft",
            ]
        )
        return out[:8]
    out.extend([topic, name.replace("hunt-", "")])
    out.extend(ALIASES.get(name, []))
    out.extend(bs.ALIASES.get(name.replace("hunt-", ""), [])[:3])
    seen: set[str] = set()
    deduped = []
    for item in out:
        if item and item.lower() not in seen:
            seen.add(item.lower())
            deduped.append(item)
    return deduped[:8]


def import_one(src_dir: Path, name: str, spec: tuple[str, str | None, str | None]) -> Path | None:
    category, gate_key, twin = spec
    skill_md = src_dir / "SKILL.md"
    if not skill_md.is_file():
        return None
    text = skill_md.read_text(encoding="utf-8", errors="replace")
    meta, body = bs.parse_frontmatter(text)

    gate_block = (bs.class_gate(gate_key) if gate_key else None) or bs.generic_gate(name, category)
    if twin and gate_key is None:
        gate_block = (
            f"> Class oracle for this workflow lives in `{category}/{twin}`; read it before\n"
            f"> rating impact. This file is tradecraft: patterns, payloads, program quirks.\n\n"
            + gate_block
        )

    frontmatter = [
        "---",
        f"name: {name}",
        f"description: {_description(meta, name, category, gate_key, twin)}",
        "triggers: [" + ", ".join(_triggers(name, meta, twin)) + "]",
        "platform: [" + ", ".join(bs.platforms_for(name, body)) + "]",
        f"category: {category}",
        "version: 0.1.0",
        f"license: {SOURCE_LICENSE}",
        f"sources: {SOURCE_TAG}, {meta.get('sources', 'public_research')}",
        f"upstream: {SOURCE_TAG}/skills/{name}/SKILL.md",
        "modified: frontmatter regenerated for routing; proof gate appended; body unchanged",
        "generated_by: tools/import_cbh.py",
        "---",
        "",
    ]
    out_dir = BUNDLE / "skills" / category / name
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "SKILL.md").write_text("\n".join(frontmatter) + body.strip() + "\n\n" + gate_block, encoding="utf-8")

    # Sub-resources (scripts/, references/, README.md) are part of the skill's value.
    for extra in src_dir.rglob("*"):
        if extra.is_dir() or extra.name == "SKILL.md":
            continue
        target = out_dir / extra.relative_to(src_dir)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(extra, target)
    return out_dir / "SKILL.md"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", default=None, help="root of a Claude-BugHunter checkout (default: vendored copy)")
    parser.add_argument("--clean", action="store_true", help="remove previously imported skills")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    if args.source:
        source = Path(args.source).resolve()
    else:
        vendored = BUNDLE / "vendor" / "claude-bughunter"
        source = (vendored if (vendored / "skills").is_dir() else Path("/tmp/bughunter")).resolve()
    skills_root = source / "skills"
    if not skills_root.is_dir():
        raise SystemExit(f"no skills/ under {source}")

    if args.clean:
        removed = 0
        for skill_md in (BUNDLE / "skills").glob("*/*/SKILL.md"):
            if "generated_by: tools/import_cbh.py" in skill_md.read_text(encoding="utf-8"):
                shutil.rmtree(skill_md.parent)
                removed += 1
        print(f"clean: removed {removed} imported skill(s)")

    written: list[str] = []
    skipped: list[str] = []
    for name, spec in IMPORT.items():
        src_dir = skills_root / name
        if not src_dir.is_dir():
            skipped.append(f"{name} (missing upstream)")
            continue
        if import_one(src_dir, name, spec) is not None:
            written.append(f"{spec[0]}/{name}")
        else:
            skipped.append(f"{name} (no SKILL.md)")

    for name in SKIP:
        if (skills_root / name).is_dir():
            skipped.append(f"{name} (skipped by design)")

    if args.json:
        print(json.dumps({"imported": written, "skipped": skipped}, indent=2))
    else:
        print(f"imported {len(written)} skills from {source}")
        by_cat: dict[str, int] = {}
        for path in written:
            by_cat[path.split("/")[0]] = by_cat.get(path.split("/")[0], 0) + 1
        for category, count in sorted(by_cat.items()):
            print(f"  {category:<16} {count}")
        for item in skipped:
            print(f"  skip {item}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
