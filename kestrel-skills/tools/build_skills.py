#!/usr/bin/env python3
"""Build the skill layer from the Kestrel/Strix knowledge tree, with proof gates attached.

Why a converter and not a copy: the upstream files are *knowledge*, ordered for a
human reading a catalogue. A skill that an agent loads mid-task needs three extra
things, and they are mechanical, so generating them removes the chance of an
inconsistent bundle:

* **routing metadata** — trigger words and platform, so `kestrel route` can pick
  this file and not its neighbour;
* **a proof gate** — the class-specific oracle (what CONFIRMED literally shows,
  the control that isolates the cause, the reasons the hypothesis dies);
* **the packet command** — the one command that has to pass before anything is
  written into a report.

Usage::

    python3 tools/build_skills.py --source ../stryx/strix/skills --clean
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
BUNDLE = HERE.parent
GATES = json.loads((HERE / "proof-gates.json").read_text(encoding="utf-8"))

FRONTMATTER_RE = re.compile(r"^---\n.*?\n---\n", re.DOTALL)

#: upstream dir -> bundle dir. Order matters only for readability.
CATEGORY_MAP = {
    "vulnerabilities": "vulnerabilities",
    "protocols": "protocols",
    "frameworks": "frameworks",
    "technologies": "technologies",
    "cloud": "cloud",
    "reconnaissance": "reconnaissance",
    "tooling": "tooling",
}

#: Individual files that belong somewhere more specific than their upstream dir.
FILE_CATEGORY = {
    "analysis/counterevidence": "core",
    "analysis/severity_calibration": "reporting",
    "analysis/fix_verification": "reporting",
    "analysis/source_aware_discovery": "reconnaissance",
    "advisory/impact_first_triage": "core",
    "custom/npx_confusion": "supply-chain",
    "custom/dependency_cve_scanning": "supply-chain",
    "custom/source_aware_sast": "code-audit",
    "custom/api_spec_testing": "api",
}

#: Never convert: agent-internal prompts, engine modes, and tracks this bundle
#: owns with hand-written skills that are strictly more specific.
SKIP = {
    "coordination/root_agent",
    "coordination/source_aware_whitebox",
    "scan_modes/quick",
    "scan_modes/standard",
    "scan_modes/deep",
    "scan_modes/diff",
    "advisory/chain_construction",
    "advisory/evidence_gate",
    "advisory/learning_path",
    "advisory/security_advisor",
    "mobile/android_static_triage",
    "mobile/mobile_exported_component_poc",
    "desktop/electron_runtime_proof",
    "desktop/electron_static_triage",
    "technologies/electron_desktop_apps",
}

PLATFORMS = {
    "android": "android",
    "apk": "android",
    "mobile": "android",
    "electron": "desktop",
    "desktop": "desktop",
    "kubernetes": "cloud",
    "aws": "cloud",
    "azure": "cloud",
    "gcp": "cloud",
    "graphql": "api",
    "oauth": "web",
    "jwt": "web",
}

#: Extra routing vocabulary, keyed by skill name. Descriptions in the upstream
#: tree are written for a human catalogue; these are the words an operator
#: actually types.
ALIASES: dict[str, list[str]] = {
    "idor": ["bola", "object reference", "cross tenant", "insecure direct object reference", "authorization"],
    "broken-function-level-authorization": ["bfla", "missing function level access control", "role escalation", "admin endpoint"],
    "authentication-jwt": ["jwt", "token forgery", "alg none", "jwks", "claim confusion", "auth bypass"],
    "business-logic": ["logic flaw", "price manipulation", "negative quantity", "workflow bypass", "invariant"],
    "csrf": ["cross site request forgery", "same site", "state change"],
    "header-injection": ["crlf", "response splitting", "host header", "cache poisoning"],
    "http-request-smuggling": ["smuggling", "desync", "clte", "tecl"],
    "insecure-deserialization": ["deserialization", "gadget chain", "pickle", "java serialization"],
    "insecure-file-uploads": ["file upload", "webshell", "svg upload", "content type bypass"],
    "information-disclosure": ["data leak", "pii exposure", "debug endpoint", "git exposure", "backup file"],
    "mass-assignment": ["overposting", "autobinding", "role parameter", "privilege field"],
    "nosql-injection": ["mongo injection", "operator injection", "nosql"],
    "open-redirect": ["redirect", "location header", "url parameter"],
    "path-traversal-lfi-rfi": ["lfi", "rfi", "directory traversal", "file read", "include"],
    "prototype-pollution": ["proto pollution", "proto pollution", "constructor prototype"],
    "query-language-injection": ["ldap injection", "graphql injection", "orm injection", "xpath"],
    "race-conditions": ["race", "toctou", "double spend", "concurrency", "idempotency"],
    "rce": ["remote code execution", "command injection", "code exec"],
    "semantic-confusion": ["parser differential", "normalization mismatch", "type confusion"],
    "sql-injection": ["sqli", "sql", "union select", "blind injection"],
    "ssrf": ["server side request forgery", "metadata endpoint", "internal request", "imds"],
    "ssti": ["template injection", "jinja", "twig", "freemarker"],
    "subdomain-takeover": ["dangling cname", "takeover", "unclaimed bucket"],
    "weak-password-detection": ["brute force", "password policy", "rate limit", "user enumeration"],
    "xss": ["cross site scripting", "reflected xss", "stored xss", "dom xss", "html injection"],
    "xxe": ["xml external entity", "entity expansion", "xml parser"],
    "browser-security": ["postmessage", "xs leak", "service worker", "cors", "window opener"],
    "agentic-system-security": ["mcp", "tool permissions", "agent authority", "llm agent"],
    "argument-injection": ["cli injection", "option injection", "argument file"],
    "llm-prompt-injection": ["prompt injection", "indirect injection", "rag poisoning", "llm security"],
    "counterevidence": ["false positive", "kill the finding", "devil advocate"],
    "severity-calibration": ["cvss", "severity", "vrt", "impact rating"],
    "fix-verification": ["retest", "patch verification", "remediation check"],
    "graphql": ["introspection", "graphql api", "batching", "resolver"],
    "oauth": ["oauth", "redirect uri", "pkce", "authorization code", "sso"],
    "aws": ["iam", "s3", "sts", "cognito", "cloud"],
    "azure": ["entra", "azure ad", "pim", "service principal"],
    "gcp": ["google cloud", "service account", "workload identity"],
    "kubernetes": ["k8s", "service account token", "rbac", "cluster"],
    "nextjs": ["next js", "rsc", "server actions"],
    "django": ["django", "drf", "orm"],
    "fastapi": ["fastapi", "pydantic", "starlette"],
    "nestjs": ["nest", "nestjs", "decorator authorization"],
    "firebase": ["firestore", "firebase rules", "storage rules"],
    "supabase": ["supabase", "row level security", "rls"],
    "auth0": ["auth0", "tenant", "action script"],
    "active-directory": ["ad", "ldap", "kerberos", "domain controller"],
    "grafana-prometheus": ["grafana", "prometheus", "dashboard", "metrics"],
    "asset-discovery": ["recon", "subdomain", "enumeration", "attack surface"],
    "infrastructure-lifecycle": ["dangling record", "abandoned service", "mx record", "update endpoint"],
    "source-aware-discovery": ["white box", "source code", "code review"],
    "source-aware-sast": ["sast", "static analysis", "opengrep", "semgrep"],
    "dependency-cve-scanning": ["sca", "dependency", "cve", "supply chain"],
    "npx-confusion": ["dependency confusion", "package runner", "npm exec", "bunx"],
    "api-spec-testing": ["openapi", "swagger", "api testing"],
    "nuclei": ["nuclei", "template scan"],
    "ffuf": ["ffuf", "fuzzing", "wordlist"],
    "httpx": ["httpx", "probing", "fingerprint"],
    "nmap": ["nmap", "port scan"],
    "naabu": ["naabu", "port scan"],
    "subfinder": ["subfinder", "subdomain enum"],
    "katana": ["katana", "crawler", "url discovery"],
    "sqlmap": ["sqlmap", "automated sqli"],
    "hurl": ["hurl", "http test file"],
    "opengrep": ["opengrep", "semgrep", "rule"],
    "python": ["python script", "tooling"],
    "agent-browser": ["browser automation", "playwright", "headless"],
    "hoh": [],
    "impact-first-triage": ["prioritize findings", "impact first", "triage queue"],
}

#: Classes whose gate is a network request/response pair by nature.
RUNTIME_PLATFORMS = {"android", "desktop"}


def slugify(stem: str) -> str:
    return stem.replace("_", "-")


def parse_frontmatter(text: str) -> tuple[dict[str, str], str]:
    match = FRONTMATTER_RE.match(text)
    if not match:
        return {}, text
    raw = match.group(0)[4:-4]
    meta: dict[str, str] = {}
    for line in raw.splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        meta[key.strip()] = value.strip().strip("'\"")
    return meta, text[match.end() :]


def triggers_for(name: str, description: str) -> list[str]:
    out: list[str] = []
    words = [w for w in re.split(r"[^a-z0-9]+", name) if len(w) > 2]
    if len(words) > 1:
        out.append(" ".join(words))
    for alias in ALIASES.get(name, []):
        out.append(alias)
    out.append(name)
    seen: set[str] = set()
    deduped = []
    for item in out:
        if item.lower() in seen:
            continue
        seen.add(item.lower())
        deduped.append(item)
    return deduped[:8]


def platforms_for(name: str, body: str) -> list[str]:
    for key, platform in PLATFORMS.items():
        if key in name:
            return [platform]
    lowered = body.lower()
    found = [p for key, p in (("android", "android"), ("electron", "desktop")) if key in lowered]
    return sorted(set(found)) or ["web"]


def generic_gate(name: str, category: str) -> str:
    """A gate that is honest about being generic, and still refuses prose."""
    return f"""## Proof gate

No class-specific oracle is encoded for `{name}`. Use the four-step gate, and
write each answer into the packet — not into the report body:

1. **Authorization** — `kestrel scope assert <target>`. Paste the reason line into
   `scope.in_scope_hosts` and `scope.asserted_at`.
2. **Two arms** — the request that should be forbidden (`role: attacker`) and the
   request that should be allowed (`role: owner`). Same endpoint, same shape.
3. **Control** — one probe that isolates the cause and could have failed. If you
   cannot name it, the verdict is `NEEDS_MORE_EVIDENCE`.
4. **Replay** — run it twice from a clean state; `reproduction.stability` must be
   `2/2`.

```bash
kestrel packet new --title "<what the attacker gains>" --target <target>
kestrel packet check packets/<id>.json    # must print PASS
```

A signal, a config line, or a tool finding is a *hypothesis*, never evidence. The
platform-specific oracles live in `vulnerabilities/*` and in
`core/proof-discipline`; read the nearest one before improvising.
"""


def class_gate(name: str) -> str | None:
    gate = GATES.get(name)
    if not gate:
        return None
    kills = "\n".join(f"   - {k}" for k in gate["kill"])
    return f"""## Proof gate — `{name}`

**CONFIRMED looks like:** {gate["observed"]}

**The control that isolates it:** {gate["control"]}

**It is dead if:**
{kills}

**Minimum evidence:** {gate["min_evidence"]}

```bash
kestrel packet new --title "<the gain, in one line>" --target <target> --cwe {gate["cwe"]}
kestrel packet check packets/<id>.json    # PASS or it is not a finding
```

Severity comes from the asset you actually reached, not the class. Record the
control in `controls[]`; a CONFIRMED packet without one fails validation on
purpose.
"""


def build_description(meta: dict[str, str], name: str, category: str, gate: dict[str, Any] | None) -> str:
    base = meta.get("description", "").strip()
    if not base:
        base = f"Testing guidance for {name.replace('-', ' ')}."
    # Strip a leading "Testing skill for X" style stub; keep the substance.
    base = re.sub(r"^(testing|hunting) skill for [^.]+\.\s*", "", base, flags=re.I)
    trigger_line = ""
    aliases = ALIASES.get(name, [])[:5]
    if aliases:
        trigger_line = " Also covers: " + ", ".join(aliases) + "."
    proof_line = (
        " Ends with a class-specific proof gate: what CONFIRMED must show, the control that "
        "isolates the cause, and the reasons the hypothesis dies."
        if gate
        else " Ends with the four-step evidence gate (two arms, control, replay, packet)."
    )
    text = f"{base.rstrip()}{trigger_line}{proof_line}"
    if len(text) > 1000:
        text = text[:997].rsplit(" ", 1)[0] + "…"
    return text


def convert_file(path: Path, source_root: Path) -> Path | None:
    rel = path.relative_to(source_root).with_suffix("")
    key = str(rel).replace("\\", "/")
    if key in SKIP:
        return None
    stem = path.stem
    name = slugify(stem)
    category = FILE_CATEGORY.get(key) or CATEGORY_MAP.get(str(rel.parent))
    if not category:
        return None

    text = path.read_text(encoding="utf-8")
    meta, body = parse_frontmatter(text)
    body = body.strip()
    gate = GATES.get(name)
    platforms = platforms_for(name, body)
    triggers = triggers_for(name, meta.get("description", ""))
    description = build_description(meta, name, category, gate)

    gate_block = class_gate(name) or generic_gate(name, category)
    sources = meta.get("sources", "kestrel-kb")

    frontmatter = [
        "---",
        f"name: {name}",
        f"description: {description}",
        "triggers: [" + ", ".join(triggers) + "]",
        "platform: [" + ", ".join(platforms) + "]",
        f"category: {category}",
        "version: 0.1.0",
        "license: Apache-2.0",
        f"sources: {sources}, kestrel-kb",
        "generated_by: tools/build_skills.py",
        f"upstream: strix/skills/{key}.md",
        "---",
        "",
    ]
    out_dir = BUNDLE / "skills" / category / name
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / "SKILL.md"
    out.write_text("\n".join(frontmatter) + body + "\n\n" + gate_block, encoding="utf-8")
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source",
        default=None,
        help="upstream strix/skills directory (default: vendored copy under vendor/)",
    )
    parser.add_argument("--clean", action="store_true", help="remove generated categories first")
    args = parser.parse_args()

    candidates = (
        [Path(args.source)] if args.source else [
            BUNDLE / "vendor" / "strix-skills",
            BUNDLE.parent / "stryx" / "strix" / "skills",
        ]
    )
    source = next((p.resolve() for p in candidates if p.is_dir()), None)
    if source is None:
        raise SystemExit(
            "no strix knowledge tree found. Expected vendor/strix-skills (or pass --source)."
        )

    if args.clean:
        # Only remove files this script wrote. Hand-written skills carry no
        # `generated_by` marker and must survive a rebuild.
        removed = 0
        for category in set(CATEGORY_MAP.values()) | set(FILE_CATEGORY.values()):
            target = BUNDLE / "skills" / category
            if not target.is_dir():
                continue
            for skill_md in target.glob("*/SKILL.md"):
                if "generated_by: tools/build_skills.py" in skill_md.read_text(encoding="utf-8"):
                    shutil.rmtree(skill_md.parent)
                    removed += 1
        print(f"clean: removed {removed} generated skill(s)")

    written: list[Path] = []
    for path in sorted(source.rglob("*.md")):
        if path.name != "SKILL.md" and path.parent == source:
            continue
        out = convert_file(path, source)
        if out is not None:
            written.append(out)

    print(f"converted {len(written)} skills from {source}")
    by_cat: dict[str, int] = {}
    for out in written:
        by_cat[out.parent.parent.name] = by_cat.get(out.parent.parent.name, 0) + 1
    for category, count in sorted(by_cat.items()):
        print(f"  {category:<18} {count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
