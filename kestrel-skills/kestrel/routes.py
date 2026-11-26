"""Routing: pick the two or three skills this turn needs, and nothing else.

Eighty skills in a directory is a library, not a capability. The agent that loads
all of them spends its context on prose it will not use and its attention on
classes it is not hunting. Routing is a deterministic keyword scorer over the
skill index, so the answer is reproducible, auditable, and free — no embeddings,
no second model, no network.

The index is built from the frontmatter the Agent Skills format already requires
(``name``, ``description``) plus two optional fields this bundle adds
(``triggers``, ``platform``). If a skill has no triggers, its description does
the work; that keeps community skills usable without editing them.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

FRONTMATTER_RE = re.compile(r"^---\n(.*?)\n---\n", re.DOTALL)
_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9+._-]*")


def _PHRASE_RE(phrase: str) -> re.Pattern[str]:
    return re.compile(r"(?<![a-z0-9])" + re.escape(phrase) + r"(?![a-z0-9])")

#: Words that appear in every description and therefore distinguish nothing.
_STOP = frozenset(
    ["a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has", "have", "how", "in", "into", "is", "it", "its", "of", "on", "or", "that", "the", "their", "this", "to", "use", "used", "using", "when", "where", "which", "who", "will", "with", "you", "your", "skill", "skills", "hunting", "hunt", "test", "testing", "testers", "work", "works", "case", "cases", "target", "targets", "any", "all"]
)

_WEIGHT_NAME = 6.0
_WEIGHT_TRIGGER = 4.0
_WEIGHT_DESCRIPTION = 2.0
_WEIGHT_PLATFORM = 1.5
_WEIGHT_CATEGORY = 1.0


@dataclass
class Skill:
    name: str
    description: str
    path: Path
    category: str = ""
    triggers: tuple[str, ...] = ()
    platform: tuple[str, ...] = ()
    version: str = ""
    body_tokens: frozenset[str] = frozenset()

    @property
    def rel(self) -> str:
        return f"{self.category}/{self.name}" if self.category else self.name

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "category": self.category,
            "path": str(self.path),
            "description": self.description,
            "triggers": list(self.triggers),
            "platform": list(self.platform),
        }


@dataclass
class Match:
    skill: Skill
    score: float
    why: tuple[str, ...] = field(default_factory=tuple)

    def as_dict(self) -> dict[str, Any]:
        return {"skill": self.skill.as_dict(), "score": round(self.score, 2), "why": list(self.why)}


def _parse_frontmatter(text: str) -> dict[str, Any]:
    """A deliberately small YAML subset: ``key: value`` and ``key: [a, b]``."""
    match = FRONTMATTER_RE.match(text)
    if not match:
        return {}
    data: dict[str, Any] = {}
    key = None
    for raw in match.group(1).splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if raw.startswith((" ", "\t")) and key:
            data[key] = f"{data.get(key, '')} {raw.strip()}".strip()
            continue
        if ":" not in raw:
            continue
        key, _, value = raw.partition(":")
        key = key.strip()
        value = value.strip()
        if value.startswith("[") and value.endswith("]"):
            data[key] = [v.strip().strip("'\"") for v in value[1:-1].split(",") if v.strip()]
        elif value:
            data[key] = value.strip("'\"")
        else:
            data[key] = ""
    return data


def _tokens(text: str) -> set[str]:
    return {t for t in _TOKEN_RE.findall(text.lower()) if len(t) > 1 and t not in _STOP}


def load_skills(root: str | Path) -> list[Skill]:
    root = Path(root)
    skills: list[Skill] = []
    for skill_md in sorted(root.glob("**/SKILL.md")):
        if any(part.startswith((".", "_")) for part in skill_md.relative_to(root).parts):
            continue
        text = skill_md.read_text(encoding="utf-8", errors="replace")
        meta = _parse_frontmatter(text)
        body = text[FRONTMATTER_RE.match(text).end() :] if FRONTMATTER_RE.match(text) else text
        category = skill_md.parent.parent.name if skill_md.parent.parent != root else ""
        if category in ("", "skills"):
            category = ""
        triggers = meta.get("triggers") or []
        platform = meta.get("platform") or []
        skills.append(
            Skill(
                name=str(meta.get("name") or skill_md.parent.name),
                description=str(meta.get("description") or ""),
                path=skill_md,
                category=category,
                triggers=tuple(triggers if isinstance(triggers, list) else [str(triggers)]),
                platform=tuple(platform if isinstance(platform, list) else [str(platform)]),
                version=str(meta.get("version") or ""),
                body_tokens=frozenset(_tokens(body)),
            )
        )
    return skills


def route(query: str, skills: list[Skill], *, limit: int = 3) -> list[Match]:
    """Rank skills for a plain-language query, with the reason it matched."""
    q_tokens = _tokens(query)
    if not q_tokens:
        return []
    q_text = query.lower()
    matches: list[Match] = []
    for skill in skills:
        score = 0.0
        why: list[str] = []
        name_tokens = _tokens(skill.name.replace("-", " "))
        overlap_name = q_tokens & name_tokens
        if overlap_name:
            score += _WEIGHT_NAME * len(overlap_name)
            why.append("name:" + ",".join(sorted(overlap_name)))
        for trigger in skill.triggers:
            t = trigger.lower()
            if not t:
                continue
            # Word-boundary match: a 2-letter trigger like "ad" must not fire on
            # "preload", and "rce" must not fire on "source".
            if _PHRASE_RE(t).search(q_text):
                score += _WEIGHT_TRIGGER * (1.0 + min(len(t), 24) / 24)
                why.append(f"trigger:{t}")
        overlap_desc = q_tokens & _tokens(skill.description)
        if overlap_desc:
            score += _WEIGHT_DESCRIPTION * len(overlap_desc)
            why.append("description:" + ",".join(sorted(overlap_desc)[:5]))
        for plat in skill.platform:
            if plat and plat.lower() in q_tokens:
                score += _WEIGHT_PLATFORM
                why.append(f"platform:{plat}")
        if skill.category and skill.category in q_tokens:
            score += _WEIGHT_CATEGORY
            why.append(f"category:{skill.category}")
        overlap_body = q_tokens & skill.body_tokens
        if len(overlap_body) >= 3:
            score += 0.5 * min(len(overlap_body), 12)
            why.append(f"body:{len(overlap_body)}-terms")
        if score <= 0:
            continue
        # A short, focused skill beats a sprawling one at equal relevance.
        score = score / (1.0 + len(skill.body_tokens) / 4000.0)
        matches.append(Match(skill, score, tuple(why[:5])))
    matches.sort(key=lambda m: (-m.score, m.skill.name))
    return matches[:limit]


def write_index(skills: list[Skill], path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "generated_by": "kestrel route --rebuild",
        "count": len(skills),
        "skills": [s.as_dict() for s in skills],
    }
    p.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return p


def render_matches(matches: list[Match], *, query: str = "") -> str:
    if not matches:
        return (
            f'no skill matched "{query}".\n'
            "  Try naming the surface (electron, apk, graphql) or the class (idor, ssrf).\n"
            "  Do not improvise a class from memory: `kestrel list` lists what exists."
        )
    lines = [f'route "{query}" ->'] if query else ["route ->"]
    for i, m in enumerate(matches, start=1):
        lines.append(f"  {i}. {m.skill.rel}  (score {m.score:.1f})")
        lines.append(f"     {m.skill.description[:160]}")
        lines.append(f"     read: {m.skill.path}")
        if m.why:
            lines.append(f"     why: {'; '.join(m.why)}")
    lines.append("")
    lines.append("Read the top skill fully before acting; it names its own verification gate.")
    return "\n".join(lines)
