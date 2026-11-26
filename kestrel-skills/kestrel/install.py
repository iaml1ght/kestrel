"""Install the bundle into every agent harness, from one source of truth.

There is no such thing as "an AI agent skill format". There is a de-facto one
(``SKILL.md`` with ``name`` + ``description`` frontmatter) and then there are six
harnesses that each discovered it separately, plus harnesses that only read a
rules file. Copy-installers paper over that by writing five directories and
calling it portability. This module instead records what it wrote, so
``kestrel doctor`` can tell you the truth later:

* **skill harnesses** get ``<name>/SKILL.md`` trees that the harness discovers itself;
* **rules harnesses** (no skill system) get one generated index file with the
  routing table and the "read the skill before acting" contract;
* **every** harness gets a managed block in ``AGENTS.md`` (or the project's
  equivalent) so a model that never loads a skill still knows the bundle exists
  and where the proof gate lives.

State lives in ``<root>/.kestrel/install.json``: version, files, hashes, mode.
Nothing is overwritten outside a marker block, and ``--uninstall`` removes
exactly what this module wrote, no more.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

STATE_REL = Path(".kestrel") / "install.json"
BEGIN_MARK = "<!-- kestrel:begin (managed by the kestrel installer; edits inside are lost) -->"
END_MARK = "<!-- kestrel:end -->"

BUNDLE_NAME = "kestrel-skills"
ENTRY_NAME = "kestrel"


@dataclass(frozen=True)
class Harness:
    """One place an agent looks for instructions, and how it wants them."""

    key: str
    label: str
    kind: str  # "skills" | "rules"
    #: Relative to home, or to the project root when ``project_only``.
    skills_dir: str = ""
    rules_file: str = ""
    agents_file: str = "AGENTS.md"
    project_only: bool = False
    note: str = ""
    detected_by: tuple[str, ...] = ()

    def base(self, *, project_root: Path | None = None) -> Path:
        if self.project_only:
            if project_root is None:
                raise ValueError(f"{self.key} is project-scoped; pass --project")
            return project_root
        return Path.home()


HARNESSES: tuple[Harness, ...] = (
    Harness(
        key="claude",
        label="Claude Code",
        kind="skills",
        skills_dir=".claude/skills",
        agents_file="CLAUDE.md",
        detected_by=(".claude",),
        note="Skills are discovered by name; descriptions do the routing.",
    ),
    Harness(
        key="codex",
        label="OpenAI Codex CLI",
        kind="skills",
        skills_dir=".agents/skills",
        detected_by=(".codex", ".agents"),
        note="Reads AGENTS.md plus any *.agents/skills tree on the path.",
    ),
    Harness(
        key="agents",
        label="Generic .agents (Pi, DeepAI, others)",
        kind="skills",
        skills_dir=".agents/skills",
        detected_by=(".agents",),
        note="The most portable target: plain Agent Skills layout.",
    ),
    Harness(
        key="opencode",
        label="OpenCode",
        kind="skills",
        skills_dir=".config/opencode/skills",
        detected_by=(".config/opencode",),
    ),
    Harness(
        key="hermes",
        label="Hermes Agent",
        kind="skills",
        skills_dir=".hermes/skills",
        detected_by=(".hermes",),
    ),
    Harness(
        key="gemini",
        label="Gemini CLI / AntiGravity",
        kind="skills",
        skills_dir=".gemini/config/skills",
        detected_by=(".gemini",),
    ),
    Harness(
        key="cursor",
        label="Cursor",
        kind="rules",
        rules_file=".cursor/rules/kestrel-skills.mdc",
        detected_by=(".cursor",),
        note="No skill loader: gets a generated index with the proof gate inline.",
    ),
    Harness(
        key="copilot",
        label="GitHub Copilot / VS Code",
        kind="rules",
        rules_file=".github/instructions/kestrel-skills.instructions.md",
        detected_by=(".github",),
    ),
    Harness(
        key="project",
        label="This repository (checked-in skills)",
        kind="skills",
        skills_dir=".agents/skills",
        project_only=True,
        note="For teams that want the playbooks reviewed like code.",
    ),
)

_BY_KEY = {h.key: h for h in HARNESSES}


class InstallError(RuntimeError):
    pass


@dataclass
class Action:
    """One thing the installer will write, and where it comes from."""

    kind: str  # copy | symlink | index | rules | block
    path: Path
    src: Path | None = None

    def as_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "path": str(self.path), "src": str(self.src) if self.src else None}


@dataclass
class Plan:
    harness: Harness
    root: Path
    actions: list[Action] = field(default_factory=list)

    def add(self, kind: str, path: Path, src: Path | None = None) -> None:
        self.actions.append(Action(kind, path, src))

    def as_dict(self) -> dict[str, Any]:
        return {
            "harness": self.harness.key,
            "root": str(self.root),
            "actions": [a.as_dict() for a in self.actions],
        }


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _skill_dirs(bundle_root: Path) -> list[Path]:
    return sorted(p.parent for p in (bundle_root / "skills").glob("**/SKILL.md"))


def _rules_index(bundle_root: Path, harness: Harness) -> str:
    from kestrel.routes import load_skills

    skills = load_skills(bundle_root / "skills")
    lines = [
        "---",
        'description: "Kestrel proof-carrying security skills (generated index)"',
        "alwaysApply: true",
        "---",
        "",
        "# Kestrel skills",
        "",
        "This project uses the Kestrel skill bundle. The skills live in",
        f"`{bundle_root / 'skills'}`. They are not loaded automatically here, so pick one",
        "by name from the table below and read its `SKILL.md` before acting.",
        "",
        "## The contract (non-negotiable)",
        "",
        "1. **No packet, no finding.** A finding exists only as a JSON packet that passes",
        "   `kestrel packet check <file>`. Prose is a draft; the packet is the artifact.",
        "2. **Fail closed.** `CONFIRMED` needs two runs, a control, and a scope assertion.",
        "   Everything else is `NEEDS_MORE_EVIDENCE` or `REFUTED` and never ships.",
        "3. **Coverage is a table, not a feeling.** Every surface you did not test goes in",
        "   the ledger as `NOT_TESTED`. `0 findings` without coverage is not an answer.",
        "4. **Scope is checked, not remembered.** Run `kestrel scope assert <target>`",
        "   before the first probe and paste the result into the packet.",
        "",
        "## Skill index",
        "",
        "| skill | what it is for |",
        "|---|---|",
    ]
    for skill in skills:
        desc = skill.description.replace("|", "/").strip()
        lines.append(f"| `{skill.rel}` | {desc[:150]} |")
    lines += [
        "",
        "## Commands",
        "",
        "```bash",
        "kestrel route \"<what you are doing>\"   # which skill to read, and why",
        "kestrel list                            # every skill, one line each",
        "kestrel packet new --title ... --target ...",
        "kestrel packet check packets/<id>.json",
        "kestrel ledger add --surface ... --status ... --reason ...",
        "kestrel ledger render",
        "```",
        "",
        f"_Generated {datetime.now(UTC).date().isoformat()} by the kestrel installer._",
    ]
    return "\n".join(lines) + "\n"


def _entry_skill(bundle_root: Path) -> str:
    """One eager skill that routes to the other 77 — the hub pattern, applied here.

    A skill directory with 77 siblings is a context bomb for harnesses that scan
    eagerly, and a `/` menu flood for the ones that promote explicitly. So the
    eager surface is exactly one skill: this one. It names the bundle, the routing
    command, the contract, and the shape of the library — never the contents.
    """
    from kestrel import __version__
    from kestrel.routes import load_skills

    skills = load_skills(bundle_root / "skills")
    by_group: dict[str, int] = {}
    for skill in skills:
        by_group[skill.category or "core"] = by_group.get(skill.category or "core", 0) + 1
    groups = " · ".join(f"{name} ({count})" for name, count in sorted(by_group.items()))
    root = bundle_root.resolve()
    return f"""---
name: {ENTRY_NAME}
description: Proof-carrying security skills — {len(skills)} playbooks for web, API, Android and Electron work, plus the gates that stop a finding from being reported without evidence. Use for any security testing task: pentest, bug bounty, hunt, audit, triage, verify a finding, write a report, test an Android APK or an Electron app. Route with `kestrel route "<task>"` before acting; never improvise a methodology from memory.
triggers:
  - pentest
  - bug bounty
  - security audit
  - hunt
  - exploit
  - vulnerability
  - triage finding
  - pentest report
  - android apk
  - electron app
license: Apache-2.0
version: {__version__}
---

# Kestrel — proof-carrying security skills

{len(skills)} skills live in this bundle. This file is the entry point: it tells you
which one to read, and what has to be true before anything is called a finding.

Bundle root: `{root}`

## Step 1 — route, don't guess

```bash
python3 {root}/bin/kestrel route "<what you are doing, in plain words>"
```

It returns up to three skills with a score, a reason, and an absolute path. **Read
the top hit completely** with the `read` tool before acting — it is the
authoritative workflow for that class, including its verification gate. Load at
most two skills per turn.

If routing returns nothing, the surface is unusual: say so, and use
`{root}/skills/core/proof-discipline/SKILL.md` directly instead of inventing a
methodology.

## Step 2 — obey the three gates

These are not advice; they are executable and they fail closed.

| Gate | Command | Refuses |
|---|---|---|
| Scope | `kestrel scope assert <target>` | any host not quoted from the program page |
| Evidence | `kestrel packet check <file>` | CONFIRMED without two arms, a control, two clean runs, an asserted scope, a named asset |
| Coverage | `kestrel ledger render` | presenting "0 findings" when surfaces are `NOT_TESTED` or `BLOCKED` |

A finding exists only as a JSON packet that passes `packet check`. Prose is a
draft. Exit codes are `0` pass / `1` fail, so you can gate your own "done" claim on
them.

To test the gate instead of trusting it, hunt the trap app:

```bash
kestrel bench start     # 10 endpoints, 7 of them look vulnerable and are not
kestrel bench score     # your packets vs the answer key; a false positive exits 1
```

## Step 3 — know what is in the library

{groups}

Platform tracks that exist nowhere else in most bundles:

```bash
kestrel apk <file> [static|surface|intents]   # binary manifest, exported components, adb probes
kestrel electron <path>                       # app.asar, preload/IPC, Node reachability
kestrel chain --apk <file> [--electron <path>] # ranked boundary → sink → asset, with kill criteria
KESTREL_DESKTOP_EXECUTE=1 kestrel probe desktop --port 9222   # runtime proof over CDP
```

Runtime flags are opt-in (`KESTREL_MOBILE_EXECUTE`, `KESTREL_DESKTOP_EXECUTE`,
`KESTREL_MOBILE_ALLOW_WRITES`) because running probes against a device or a
running app is a decision a human makes, not something a scan does quietly.

## The contract, in four lines

1. **No packet, no finding.** `CONFIRMED` needs two runs, a control, and a scope assertion.
2. **Fail closed.** Anything else is `NEEDS_MORE_EVIDENCE` / `REFUTED` / `UNAVAILABLE` and never ships.
3. **Coverage is a table.** Every surface you did not test goes in the ledger by name.
4. **Scope is checked, not remembered.** An unasserted scope is not authorization.

`{root}/README.md` has the full manual. Start with
`{root}/skills/core/hunt-brief/SKILL.md` for a new engagement, and
`{root}/skills/core/proof-discipline/SKILL.md` before writing any finding.
"""


def _agents_block(bundle_root: Path, harness: Harness) -> str:
    from kestrel import __version__

    if harness.kind == "skills":
        skills_line = (
            f"Skills are installed at `{Path.home() / harness.skills_dir}` "
            f"(this bundle: `{bundle_root / 'skills'}`). Load one by name when its "
            "description matches the work; do not load the whole set."
        )
    else:
        skills_line = (
            f"This harness has no skill loader. The index is at "
            f"`{Path.home() / harness.rules_file}`; read it, then read the referenced "
            f"`SKILL.md` under `{bundle_root / 'skills'}`."
        )
    return "\n".join(
        [
            BEGIN_MARK,
            "",
            "## Kestrel security skills",
            "",
            f"Bundle `{BUNDLE_NAME}` v{__version__} — proof-carrying hunt playbooks for",
            "web, API, Android and Electron targets.",
            "",
            skills_line,
            "",
            "**Before writing any security finding, in any file, in any format:**",
            "",
            "1. `kestrel scope assert <target>` — an unasserted scope is not authorization.",
            "2. Write the finding as a packet: `kestrel packet new`.",
            "3. `kestrel packet check <file>` must print PASS. If it prints FAIL, the",
            "   finding is not ready, regardless of how confident the prose sounds.",
            "4. Record the surface in the ledger — `PROVEN`, `KILLED`, `CLEAN`,",
            "   `NOT_TESTED`, `BLOCKED`, or `OUT_OF_SCOPE`. Never leave it implicit.",
            "",
            "A tool result you did not observe is not evidence. A 200 you expected is not",
            "evidence. Quote the bytes.",
            "",
            END_MARK,
        ]
    )


def _write_managed(path: Path, block: str) -> str:
    """Insert or replace the managed block. Returns 'created'|'updated'|'unchanged'."""
    existing = path.read_text(encoding="utf-8") if path.is_file() else ""
    if BEGIN_MARK in existing and END_MARK in existing:
        head, _, rest = existing.partition(BEGIN_MARK)
        _, _, tail = rest.partition(END_MARK)
        new = head + block + tail
        if new == existing:
            return "unchanged"
        path.write_text(new, encoding="utf-8")
        return "updated"
    if existing and not existing.endswith("\n"):
        existing += "\n"
    sep = "\n" if existing else ""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(existing + sep + block + "\n", encoding="utf-8")
    return "created"


def plan_install(
    targets: list[str],
    *,
    bundle_root: Path,
    mode: str = "copy",
    project_root: Path | None = None,
    entry: bool = False,
) -> list[Plan]:
    plans: list[Plan] = []
    for key in targets:
        harness = _BY_KEY.get(key)
        if harness is None:
            raise InstallError(f"unknown harness {key!r}; known: {', '.join(_BY_KEY)}")
        root = harness.base(project_root=project_root)
        plan = Plan(harness, root)
        if harness.kind == "skills" and entry:
            # One eager skill that routes. The library stays on disk, unloaded.
            plan.add("entry", root / harness.skills_dir / ENTRY_NAME / "SKILL.md")
        elif harness.kind == "skills":
            dest = root / harness.skills_dir / BUNDLE_NAME
            for skill_dir in _skill_dirs(bundle_root):
                plan.add(mode, dest / skill_dir.name, skill_dir)
            plan.add("index", dest / "index.json")
        else:
            plan.add("rules", root / harness.rules_file)
        if not entry:
            # In entry mode the router skill already carries the contract; adding a
            # global AGENTS.md block would duplicate it in every project on the machine.
            plan.add("block", root / harness.agents_file)
        plans.append(plan)
    return plans


def execute(plan: Plan, *, bundle_root: Path, mode: str = "copy", dry_run: bool = False) -> dict[str, Any]:
    state_path = plan.root / STATE_REL
    state = _load_state(state_path)
    written: list[str] = []
    for item in plan.actions:
        action, path, src = item.kind, item.path, item.src
        if dry_run:
            continue
        if action in ("copy", "symlink"):
            if src is None:
                raise InstallError(f"{action} action for {path} has no source")
            if path.exists() or path.is_symlink():
                _remove(path)
            path.parent.mkdir(parents=True, exist_ok=True)
            if action == "symlink":
                os.symlink(src, path, target_is_directory=True)
            else:
                shutil.copytree(src, path)
            written.append(str(path))
        elif action == "entry":
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(_entry_skill(bundle_root), encoding="utf-8")
            written.append(str(path))
        elif action == "index":
            from kestrel.routes import load_skills, write_index

            path.parent.mkdir(parents=True, exist_ok=True)
            write_index(load_skills(bundle_root / "skills"), path)
            written.append(str(path))
        elif action == "rules":
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(_rules_index(bundle_root, plan.harness), encoding="utf-8")
            written.append(str(path))
        elif action == "block":
            _write_managed(path, _agents_block(bundle_root, plan.harness))
            written.append(str(path))

    if not dry_run:
        from kestrel import __version__

        entry = {
            "bundle": BUNDLE_NAME,
            "version": __version__,
            "harness": plan.harness.key,
            "mode": "entry" if any(a.kind == "entry" for a in plan.actions) else mode,
            "installed_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "root": str(plan.root),
            "files": sorted(set(written)),
            "hashes": {p: _sha_file(Path(p)) for p in sorted(set(written)) if Path(p).is_file()},
        }
        targets_state = state.get("targets", {})
        targets_state[plan.harness.key] = entry
        state["targets"] = targets_state
        state["bundles"] = state.get("bundles", {})
        state["bundles"]["root"] = str(bundle_root)
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    return {
        "harness": plan.harness.key,
        "root": str(plan.root),
        "actions": len(plan.actions),
        "written": written,
        "dry_run": dry_run,
    }


def _load_state(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except json.JSONDecodeError:
        return {}


def uninstall(harness_key: str, *, project_root: Path | None = None, dry_run: bool = False) -> dict[str, Any]:
    harness = _BY_KEY.get(harness_key)
    if harness is None:
        raise InstallError(f"unknown harness {harness_key!r}")
    root = harness.base(project_root=project_root)
    state_path = root / STATE_REL
    state = _load_state(state_path)
    entry = state.get("targets", {}).get(harness_key)
    if not entry:
        return {"harness": harness_key, "removed": [], "note": "nothing recorded for this harness"}
    removed: list[str] = []
    for path_str in entry.get("files", []):
        path = Path(path_str)
        if dry_run:
            removed.append(str(path))
            continue
        if path.is_symlink() or path.is_file():
            path.unlink(missing_ok=True)
            removed.append(str(path))
        elif path.is_dir():
            shutil.rmtree(path, ignore_errors=True)
            removed.append(str(path))
    if not dry_run:
        # Remove the bundle directory itself if every skill was removed.
        if harness.kind == "skills":
            bundle_dir = root / harness.skills_dir / BUNDLE_NAME
            with contextlib.suppress(OSError):
                bundle_dir.rmdir()
        for agents in (root / harness.agents_file,):
            if agents.is_file():
                _strip_block(agents)
        state.get("targets", {}).pop(harness_key, None)
        state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    return {"harness": harness_key, "removed": removed, "dry_run": dry_run}


def _strip_block(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    if BEGIN_MARK not in text:
        return
    head, _, rest = text.partition(BEGIN_MARK)
    _, _, tail = rest.partition(END_MARK)
    cleaned = (head + tail.lstrip("\n")).strip()
    if cleaned:
        path.write_text(cleaned + "\n", encoding="utf-8")
    else:
        path.unlink()


def _remove(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)


def doctor(bundle_root: Path) -> dict[str, Any]:
    """Report every harness that has this bundle installed, and whether it drifted."""
    from kestrel import __version__

    findings: list[dict[str, Any]] = []
    for harness in HARNESSES:
        try:
            root = harness.base(project_root=bundle_root.parent)
        except ValueError:
            continue
        state = _load_state(root / STATE_REL)
        entry = state.get("targets", {}).get(harness.key)
        if not entry:
            findings.append({"harness": harness.key, "status": "absent", "root": str(root)})
            continue
        missing = [p for p in entry.get("files", []) if not Path(p).exists()]
        drifted = [
            p
            for p, digest in entry.get("hashes", {}).items()
            if Path(p).is_file() and _sha_file(Path(p)) != digest
        ]
        status = "ok"
        if missing or drifted:
            status = "incomplete"
        if entry.get("version") != __version__:
            status = "stale"
        findings.append(
            {
                "harness": harness.key,
                "status": status,
                "root": str(root),
                "version": entry.get("version"),
                "bundle_version": __version__,
                "missing": missing[:5],
                "drifted": drifted[:5],
            }
        )
    return {"bundle_version": __version__, "harnesses": findings}


def detect() -> list[str]:
    """Harnesses that look installed on this machine."""
    found: list[str] = []
    home = Path.home()
    for harness in HARNESSES:
        if harness.project_only:
            continue
        if any((home / marker).exists() for marker in harness.detected_by):
            found.append(harness.key)
    return found


def render_plans(plans: list[Plan], *, dry_run: bool) -> str:
    lines = ["install plan" + (" (dry run — nothing written)" if dry_run else "")]
    for plan in plans:
        lines.append(f"  [{plan.harness.key}] {plan.harness.label} -> {plan.root}")
        for item in plan.actions:
            origin = f"  <- {item.src}" if item.src else ""
            lines.append(f"      {item.kind:<7} {item.path}{origin}")
        if plan.harness.note:
            lines.append(f"      note: {plan.harness.note}")
    return "\n".join(lines)
