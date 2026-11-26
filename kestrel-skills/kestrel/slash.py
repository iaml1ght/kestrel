"""Slash-command surface: one template, `/kestrel`, that routes and then gates.

Skills are discovered by description; commands are chosen by a human. Both are
useful, and they fail differently. A skill that never triggers does nothing; a
command that does too much floods the menu. So this module generates exactly one
command — not one per skill — whose only job is to run the router, read the file
it names, and then hold the line on the evidence gates.

The same file format works for Pi/DeepAI prompt templates and for Claude Code
custom commands, so one generator serves both.
"""

from __future__ import annotations

from pathlib import Path


#: Do not put the words "Skills Hub" in this template. The local skill hub's
#: `menu` command deletes hand-written templates that carry its marker, and this
#: command must survive a hub menu regeneration (it is not a hub category).
def slash_text(bundle_root: Path) -> str:
    root = bundle_root.resolve()
    cli = f"python3 {root}/bin/kestrel"
    return f"""---
description: 🦅 Kestrel — proof-carrying security workflow (route, then scope → packet → ledger)
argument-hint: "[task | skill-name | url | apk path]"
---
Kestrel entry point: 77 skills, routed on demand, with evidence gates that fail closed.

Do exactly this, then reply:

- If an argument was given (`${{@:-}}`):
  1. `{cli} route "${{@:-}}"`
  2. Take the top hit. Read its absolute path **completely** with `read`, then execute that
     workflow as the authoritative procedure for this turn, resolving its relative paths
     against its own directory (references/, scripts/) and honouring its proof gate.
  3. State in one line which skill is active, e.g. `skill: <group>/<name>`.
  4. Before any finding is written anywhere: `{cli} scope assert <target>`, then build the
     packet (`{cli} packet new ...`), then `{cli} packet check <file>` — it must print PASS.
     Record the surface in the ledger with `{cli} ledger add`.
- If no argument was given:
  1. `{cli} list`
  2. Show the 14 groups with counts, plus three example invocations. Keep it under 15 lines.
     Then ask which surface to work on.

Hard rules for this turn:

- If `route` returns nothing, say so and use `core/proof-discipline` — do not improvise a
  methodology from memory.
- Never report a finding that has not passed `packet check`. A CONFIRMED verdict without two
  runs, a negative control, and an asserted scope fails by design.
- Never call a target clean without ledger rows; `NOT_TESTED` and `BLOCKED` must be named.
- Runtime probes are opt-in: `KESTREL_MOBILE_EXECUTE=1`, `KESTREL_DESKTOP_EXECUTE=1`.

Platform tracks: `{cli} apk <file> [static|surface|intents]`, `{cli} electron <path>`,
`{cli} chain --apk <file>`, `{cli} probe desktop --port 9222`.

Bundle: `{root}`
"""


def candidate_dirs() -> list[Path]:
    """Where this machine's harnesses look for slash-command templates."""
    import os

    out: list[Path] = []
    explicit = os.environ.get("KESTREL_SLASH_DIR", "").strip()
    if explicit:
        out.append(Path(explicit).expanduser())
    home = Path.home()
    out.extend(
        [
            home / ".deepai-code" / "userdata" / "deepai" / "pi" / "deepai" / "prompts",
            home / ".claude" / "commands",
            home / ".codex" / "prompts",
        ]
    )
    return out


def install(bundle_root: Path, *, directories: list[Path] | None = None, dry_run: bool = False) -> list[Path]:
    """Write `<dir>/kestrel.md` for every directory that already exists."""
    written: list[Path] = []
    text = slash_text(bundle_root)
    for directory in directories or candidate_dirs():
        if not directory.is_dir():
            continue
        path = directory / "kestrel.md"
        if dry_run:
            written.append(path)
            continue
        path.write_text(text, encoding="utf-8")
        written.append(path)
    return written
