"""Explicit promotion of one skill into an eager skills directory.

An eager skills directory is loaded by name and, in most harnesses, discovered by
scanning. Putting 77 skills there turns every session's context into a library
catalogue. So promotion is per-skill and reversible, mirroring the skill hub's
own `link` semantics: symlink one directory, run it as `<name>`, unlink when done.

A link is only ever a symlink into this bundle. `unlink` refuses to remove a real
directory, because the failure mode of a helpful cleanup is deleting someone's
work.
"""

from __future__ import annotations

import os
from pathlib import Path

from kestrel.routes import Skill


class LinkError(RuntimeError):
    pass


def default_dir() -> Path:
    override = os.environ.get("KESTREL_LINK_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".agents" / "skills"


def resolve(skills: list[Skill], needle: str) -> Skill:
    needle = needle.strip().lower()
    exact = [s for s in skills if s.name.lower() == needle or s.rel.lower() == needle]
    if exact:
        return exact[0]
    partial = [s for s in skills if needle in s.rel.lower()]
    if len(partial) == 1:
        return partial[0]
    if partial:
        names = ", ".join(s.rel for s in partial[:8])
        raise LinkError(f"{needle!r} is ambiguous: {names}")
    raise LinkError(f"no skill named {needle!r}. Try `kestrel route {needle!r}`.")


def link(skill: Skill, *, dest_dir: Path, dry_run: bool = False) -> Path:
    dest = dest_dir / skill.name
    src = skill.path.parent
    if dest.is_symlink() and Path(os.readlink(dest)) == src:
        return dest
    if dest.exists() or dest.is_symlink():
        raise LinkError(f"{dest} already exists and was not created by kestrel; refusing to touch it")
    if dry_run:
        return dest
    dest_dir.mkdir(parents=True, exist_ok=True)
    os.symlink(src, dest, target_is_directory=True)
    return dest


def unlink(name: str, *, dest_dir: Path, bundle_skills: Path, dry_run: bool = False) -> Path:
    target = dest_dir / name
    if not target.is_symlink():
        raise LinkError(f"{target} is not a kestrel symlink; refusing to remove it")
    real = Path(os.readlink(target)).resolve()
    if bundle_skills.resolve() not in real.parents:
        raise LinkError(f"{target} points outside the bundle ({real}); refusing to remove it")
    if not dry_run:
        target.unlink()
    return target


def linked(dest_dir: Path, bundle_skills: Path) -> list[str]:
    if not dest_dir.is_dir():
        return []
    root = bundle_skills.resolve()
    out = []
    for entry in sorted(dest_dir.iterdir()):
        if entry.is_symlink() and root in Path(os.readlink(entry)).resolve().parents:
            out.append(entry.name)
    return out
