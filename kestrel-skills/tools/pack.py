#!/usr/bin/env python3
"""Package the bundle in two sizes, so "it is just a skill" is a file you can hold.

Two profiles, one source tree:

``lean``
    The skills plus the three gates they call. No analyzers, no MCP wiring, no
    installer, no harness adapters. This is the layer an agent actually reads plus
    the only code a finding is allowed to be checked by.

``full``
    Everything: analyzers for APK and Electron, chain ranking, runtime probes,
    MCP wiring, packet ingest, installer, promotion, slash command.

The lean profile is not a toy: it is the contract. If a change makes a gate depend
on an analyzer, `pack --profile lean` followed by the smoke run below will say so.

Usage::

    python3 tools/pack.py            # both profiles
    python3 tools/pack.py --profile lean
"""

from __future__ import annotations

import argparse
import fnmatch
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
BUNDLE = HERE.parent
DIST = BUNDLE / "dist"

#: Everything needed to route, gate and check a finding.
LEAN_PATHS = [
    "bin/kestrel",
    "pyproject.toml",
    "README.md",
    "GUIDE.md",
    "NOTICE.md",
    "LICENSE",
    "kestrel/__init__.py",
    "kestrel/cli.py",
    "kestrel/packet.py",
    "kestrel/ledger.py",
    "kestrel/scope.py",
    "kestrel/routes.py",
    "kestrel/env.py",
    "skills",
]

#: Excluded from both profiles: build junk, test caches, local state.
SKIP_GLOBS = [
    "*.pyc",
    "*/__pycache__/*",
    "__pycache__/*",
    "*.egg-info/*",
    ".pytest_cache/*",
    ".ruff_cache/*",
    ".venv/*",
    ".git/*",
]

SKIP_DIRS = {"__pycache__", ".pytest_cache", ".ruff_cache", ".venv", ".git", "dist"}


def _wanted(rel: str, profile: str) -> bool:
    if any(fnmatch.fnmatch(rel, pat) for pat in SKIP_GLOBS):
        return False
    if profile == "full":
        return True
    return any(rel == p or rel.startswith(p.rstrip("/") + "/") for p in LEAN_PATHS)


def _collect(profile: str) -> list[tuple[Path, str]]:
    out: list[tuple[Path, str]] = []
    for path in sorted(BUNDLE.rglob("*")):
        if path.is_dir() or any(part in SKIP_DIRS for part in path.relative_to(BUNDLE).parts):
            continue
        rel = path.relative_to(BUNDLE).as_posix()
        if _wanted(rel, profile):
            out.append((path, rel))
    return out


def build(profile: str) -> Path:
    DIST.mkdir(exist_ok=True)
    version = _version()
    target = DIST / f"kestrel-skills-{version}-{profile}.tar.gz"
    files = _collect(profile)
    with tarfile.open(target, "w:gz") as tar:
        for path, rel in files:
            tar.add(path, arcname=f"kestrel-skills/{rel}")
    return target


def _version() -> str:
    for line in (BUNDLE / "pyproject.toml").read_text(encoding="utf-8").splitlines():
        if line.startswith("version ="):
            return line.split("=", 1)[1].strip().strip('"')
    return "0.0.0"


def smoke(archive: Path, profile: str) -> list[str]:
    """Unpack and prove the archive runs: route, gate, and (lean) refusal."""
    problems: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        with tarfile.open(archive, "r:gz") as tar:
            tar.extractall(root, filter="data")  # noqa: S202 - our own archive
        work = root / "kestrel-skills"
        cli = work / "bin" / "kestrel"

        def run(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(  # noqa: S603
                [sys.executable, str(cli), *args],
                capture_output=True,
                text=True,
                cwd=root,
                timeout=180,
            )

        routed = run("route", "cross tenant idor")
        if routed.returncode != 0 or "idor" not in routed.stdout:
            problems.append(f"route failed: {routed.stderr.strip()[:200]}")
        created = run("packet", "new", "--title", "smoke", "--target", "a.test")
        if created.returncode != 0:
            problems.append(f"packet new failed: {created.stderr.strip()[:200]}")
        checked = run("packet", "check", "packets/smoke.json")
        if checked.returncode != 0 or "PASS" not in checked.stdout:
            problems.append(f"packet check failed: {checked.stdout.strip()[:200]}")
        ledger = run("ledger", "render")
        if "NOTHING WAS TESTED" not in ledger.stdout:
            problems.append("ledger did not refuse to look clean")
        if profile == "lean":
            apk = run("apk", "x.apk")
            if apk.returncode != 1 or "lean build" not in apk.stderr:
                problems.append(f"lean apk should refuse cleanly, got: {apk.stderr.strip()[:160]}")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("lean", "full", "both"), default="both")
    parser.add_argument("--no-smoke", action="store_true")
    args = parser.parse_args()

    profiles = ["lean", "full"] if args.profile == "both" else [args.profile]
    failed = False
    for profile in profiles:
        archive = build(profile)
        size = archive.stat().st_size / 1024 / 1024
        problems = [] if args.no_smoke else smoke(archive, profile)
        status = "ok" if not problems else "FAIL"
        print(f"{profile:<5} {archive.name:<42} {size:5.1f} MB  smoke={status}")
        for problem in problems:
            print(f"    ! {problem}")
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
