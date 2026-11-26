"""Scope: the gate that turns "I was authorized" from a sentence into a check.

Every offensive skill in this bundle ends with a PoC. A PoC against the wrong
host is not a bug, it is an incident. So scope lives in a file, in the target
directory, and every generator and every packet validator reads it:

```json
{
  "program": "hackerone:example",
  "in_scope": ["*.example.com", "api.example.com", "com.example.app"],
  "out_of_scope": ["status.example.com", "*.internal.example.com"],
  "note": "staging only; production data mutation forbidden"
}
```

Matching is deliberately simple and predictable: exact host, ``*.suffix`` for one
or more leading labels, bare domain for a mobile package. Out-of-scope wins over
in-scope, because the failure mode that matters is over-reach, not under-reach.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SCOPE_FILENAME = "kestrel-scope.json"

URGENT = "URGENT"


def _norm_host(host: str) -> str:
    host = host.strip().lower().rstrip(".")
    if "://" in host:
        host = urlsplit(host).hostname or ""
    return host


def host_from_target(target: str) -> str:
    """Extract a host from a URL, a bare host, or return a package name as-is."""
    target = target.strip()
    if "://" in target:
        return _norm_host(urlsplit(target).hostname or "")
    return _norm_host(target.split("/")[0])


def _pattern_match(pattern: str, host: str) -> bool:
    pattern = pattern.strip().lower()
    if not pattern or not host:
        return False
    if pattern == host:
        return True
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return host == suffix or host.endswith("." + suffix)
    if pattern.startswith("."):
        return host.endswith(pattern)
    return False


def host_in_scope(url_or_host: str, in_scope: list[str], out_of_scope: list[str] | None = None) -> tuple[bool, str]:
    """(allowed, why). Out-of-scope always wins."""
    host = host_from_target(url_or_host)
    if not host:
        return False, "no host could be parsed from the target"
    for pattern in out_of_scope or []:
        if _pattern_match(pattern, host):
            return False, f"matches out_of_scope pattern {pattern!r}"
    for pattern in in_scope:
        if _pattern_match(pattern, host):
            return True, f"matches in_scope pattern {pattern!r}"
    return False, "no in_scope pattern matches; add it deliberately or stop"


@dataclass(frozen=True)
class Assertion:
    """A recorded scope decision: what was checked, when, and the verdict."""

    target: str
    allowed: bool
    reason: str
    program: str = ""
    asserted_at: str = ""
    in_scope_hosts: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "allowed": self.allowed,
            "reason": self.reason,
            "program": self.program,
            "asserted_at": self.asserted_at,
            "in_scope_hosts": list(self.in_scope_hosts),
        }

    def as_line(self) -> str:
        head = "IN SCOPE " if self.allowed else "OUT OF SCOPE"
        return f"{head}  {self.target}  ({self.reason})"


@dataclass
class ScopeFile:
    program: str = ""
    in_scope: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    note: str = ""
    path: Path | None = None

    @classmethod
    def load(cls, path: str | Path) -> ScopeFile:
        p = Path(path)
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"{p}: scope file must be a JSON object")
        raw = data.get("in_scope") or data.get("inScope") or data.get("targets") or []
        out = data.get("out_of_scope") or data.get("outOfScope") or []
        if isinstance(raw, str):
            raw = [raw]
        if isinstance(out, str):
            out = [out]
        return cls(
            program=str(data.get("program", "")),
            in_scope=[str(x) for x in raw],
            out_of_scope=[str(x) for x in out],
            note=str(data.get("note", "")),
            path=p,
        )

    @classmethod
    def discover(cls, start: str | Path) -> ScopeFile | None:
        """Walk up from ``start`` looking for the scope file."""
        here = Path(start).resolve()
        for parent in (here, *here.parents):
            candidate = parent / SCOPE_FILENAME
            if candidate.is_file():
                return cls.load(candidate)
        return None

    def assert_target(self, target: str, *, now: str | None = None) -> Assertion:
        allowed, why = host_in_scope(target, self.in_scope, self.out_of_scope)
        return Assertion(
            target=target,
            allowed=allowed,
            reason=why,
            program=self.program,
            asserted_at=now or datetime.now(UTC).isoformat(timespec="seconds"),
            in_scope_hosts=tuple(self.in_scope),
        )

    def scaffold(self, targets: list[str], *, program: str, note: str = "") -> ScopeFile:
        """Never guess wildcards. Expand only what the operator named."""
        hosts = [host_from_target(t) for t in targets if host_from_target(t)]
        return ScopeFile(program=program, in_scope=hosts, out_of_scope=[], note=note)

    def save(self, path: str | Path | None = None) -> Path:
        p = Path(path or self.path or SCOPE_FILENAME)
        payload = {
            "program": self.program,
            "in_scope": self.in_scope,
            "out_of_scope": self.out_of_scope,
            "note": self.note,
            "written_at": datetime.now(UTC).isoformat(timespec="seconds"),
        }
        p.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        self.path = p
        return p


def looks_like_package(target: str) -> bool:
    """Reverse-DNS package name, i.e. a mobile target rather than a host."""
    host = host_from_target(target)
    return bool(re.match(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){2,}$", host)) and "." in host
