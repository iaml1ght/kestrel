"""Value objects shared across pipeline stages."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(slots=True)
class Asset:
    host: str
    ip: str | None = None
    scheme: str = "https"
    status: int | None = None
    title: str | None = None
    server: str | None = None
    tech: list[str] = field(default_factory=list)
    source: str = "unknown"
    url: str | None = None
    is_new: bool = False
    changed: bool = False
    score: int = 0


@dataclass(slots=True)
class UrlItem:
    url: str
    host: str
    source: str
    is_new: bool = False


@dataclass(slots=True)
class Finding:
    template: str
    host: str
    matched_at: str
    severity: str
    name: str
    raw: dict = field(default_factory=dict)
