"""ASAR archive reader — stdlib only.

Electron ships application code inside an ``app.asar`` archive: an 8-byte prologue
followed by a Chromium pickle holding a JSON index, then the concatenated file
contents. Nothing in the file is compressed or encrypted, so an unpacked read is
the cheapest way to reach a desktop app's main process, preload scripts, and
renderer bundles — the three places a web-to-native bug lives.

Layout (little-endian)::

    [u32 = 4]                 size of the following header-size field
    [u32 = header_size]       size of the pickle payload
    [u32 = json_size]         length of the JSON index
    [json_size bytes]         JSON index, padded to 4-byte alignment
    [file data]               offsets in the index are relative to this point

Unpacked entries (``"unpacked": true``) live beside the archive in
``<name>.asar.unpacked/`` and are read from there.
"""

from __future__ import annotations

import json
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterator


class AsarError(ValueError):
    """Raised when an asar archive cannot be read."""


@dataclass(frozen=True)
class AsarEntry:
    """One file inside an asar archive."""

    path: str
    size: int
    offset: int
    unpacked: bool = False
    integrity: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "size": self.size,
            "unpacked": self.unpacked,
        }


def _walk(node: dict[str, Any], prefix: str, out: list[AsarEntry]) -> None:
    for name, meta in (node.get("files") or {}).items():
        if not isinstance(meta, dict):
            continue
        path = f"{prefix}/{name}" if prefix else name
        if "files" in meta:
            _walk(meta, path, out)
            continue
        if "link" in meta:
            continue
        try:
            size = int(meta.get("size") or 0)
            offset = int(meta.get("offset") or 0)
        except (TypeError, ValueError):
            continue
        out.append(
            AsarEntry(
                path=path,
                size=size,
                offset=offset,
                unpacked=bool(meta.get("unpacked")),
                integrity=meta.get("integrity") or {},
            )
        )


class AsarArchive:
    """Read-only view over an ``.asar`` archive."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        if not self.path.is_file():
            raise AsarError(f"asar not found: {self.path}")
        self._data = self.path.read_bytes()
        self.entries: dict[str, AsarEntry] = {}
        self._parse()

    # ------------------------------------------------------------------ parsing
    def _parse(self) -> None:
        data = self._data
        if len(data) < 16:
            raise AsarError("asar is too small to contain a header")
        first, header_size = struct.unpack_from("<II", data, 0)
        if first != 4:
            raise AsarError(f"unexpected asar prologue ({first} != 4)")
        header_end = 8 + header_size
        if header_size <= 0 or header_end > len(data):
            raise AsarError("asar header size is out of range")
        # The header is itself a Chromium pickle: [payload_size][strlen][json].
        (json_size,) = struct.unpack_from("<I", data, 12)
        json_at = 16
        if json_size <= 0 or json_at + json_size > header_end:
            raise AsarError("asar JSON index size is out of range")
        try:
            index = json.loads(data[json_at : json_at + json_size].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AsarError(f"asar JSON index is unreadable: {exc}") from exc
        if not isinstance(index, dict):
            raise AsarError("asar JSON index is not an object")
        self._data_start = header_end
        entries: list[AsarEntry] = []
        _walk(index, "", entries)
        self.entries = {entry.path: entry for entry in entries}

    # -------------------------------------------------------------------- api
    @property
    def unpacked_dir(self) -> Path:
        return self.path.with_name(self.path.name + ".unpacked")

    def __len__(self) -> int:
        return len(self.entries)

    def names(self) -> list[str]:
        return sorted(self.entries)

    def iter_files(self, suffix: str | None = None) -> Iterator[AsarEntry]:
        for name in self.names():
            if suffix is None or name.endswith(suffix):
                yield self.entries[name]

    def has(self, name: str) -> bool:
        return name.lstrip("/") in self.entries

    def read(self, name: str, *, max_bytes: int | None = None) -> bytes:
        key = name.lstrip("/")
        entry = self.entries.get(key)
        if entry is None:
            raise KeyError(name)
        limit = entry.size if max_bytes is None else min(entry.size, max_bytes)
        if entry.unpacked:
            target = self.unpacked_dir / key
            if not target.is_file():
                raise AsarError(f"unpacked entry missing on disk: {key}")
            with target.open("rb") as handle:
                return handle.read(limit)
        start = self._data_start + entry.offset
        end = start + limit
        if start < 0 or end > len(self._data):
            raise AsarError(f"entry offset out of range: {key}")
        return self._data[start:end]

    def text(self, name: str, *, max_bytes: int = 2_000_000) -> str:
        try:
            return self.read(name, max_bytes=max_bytes).decode("utf-8", "replace")
        except (KeyError, AsarError):
            return ""

    def json(self, name: str) -> dict[str, Any]:
        try:
            value = json.loads(self.text(name))
        except json.JSONDecodeError:
            return {}
        return value if isinstance(value, dict) else {}


def is_asar(path: str | Path) -> bool:
    candidate = Path(path)
    return candidate.is_file() and candidate.name.lower().endswith(".asar")


def find_app_asar(target: str | Path) -> Path | None:
    """Locate ``app.asar`` for a packaged app, an ``.app``/install dir, or a file."""
    path = Path(target)
    if is_asar(path):
        return path
    if not path.exists():
        return None
    if path.is_dir():
        for candidate in (path / "app.asar", path / "resources" / "app.asar"):
            if candidate.is_file():
                return candidate
    if path.name == "resources":
        candidate = path / "app.asar"
        if candidate.is_file():
            return candidate
    for pattern in ("Contents/Resources/app.asar", "*/resources/app.asar", "*/Resources/app.asar"):
        for match in path.glob(pattern):
            if match.is_file():
                return match
    return None
