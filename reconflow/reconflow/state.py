"""SQLite-backed engagement state so runs can be diffed."""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from .core import utcnow

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    program TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    stats TEXT
);
CREATE TABLE IF NOT EXISTS assets (
    host TEXT PRIMARY KEY,
    ip TEXT,
    scheme TEXT,
    status INTEGER,
    title TEXT,
    server TEXT,
    tech TEXT,
    first_run INTEGER NOT NULL,
    last_run INTEGER NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS urls (
    url TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    source TEXT,
    first_run INTEGER NOT NULL,
    last_run INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_urls_host ON urls(host);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL,
    template TEXT,
    host TEXT,
    matched_at TEXT,
    severity TEXT,
    name TEXT,
    raw TEXT
);
"""


@dataclass(slots=True)
class Diff:
    new_assets: list[str]
    changed_assets: list[str]
    new_urls: list[str]

    def as_dict(self) -> dict[str, int]:
        return {
            "new_assets": len(self.new_assets),
            "changed_assets": len(self.changed_assets),
            "new_urls": len(self.new_urls),
        }


class State:
    """Thin SQLite wrapper. One connection, single-threaded writes."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path))
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "State":
        return self

    def __exit__(self, *exc_info) -> None:
        self.conn.commit()
        self.close()

    def start_run(self, program: str, scope_hash: str) -> int:
        cursor = self.conn.execute(
            "INSERT INTO runs (started_at, program, scope_hash) VALUES (?, ?, ?)",
            (utcnow(), program, scope_hash),
        )
        self.conn.commit()
        return int(cursor.lastrowid)

    def finish_run(self, run_id: int, stats: dict) -> None:
        self.conn.execute(
            "UPDATE runs SET finished_at = ?, stats = ? WHERE id = ?",
            (utcnow(), json.dumps(stats, sort_keys=True), run_id),
        )
        self.conn.commit()

    def previous_run(self, run_id: int, scope_hash: str) -> int | None:
        row = self.conn.execute(
            "SELECT id FROM runs WHERE id < ? AND scope_hash = ? ORDER BY id DESC LIMIT 1",
            (run_id, scope_hash),
        ).fetchone()
        return int(row["id"]) if row else None

    def upsert_asset(self, run_id: int, seen_at: str, asset) -> str:
        """Insert or refresh one asset. Returns new, changed, or same."""
        tech = ",".join(asset.tech)
        row = self.conn.execute(
            "SELECT status, title, tech FROM assets WHERE host = ?", (asset.host,)
        ).fetchone()
        if row is None:
            self.conn.execute(
                "INSERT INTO assets (host, ip, scheme, status, title, server, tech, "
                "first_run, last_run, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    asset.host, asset.ip, asset.scheme, asset.status, asset.title,
                    asset.server, tech, run_id, run_id, seen_at, seen_at,
                ),
            )
            return "new"
        changed = (row["status"], row["title"], row["tech"]) != (
            asset.status, asset.title, tech
        )
        self.conn.execute(
            "UPDATE assets SET ip=?, scheme=?, status=?, title=?, server=?, tech=?, "
            "last_run=?, last_seen=? WHERE host=?",
            (
                asset.ip, asset.scheme, asset.status, asset.title, asset.server,
                tech, run_id, seen_at, asset.host,
            ),
        )
        return "changed" if changed else "same"

    def upsert_url(self, run_id: int, url: str, host: str, source: str) -> bool:
        row = self.conn.execute("SELECT url FROM urls WHERE url = ?", (url,)).fetchone()
        if row is None:
            self.conn.execute(
                "INSERT INTO urls (url, host, source, first_run, last_run) VALUES (?,?,?,?,?)",
                (url, host, source, run_id, run_id),
            )
            return True
        self.conn.execute("UPDATE urls SET last_run = ? WHERE url = ?", (run_id, url))
        return False

    def add_finding(self, run_id: int, finding) -> None:
        self.conn.execute(
            "INSERT INTO findings (run_id, template, host, matched_at, severity, name, raw) "
            "VALUES (?,?,?,?,?,?,?)",
            (
                run_id, finding.template, finding.host, finding.matched_at,
                finding.severity, finding.name, json.dumps(finding.raw, sort_keys=True),
            ),
        )

    def commit(self) -> None:
        self.conn.commit()

    def known_hosts(self) -> set[str]:
        return {row["host"] for row in self.conn.execute("SELECT host FROM assets")}

    def host_history(self, host: str) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT * FROM assets WHERE host = ?", (host,)
        ).fetchone()

    def run_count(self) -> int:
        row = self.conn.execute("SELECT COUNT(*) AS n FROM runs").fetchone()
        return int(row["n"])
