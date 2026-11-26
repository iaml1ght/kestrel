"""Structured logging: human lines on stderr, JSONL on disk."""
from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path


class Logger:
    def __init__(self, path: Path | None = None, quiet: bool = False) -> None:
        self.path = path
        self.quiet = quiet
        self._lock = threading.Lock()
        self._handle = None
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            self._handle = path.open("a", encoding="utf-8")

    def close(self) -> None:
        if self._handle is not None:
            self._handle.close()
            self._handle = None

    def _write(self, level: str, message: str) -> None:
        if self._handle is not None:
            record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "level": level, "msg": message}
            with self._lock:
                self._handle.write(json.dumps(record) + "\n")
                self._handle.flush()
        if not self.quiet:
            stream = sys.stderr if level in ("warn", "error") else sys.stdout
            prefix = {"info": "[+]", "warn": "[!]", "error": "[x]", "stage": "[>]"}.get(level, "[ ]")
            print(f"{prefix} {message}", file=stream)

    def info(self, message: str) -> None:
        self._write("info", message)

    def warn(self, message: str) -> None:
        self._write("warn", message)

    def error(self, message: str) -> None:
        self._write("error", message)

    def stage(self, message: str) -> None:
        self._write("stage", message)
