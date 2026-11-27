"""Local web UI covering the full kestrel-hunt lifecycle.

The UI is a thin control surface over the same machinery the CLI uses:

* every network call goes through the gatekeeper proxy, so no request can leave
  the declared scope and every response is pinned to an exchange id;
* packets are built from the *recorded* exchange bytes, never from what the
  browser is showing, so excerpts cannot drift;
* gates run the real ``kestrel packet check``, ``verify-packet``, and
  ``kestrel ledger`` — the UI never decides PASS or writes PROVEN on its own;
* missing instruments or a dead proxy fail closed as INCONCLUSIVE.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import random
import re
import socket
import subprocess
import sys
import tempfile
import threading
import traceback
import urllib.error
import urllib.request
import uuid as uuidlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit

from .bridge import load_jsonl, recon_to_kestrel, verify_exchange_evidence
from .core import Config, ConfigError, ScopeError, load_config, normalize_host, utcnow
from .gatekeeper import GatekeeperServer, redact_for_llm, serve_gatekeeper
from .log import Logger
from .pipeline import STAGE_ORDER, Pipeline
from .report import write_reports
from .scope_sync import sync_scope
from .ui_ops import (
    VALID_METHODS,
    build_packet_diff,
    config_to_dict,
    detect_instruments,
    evaluate_pairs,
    load_ledger_data,
    load_queue_data,
    packet_to_markdown,
    parse_extra_headers,
    ranking_reasons,
    redact_exchange_row,
    validate_and_write_scope_toml,
    validate_ledger_record,
)
from .ui_page import PAGE

MAX_DISPLAY = 400
SLOTS = ("owner", "attacker")
DEFAULT_TEMPLATE = "/identity/api/v2/vehicle/{ID}/location"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
RECONFLOW_PKG_ROOT = Path(__file__).resolve().parent.parent


class Tokens:
    """Server-side token jar. Tokens never travel back to the browser."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data: dict[str, dict[str, str]] = {}

    def set(self, slot: str, email: str, token: str, user: dict[str, Any]) -> None:
        with self._lock:
            self._data[slot] = {"email": email, "token": token, "user": json.dumps(user)}

    def get(self, slot: str) -> dict[str, str] | None:
        with self._lock:
            entry = self._data.get(slot)
            return None if entry is None else dict(entry)

    def remove(self, slot: str) -> bool:
        with self._lock:
            return self._data.pop(slot, None) is not None

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def public(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        with self._lock:
            for slot, entry in self._data.items():
                token = entry["token"]
                out[slot] = {
                    "email": entry["email"],
                    "user": json.loads(entry["user"]),
                    "token_hint": f"{token[:6]}…{token[-6:]}" if len(token) > 16 else "…",
                }
        return out


class UiState:
    def __init__(
        self,
        config: Config,
        *,
        proxy: str,
        exchanges: Path,
        packets_dir: Path,
        ledger: Path | None,
        kestrel_bin: str | None,
        work_dir: Path | None = None,
    ) -> None:
        self.config = config
        self.proxy = proxy
        self.exchanges = exchanges
        self.packets_dir = packets_dir
        self.ledger = ledger
        self.kestrel_bin = kestrel_bin
        self.work_dir = work_dir or (
            packets_dir.resolve().parent if packets_dir else (config.source_path.parent if config.source_path else Path.cwd())
        )
        self.target_base = ""
        self.tokens = Tokens()
        self.lock = threading.Lock()
        self.last_probe: dict[str, Any] | None = None
        self.current_packet: Path | None = None
        self.gate_log: list[dict[str, str]] = []
        self.last_gate_ok: bool = False
        self.oob_listener_url: str | None = None

        # Managed gatekeeper state (when toggled from the Proxy screen)
        self._gk_server: GatekeeperServer | None = None
        self._gk_thread: threading.Thread | None = None

        # Background recon runner state
        self.recon_state: dict[str, Any] = {
            "status": "idle",
            "stages": {},
            "logs": [],
            "report_jsonl": "",
            "report_md": "",
            "error": "",
            "started_at": "",
            "finished_at": "",
        }

    # ---------------------------------------------------------------- paths
    def recon_out_dir(self) -> Path:
        out = Path(self.config.run.out).expanduser()
        return out if out.is_absolute() else (self.work_dir / out)

    def _resolve_packet_path(self, packet_id: str | None = None) -> Path | None:
        if packet_id:
            clean = Path(packet_id).name
            if not clean.endswith(".json"):
                clean += ".json"
            candidate = self.packets_dir / clean
            return candidate if candidate.is_file() else None
        if self.current_packet and self.current_packet.exists():
            return self.current_packet
        return None

    # ---------------------------------------------------------------- transport
    def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        token: str | None = None,
        body: dict[str, Any] | None = None,
        raw_body: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """One request through the gatekeeper. Scope and logging stay enforced."""
        host = normalize_host(urlsplit(url).hostname or "")
        self.config.scope.check_host(host)

        headers = {
            "User-Agent": self.config.identity.user_agent or "reconflow-ui/1.0",
            "Accept": "*/*",
        }
        headers.update(self.config.identity.header_dict())
        if extra_headers:
            headers.update(extra_headers)

        payload: bytes | None = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            if not any(k.lower() == "content-type" for k in headers):
                headers["Content-Type"] = "application/json"
        elif raw_body is not None and raw_body != "":
            payload = raw_body.encode("utf-8")
            if not any(k.lower() == "content-type" for k in headers):
                if raw_body.lstrip()[:1] in "{[":
                    headers["Content-Type"] = "application/json"
                else:
                    headers["Content-Type"] = "text/plain; charset=utf-8"
        if token and not any(k.lower() == "authorization" for k in headers):
            if token.lower().startswith(("bearer ", "basic ", "token ")):
                headers["Authorization"] = token
            else:
                headers["Authorization"] = f"Bearer {token}"

        max_body = self.config.run.max_body_bytes
        if url.startswith("https://"):
            proxy_base = self.proxy.rstrip("/")
            if not proxy_base.startswith(("http://", "https://")):
                proxy_base = "http://" + proxy_base
            headers["X-Gatekeeper-Forward"] = url
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            request = urllib.request.Request(
                f"{proxy_base}/_gatekeeper/forward",
                data=payload,
                headers=headers,
                method=method,
            )
        else:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": self.proxy, "https": self.proxy})
            )
            request = urllib.request.Request(url, data=payload, headers=headers, method=method)
        status = 0
        resp_headers: dict[str, str] = {}
        raw = b""
        try:
            with opener.open(request, timeout=self.config.run.timeout) as resp:
                status = resp.status
                resp_headers = dict(resp.headers)
                raw = resp.read(max_body)
        except urllib.error.HTTPError as exc:
            status = exc.code
            resp_headers = dict(exc.headers or {})
            try:
                raw = exc.read(max_body) or b""
            finally:
                exc.close()
        except urllib.error.URLError as exc:
            raise ScopeError(f"proxy unreachable at {self.proxy}: {exc.reason}") from exc

        text = raw.decode("utf-8", errors="replace")
        return {
            "status": status,
            "exchange_id": resp_headers.get("X-Gatekeeper-Exchange-Id", ""),
            "body": text,
            "excerpt": text[:MAX_DISPLAY],
            "len": len(raw),
        }

    # -------------------------------------------------------------- proxy state
    def proxy_up(self) -> bool:
        parts = urlsplit(self.proxy)
        try:
            with socket.create_connection((parts.hostname or "127.0.0.1", parts.port or 8081), 1.0):
                return True
        except OSError:
            return False

    def managed_proxy_running(self) -> bool:
        return self._gk_server is not None

    def start_proxy(self) -> dict[str, Any]:
        self.config.scope.check_authorised()
        if self.proxy_up():
            raise RuntimeError(f"proxy đã đang chạy tại {self.proxy}")
        parts = urlsplit(self.proxy)
        host = parts.hostname or "127.0.0.1"
        if host not in LOOPBACK_HOSTS:
            raise ValueError(f"gatekeeper chỉ được bind loopback, nhận {host!r}")
        port = parts.port or 8081
        server = serve_gatekeeper(self.config, host=host, port=port, exchange_log=self.exchanges)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self._gk_server = server
        self._gk_thread = thread
        return {"ok": True, "proxy": self.proxy}

    def stop_proxy(self) -> dict[str, Any]:
        if self._gk_server is None:
            raise RuntimeError("không có gatekeeper do UI quản lý đang chạy (có thể đang chạy từ CLI ngoài)")
        self._gk_server.shutdown()
        self._gk_server.server_close()
        self._gk_server = None
        self._gk_thread = None
        return {"ok": True}

    def query_gatekeeper_api(self, path_and_query: str) -> dict[str, Any] | None:
        if not self.proxy_up():
            return None
        parts = urlsplit(self.proxy)
        base = f"http://{parts.hostname or '127.0.0.1'}:{parts.port or 8081}"
        req = urllib.request.Request(base + path_and_query, method="GET")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=2.0) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, json.JSONDecodeError, OSError):
            return None

    def _tail_lines(self, want: int) -> list[str]:
        """Read the last `want` lines without loading a 40 MB log every refresh."""
        if not self.exchanges.exists():
            return []
        with self.exchanges.open("rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            block = 64 * 1024
            data = b""
            while size > 0 and data.count(b"\n") <= want:
                step = min(block, size)
                size -= step
                fh.seek(size)
                data = fh.read(step) + data
        return data.decode("utf-8", errors="replace").splitlines()[-want:]

    def exchange_count(self) -> int:
        if not self.exchanges.exists():
            return 0
        mtime = self.exchanges.stat().st_mtime
        if getattr(self, "_count_mtime", None) == mtime:
            return int(getattr(self, "_count_value", 0))
        with self.exchanges.open("rb") as fh:
            total = sum(chunk.count(b"\n") for chunk in iter(lambda: fh.read(1 << 20), b""))
        self._count_mtime, self._count_value = mtime, total
        return total

    def exchange_rows(self, limit: int = 20) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for line in self._tail_lines(limit):
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        out = []
        for row in rows[::-1]:
            out.append(
                {
                    "id": row.get("id", ""),
                    "method": row.get("method", ""),
                    "url": row.get("url", ""),
                    "status": row.get("status", 0),
                    "timestamp": row.get("timestamp", ""),
                }
            )
        return out

    def exchange_body(self, exchange_id: str) -> str:
        for line in reversed(self._tail_lines(4000)):
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if row.get("id") == exchange_id:
                return str(row.get("response_body") or "")
        return ""

    # -------------------------------------------------------------------- gates
    def run_cmd_detail(self, cmd: list[str], *, cwd: Path | None = None) -> dict[str, Any]:
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=120, cwd=str(cwd) if cwd else None
            )
            return {
                "cmd": " ".join(cmd),
                "exit_code": proc.returncode,
                "ok": proc.returncode == 0,
                "stdout": proc.stdout.strip(),
                "stderr": proc.stderr.strip(),
            }
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {
                "cmd": " ".join(cmd),
                "exit_code": 1,
                "ok": False,
                "stdout": "",
                "stderr": f"command failed: {exc}",
            }

    def run_gate(self, argv: list[str]) -> tuple[bool, str]:
        if not self.kestrel_bin:
            return False, "no --kestrel-bin: cannot run packet gates (INCONCLUSIVE)"
        res = self.run_cmd_detail([self.kestrel_bin, *argv])
        output = "\n".join(x for x in (res["stdout"], res["stderr"]) if x).strip()
        with self.lock:
            self.gate_log.append(
                {"argv": " ".join(argv), "output": output, "code": str(res["exit_code"])}
            )
        return bool(res["ok"]), output

    def run_verify_packet_cli(self, packet_path: Path) -> dict[str, Any]:
        env = dict(os.environ)
        pkg = str(RECONFLOW_PKG_ROOT)
        env["PYTHONPATH"] = pkg + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        cmd = [
            sys.executable,
            "-m",
            "reconflow",
            "verify-packet",
            "--packet",
            str(packet_path),
            "--exchanges",
            str(self.exchanges),
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=env)
            return {
                "cmd": f"reconflow verify-packet --packet {packet_path.name}",
                "exit_code": proc.returncode,
                "ok": proc.returncode == 0,
                "stdout": proc.stdout.strip(),
                "stderr": proc.stderr.strip(),
            }
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {
                "cmd": f"reconflow verify-packet --packet {packet_path.name}",
                "exit_code": 1,
                "ok": False,
                "stdout": "",
                "stderr": str(exc),
            }

    # -------------------------------------------------------------------- recon
    def start_recon(self, stages: list[str] | None, passive_only: bool) -> dict[str, Any]:
        self.config.scope.check_authorised()
        if not self.proxy_up():
            raise ScopeError(f"proxy unreachable at {self.proxy} — recon phải đi qua gatekeeper")
        with self.lock:
            if self.recon_state["status"] == "running":
                raise RuntimeError("recon đang chạy")
            selected = ["passive", "persist"] if passive_only else (stages or list(STAGE_ORDER))
            self.recon_state = {
                "status": "running",
                "stages": {s: {"state": "pending", "count": 0, "elapsed": 0, "note": ""} for s in selected},
                "logs": [],
                "report_jsonl": "",
                "report_md": "",
                "error": "",
                "started_at": utcnow(),
                "finished_at": "",
            }

        cfg_copy = copy.deepcopy(self.config)
        db_p = Path(cfg_copy.run.db).expanduser()
        if not db_p.is_absolute():
            cfg_copy.run.db = str(self.work_dir / db_p)
        out_dir = self.recon_out_dir()

        def _on_stage(name: str, st: str, info: dict[str, Any] | None) -> None:
            with self.lock:
                if info is None:
                    self.recon_state["stages"][name] = {"state": st, "count": 0, "elapsed": 0, "note": ""}
                else:
                    self.recon_state["stages"][name] = {"state": st, **info}

        def _worker() -> None:
            logger = Logger(out_dir / "reconflow.log", quiet=True)
            orig_write = logger._write

            def _hook(level: str, message: str) -> None:
                orig_write(level, message)
                with self.lock:
                    self.recon_state["logs"].append(f"[{level}] {message}")
                    if len(self.recon_state["logs"]) > 200:
                        self.recon_state["logs"] = self.recon_state["logs"][-200:]

            logger._write = _hook  # type: ignore[method-assign]
            try:
                pipeline = Pipeline(cfg_copy, logger, proxy=self.proxy, on_stage=_on_stage)
                result = pipeline.run(stages=stages or None, passive_only=passive_only)
                md_path, jsonl_path = write_reports(result, out_dir)
                with self.lock:
                    self.recon_state["status"] = "done"
                    self.recon_state["report_md"] = str(md_path)
                    self.recon_state["report_jsonl"] = str(jsonl_path)
                    self.recon_state["finished_at"] = utcnow()
            except Exception as exc:
                traceback.print_exc(file=sys.stderr)
                with self.lock:
                    self.recon_state["status"] = "error"
                    self.recon_state["error"] = f"{type(exc).__name__}: {exc}"
                    self.recon_state["finished_at"] = utcnow()
            finally:
                logger.close()

        threading.Thread(target=_worker, daemon=True).start()
        with self.lock:
            return dict(self.recon_state)


def shape_random(original: str) -> str:
    """Random id with the same character classes as the original."""
    out: list[str] = []
    for char in original:
        if char.isdigit():
            out.append(random.choice("0123456789"))
        elif char.isalpha():
            pool = "abcdefghijklmnopqrstuvwxyz" if char.islower() else "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
            out.append(random.choice(pool))
        else:
            out.append(char)
    return "".join(out)


def build_urls(template: str, victim_id: str, control_kind: str) -> tuple[str, str | None]:
    """Substitute the victim id into the template and derive a negative control."""
    if "{ID}" not in template:
        raise ValueError("URL mẫu phải chứa {ID}")
    victim_id = victim_id.strip()
    if not victim_id:
        raise ValueError("thiếu id của đối tượng nạn nhân")
    url = template.replace("{ID}", victim_id)
    if control_kind == "shape":
        control = template.replace("{ID}", shape_random(victim_id))
    elif control_kind == "uuid":
        control = template.replace("{ID}", str(uuidlib.uuid4()))
    elif control_kind == "int":
        control = template.replace("{ID}", str(10**8 + uuidlib.uuid4().int % 10**8))
    elif control_kind == "none":
        control = None
    else:
        raise ValueError(f"control_kind không hợp lệ: {control_kind}")
    return url, control


# ------------------------------------------------------------------ comparison
VOLATILE_KEY = re.compile(
    r"(?i)(time|timestamp|date|created|updated|expires?|nonce|csrf|session|trace|request_?id|at$)"
)
ISO_TS = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}[\d:.]*Z?")
UUID_TEXT = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
LONG_NUM = re.compile(r"\b\d{6,}\b")


def normalize_body(text: str, mode: str = "auto") -> str:
    """Collapse values that legitimately change between two identical requests."""
    if mode == "strict" or not text:
        return text
    if mode == "auto":
        mode = "json" if text.lstrip()[:1] in "{[" else "digits"
    if mode == "digits":
        out = ISO_TS.sub("<ts>", text)
        out = UUID_TEXT.sub("<uuid>", out)
        return LONG_NUM.sub("<n>", out)
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return normalize_body(text, "digits")

    def walk(node: Any, key: str = "") -> Any:
        if isinstance(node, dict):
            return {k: ("<volatile>" if VOLATILE_KEY.search(k) else walk(v, k)) for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v, key) for v in node]
        return node

    return json.dumps(walk(data), sort_keys=True, separators=(",", ":"))


# --------------------------------------------------------------------- verdicts
def body_of(row: dict[str, Any]) -> str:
    return str(row.get("body") or row.get("excerpt") or "")


def control_tight(control: dict[str, Any], owner: dict[str, Any], mode: str) -> tuple[bool, str]:
    """A control only proves something when a wrong id gives a different answer."""
    status = control["status"]
    body = body_of(control)
    if not (200 <= status < 300):
        return True, f"control HTTP {status}"
    if not body.strip():
        return False, f"control HTTP {status} nhưng body rỗng"
    if normalize_body(body, mode) == normalize_body(body_of(owner), mode):
        return False, f"control HTTP {status} body y hệt — endpoint trả như nhau cho mọi id"
    return True, f"control HTTP {status} nhưng body khác"


def verdict_for(rows: dict[str, dict[str, Any]], mode: str = "auto") -> dict[str, Any]:
    """Consume the three arms; INCONCLUSIVE whenever an instrument is missing."""
    owner, a1, a2, control = rows.get("owner"), rows.get("a1"), rows.get("a2"), rows.get("control")
    checks: list[dict[str, Any]] = []

    def check(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": ok, "detail": detail})

    if owner and a1 and a2:
        check("owner arm reaches the resource", 200 <= owner["status"] < 300, f"owner HTTP {owner['status']}")
        check("attacker arm is authorised", 200 <= a1["status"] < 300, f"attacker HTTP {a1['status']}")
        stable = normalize_body(body_of(a1), mode) == normalize_body(body_of(a2), mode)
        check("attacker replay is stable", stable, f"{a1['status']} / {a2['status']}")
        if control:
            tight, detail = control_tight(control, owner, mode)
            check("control is tight (no blanket 200)", tight, detail)
        else:
            check("a control was configured", False, "không có đối chứng")
        identical = bool(body_of(a1)) and normalize_body(body_of(a1), mode) == normalize_body(
            body_of(owner), mode
        )
        label = "identical" if mode == "strict" else "identical sau khi bỏ field biến thiên"
        check("attacker body equals owner body", identical, label if identical else "khác nhau")
        arms = [owner, a1, a2] + ([control] if control else [])
        missing_ids = not all(r["exchange_id"] for r in arms)
        check("every arm carries an exchange id", not missing_ids, "log-backed" if not missing_ids else "MISSING")
    else:
        check("all requests returned", False, "một request không hoàn tất")

    hard_fail = [c for c in checks if not c["ok"]]
    if checks and all(c["ok"] for c in checks):
        return {"verdict": "CONFIRMED", "checks": checks}
    return {"verdict": "INCONCLUSIVE", "checks": checks, "why": [c["name"] for c in hard_fail]}


def _filter_exchanges_offline(rows: list[dict[str, Any]], q: str) -> list[dict[str, Any]]:
    query = (q or "").strip()
    if not query:
        return rows
    for token in re.findall(r'[\w.]+:"[^"]*"|[\w.]+:\S+', query):
        if ":" not in token:
            continue
        key, val = token.split(":", 1)
        val = val.strip('"')
        if key == "req.host.eq":
            rows = [r for r in rows if normalize_host(str(r.get("host") or "")) == normalize_host(val)]
        elif key == "req.host.cont":
            rows = [r for r in rows if val.lower() in str(r.get("host") or "").lower()]
        elif key in ("resp.code.eq", "status"):
            rows = [r for r in rows if str(r.get("status")) == val]
        elif key == "req.method.eq":
            rows = [r for r in rows if str(r.get("method") or "").upper() == val.upper()]
        elif key == "req.path.cont":
            rows = [r for r in rows if val in urlsplit(str(r.get("url") or "")).path]
    return rows


class Handler(BaseHTTPRequestHandler):
    state: UiState
    server_version = "reconflow-ui/2.0"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    # ------------------------------------------------------------------ helpers
    def _json(self, payload: Any, code: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _download(self, data: bytes, filename: str, content_type: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _html(self, text: str) -> None:
        body = text.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"JSON body không hợp lệ: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError("JSON body phải là object")
        return data

    def _handle_exception(self, exc: Exception) -> None:
        if isinstance(exc, ScopeError):
            self._json({"error": str(exc)}, 403)
        elif isinstance(exc, (ValueError, ConfigError)):
            self._json({"error": str(exc)}, 400)
        elif isinstance(exc, FileNotFoundError):
            self._json({"error": str(exc)}, 404)
        elif isinstance(exc, RuntimeError):
            self._json({"error": str(exc)}, 409)
        else:
            traceback.print_exc(file=sys.stderr)
            self._json({"error": f"{type(exc).__name__}: {exc}"}, 500)

    # --------------------------------------------------------------------- GET
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        try:
            if path == "/api/state":
                self._get_state()
            elif path == "/api/scope":
                self._get_scope()
            elif path == "/api/proxy/status":
                self._get_proxy_status()
            elif path == "/api/proxy/history":
                self._get_proxy_history(qs)
            elif path == "/api/recon/status":
                with self.state.lock:
                    self._json(dict(self.state.recon_state))
            elif path == "/api/recon/reports":
                self._get_recon_reports()
            elif path == "/api/recon/report":
                self._get_recon_report(qs)
            elif path == "/api/queue":
                self._json(load_queue_data(self.state.work_dir, self.state.ledger))
            elif path == "/api/packets":
                self._get_packets()
            elif path.startswith("/api/packets/"):
                self._get_packet_subroute(path)
            elif path == "/api/ledger":
                self._json(load_ledger_data(self.state.ledger))
            elif path == "/api/config":
                self._json(config_to_dict(self.state.config))
            elif path.startswith("/api/"):
                self._json({"error": "unknown route"}, 404)
            else:
                self._html(PAGE)
        except Exception as exc:
            self._handle_exception(exc)

    def _get_state(self) -> None:
        cfg = self.state.config
        proxy_up = self.state.proxy_up()
        gk_stats = self.state.query_gatekeeper_api("/_gatekeeper/status") if proxy_up else None
        ledger_info = load_ledger_data(self.state.ledger)
        queue_info = load_queue_data(self.state.work_dir, self.state.ledger)
        pkt_count = len(list(self.state.packets_dir.glob("*.json"))) if self.state.packets_dir.is_dir() else 0
        with self.state.lock:
            recon_snap = {
                "status": self.state.recon_state["status"],
                "report_jsonl": self.state.recon_state["report_jsonl"],
            }
        self._json(
            {
                "program": cfg.scope.program,
                "authorized": cfg.scope.authorized,
                "scope_hash": cfg.scope.fingerprint(),
                "include": [p.raw for p in cfg.scope.include],
                "exclude": [p.raw for p in cfg.scope.exclude],
                "proxy": self.state.proxy,
                "proxy_up": proxy_up,
                "managed_proxy_running": self.state.managed_proxy_running(),
                "proxy_stats": gk_stats or {},
                "exchange_count": self.state.exchange_count(),
                "tokens": self.state.tokens.public(),
                "exchanges": self.state.exchange_rows(),
                "instruments": detect_instruments(
                    proxy_up=proxy_up,
                    kestrel_bin=self.state.kestrel_bin,
                    oob_listener_url=self.state.oob_listener_url,
                ),
                "recon": recon_snap,
                "queue_total": queue_info["total"],
                "packet_count": pkt_count,
                "ledger_worked": ledger_info.get("worked", 0),
                "current_packet": str(self.state.current_packet) if self.state.current_packet else "",
                "last_gate_ok": self.state.last_gate_ok,
            }
        )

    def _get_scope(self) -> None:
        cfg = self.state.config
        info = config_to_dict(cfg)
        sync_names = [
            ("kestrel", self.state.work_dir / "kestrel-scope.json"),
            ("caido", self.state.work_dir / "caido-scope.json"),
            ("burp", self.state.work_dir / "burp-scope.json"),
            ("gatekeeper", self.state.work_dir / "gatekeeper-scope.json"),
        ]
        info["include_detail"] = [{"raw": p.raw, "kind": p.kind, "value": p.value} for p in cfg.scope.include]
        info["exclude_detail"] = [{"raw": p.raw, "kind": p.kind, "value": p.value} for p in cfg.scope.exclude]
        info["synced_files"] = [
            {
                "name": name,
                "path": str(path),
                "exists": path.is_file(),
                "size": path.stat().st_size if path.is_file() else 0,
            }
            for name, path in sync_names
        ]
        self._json(info)

    def _get_proxy_status(self) -> None:
        up = self.state.proxy_up()
        stats = self.state.query_gatekeeper_api("/_gatekeeper/status") if up else None
        self._json(
            {
                "proxy": self.state.proxy,
                "proxy_up": up,
                "managed": self.state.managed_proxy_running(),
                "stats": stats or {},
                "exchange_count": self.state.exchange_count(),
            }
        )

    def _get_proxy_history(self, qs: dict[str, list[str]]) -> None:
        q = qs.get("q", [""])[0]
        try:
            page = max(1, int(qs.get("page", ["1"])[0]))
            limit = max(1, min(200, int(qs.get("limit", ["20"])[0])))
        except ValueError as exc:
            raise ValueError("page và limit phải là số nguyên dương") from exc
        offset = (page - 1) * limit
        up = self.state.proxy_up()
        if up:
            remote = self.state.query_gatekeeper_api(
                f"/_gatekeeper/history?q={quote(q)}&limit={limit}&offset={offset}&redact=1"
            )
            if remote is not None:
                self._json(
                    {
                        "proxy_up": True,
                        "source": "gatekeeper",
                        "page": page,
                        "limit": limit,
                        "total": remote.get("count", 0),
                        "forwarded_count": remote.get("forwarded_count", 0),
                        "blocked_count": remote.get("blocked_count", 0),
                        "items": remote.get("items", []),
                    }
                )
                return

        rows = load_jsonl(self.state.exchanges) if self.state.exchanges.is_file() else []
        filtered = _filter_exchanges_offline(rows, q)
        total = len(filtered)
        sliced = [redact_exchange_row(r) for r in reversed(filtered)][offset : offset + limit]
        self._json(
            {
                "proxy_up": up,
                "source": "offline_log",
                "page": page,
                "limit": limit,
                "total": total,
                "forwarded_count": None,
                "blocked_count": None,
                "items": sliced,
            }
        )

    def _get_recon_reports(self) -> None:
        out_dir = self.state.recon_out_dir()
        reports = sorted((str(p) for p in out_dir.glob("report-*.jsonl")), reverse=True) if out_dir.is_dir() else []
        ranking_path = self.state.work_dir / "priority-ranking.json"
        ranking: list[dict[str, Any]] = []
        if ranking_path.is_file():
            try:
                raw = json.loads(ranking_path.read_text(encoding="utf-8"))
                if isinstance(raw, list):
                    ranking = [{**r, "reasons": ranking_reasons(r)} for r in raw if isinstance(r, dict)]
            except (json.JSONDecodeError, OSError):
                ranking = []
        self._json({"reports": reports, "ranking": ranking})

    def _get_recon_report(self, qs: dict[str, list[str]]) -> None:
        raw_path = qs.get("path", [""])[0]
        if not raw_path:
            raise ValueError("thiếu tham số path")
        target = Path(raw_path).resolve()
        out_dir = self.state.recon_out_dir().resolve()
        if out_dir not in target.parents or not target.is_file():
            raise FileNotFoundError("không tìm thấy report trong thư mục recon-out")
        rows = load_jsonl(target)
        safe_rows = [
            {k: (redact_for_llm(str(v)) if isinstance(v, str) else v) for k, v in row.items()}
            for row in rows
        ]
        self._json({"path": str(target), "count": len(safe_rows), "rows": safe_rows})

    def _get_packets(self) -> None:
        packets: list[dict[str, Any]] = []
        if self.state.packets_dir.is_dir():
            for path in sorted(self.state.packets_dir.glob("*.json"), reverse=True):
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                except (json.JSONDecodeError, OSError):
                    continue
                packets.append(
                    {
                        "id": str(data.get("id") or path.stem),
                        "file": path.name,
                        "title": str(data.get("title") or ""),
                        "verdict": str(data.get("verdict") or ""),
                        "created_at": str(data.get("created_at") or ""),
                        "packet_sha256": str(data.get("packet_sha256") or ""),
                        "requests_count": len(((data.get("evidence") or {}).get("requests") or [])),
                    }
                )
        self._json({"packets": packets})

    def _get_packet_subroute(self, path: str) -> None:
        tail = path[len("/api/packets/") :]
        parts = [p for p in tail.split("/") if p]
        if not parts:
            raise FileNotFoundError("thiếu packet id")
        pkt_id = parts[0]
        action = parts[1] if len(parts) > 1 else ""
        pkt_path = self.state._resolve_packet_path(pkt_id)
        if pkt_path is None:
            raise FileNotFoundError(f"không tìm thấy packet {pkt_id!r}")
        raw_text = pkt_path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
        if action == "download":
            self._download(raw_text.encode("utf-8"), pkt_path.name, "application/json; charset=utf-8")
            return
        if action == "markdown":
            self._json({"id": data.get("id", pkt_id), "markdown": packet_to_markdown(data)})
            return
        if action:
            self._json({"error": "unknown packet route"}, 404)
            return
        self._json(
            {
                "packet": data,
                "diffs": build_packet_diff(data, self.state.exchanges),
                "markdown": packet_to_markdown(data),
            }
        )

    # -------------------------------------------------------------------- POST
    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        try:
            body = self._body()
            if path == "/api/scope/check":
                self._scope_check(body)
            elif path == "/api/scope/sync":
                self._scope_sync()
            elif path == "/api/proxy/start":
                self._json(self.state.start_proxy())
            elif path == "/api/proxy/stop":
                self._json(self.state.stop_proxy())
            elif path == "/api/recon/run":
                stages = body.get("stages")
                if stages is not None and not isinstance(stages, list):
                    raise ValueError("stages phải là danh sách")
                self._json(self.state.start_recon(stages, bool(body.get("passive_only"))))
            elif path == "/api/recon/bridge":
                self._recon_bridge(body)
            elif path == "/api/login":
                self._login(body)
            elif path == "/api/accounts/add":
                self._accounts_add(body)
            elif path == "/api/accounts/remove":
                self._accounts_remove(body)
            elif path == "/api/vehicles":
                self._vehicles(body)
            elif path == "/api/probe":
                self._probe(body)
            elif path == "/api/packet":
                self._packet(body)
            elif path == "/api/gate/seal":
                self._gate_op("seal", body)
            elif path == "/api/gate/check":
                self._gate_op("check", body)
            elif path == "/api/gate/verify":
                self._gate_verify(body)
            elif path == "/api/tamper":
                self._tamper(body)
            elif path in ("/api/ledger", "/api/ledger/record"):
                self._ledger_record(body)
            elif path == "/api/ledger/reconcile":
                self._ledger_reconcile()
            elif path == "/api/config":
                self._save_config(body)
            else:
                self._json({"error": "unknown route"}, 404)
        except Exception as exc:
            self._handle_exception(exc)

    def _scope_check(self, body: dict[str, Any]) -> None:
        host = str(body.get("host") or "").strip()
        if not host:
            raise ValueError("thiếu host để kiểm tra")
        allowed = self.state.config.scope.allows_host(host)
        code = 0 if allowed else 3
        verb = "ALLOWED" if allowed else "DENIED"
        note = "" if self.state.config.scope.authorized else "\n(lưu ý: program.authorized = false nên traffic mạng vẫn bị khoá)"
        self._json({"host": host, "allowed": allowed, "exit_code": code, "output": f"{verb}: {host}{note}"})

    def _scope_sync(self) -> None:
        written = sync_scope(self.state.config, self.state.work_dir)
        files = [
            {
                "name": name,
                "path": str(path),
                "exists": path.is_file(),
                "size": path.stat().st_size if path.is_file() else 0,
            }
            for name, path in written.items()
        ]
        self._json(
            {
                "ok": True,
                "warning": "Không sửa tay file đã sinh — mọi thay đổi phải sửa từ scope.toml rồi chạy lại scope-sync.",
                "files": files,
            }
        )

    def _recon_bridge(self, body: dict[str, Any]) -> None:
        report_raw = str(body.get("report") or "").strip()
        if not report_raw:
            raise ValueError("thiếu đường dẫn report-*.jsonl")
        report_path = Path(report_raw).expanduser()
        if not report_path.is_file():
            raise FileNotFoundError(f"không thấy report: {report_path}")
        res = recon_to_kestrel(
            report_path,
            exchange_log=self.state.exchanges if self.state.exchanges.is_file() else None,
            out_dir=self.state.work_dir,
            target=str(body.get("target") or "").strip(),
            kestrel_bin=self.state.kestrel_bin,
        )
        res["ranked"] = [{**r, "reasons": ranking_reasons(r)} for r in res["ranked"]]
        self._json(res)

    def _login(self, body: dict[str, Any]) -> None:
        slot = str(body.get("slot") or "").strip()
        if not slot or not re.match(r"^[A-Za-z0-9_-]{1,32}$", slot):
            raise ValueError("tên slot tài khoản không hợp lệ")
        base = self.state.target_base
        email = str(body.get("email") or "").strip()
        password = str(body.get("password") or "")
        result = self.state.fetch(
            f"{base}/identity/api/auth/login", method="POST", body={"email": email, "password": password}
        )
        if result["status"] != 200:
            self._json({"error": f"login HTTP {result['status']}: {result['excerpt'][:140]}"}, 401)
            return
        try:
            token = json.loads(result["body"])["token"]
        except (json.JSONDecodeError, KeyError):
            self._json({"error": "login body had no token"}, 502)
            return
        who = self.state.fetch(f"{base}/identity/api/v2/user/dashboard", token=token)
        try:
            user = json.loads(who["body"]) if who["status"] == 200 else {}
        except json.JSONDecodeError:
            user = {}
        self.state.tokens.set(slot, email, token, user)
        self._json({"ok": True, "user": user, "token_hint": f"{token[:6]}…{token[-6:]}"})

    def _accounts_add(self, body: dict[str, Any]) -> None:
        slot = str(body.get("slot") or "").strip()
        if not slot or not re.match(r"^[A-Za-z0-9_-]{1,32}$", slot):
            raise ValueError("tên slot không hợp lệ (chỉ gồm chữ, số, _, -)")
        token = str(body.get("token") or "").strip()
        if not token:
            raise ValueError("thiếu token/cookie cho slot")
        email = str(body.get("email") or slot).strip()
        self.state.tokens.set(slot, email, token, {"id": slot})
        self._json({"ok": True, "slot": slot, "tokens": self.state.tokens.public()})

    def _accounts_remove(self, body: dict[str, Any]) -> None:
        slot = str(body.get("slot") or "").strip()
        self.state.tokens.remove(slot)
        self._json({"ok": True, "tokens": self.state.tokens.public()})

    def _vehicles(self, body: dict[str, Any]) -> None:
        entry = self.state.tokens.get(str(body.get("slot") or ""))
        if entry is None:
            self._json({"error": "chưa đăng nhập"}, 401)
            return
        result = self.state.fetch(
            f"{self.state.target_base}/identity/api/v2/vehicle/vehicles", token=entry["token"]
        )
        vehicles: list[dict[str, str]] = []
        try:
            data = json.loads(result["body"])
            for item in data if isinstance(data, list) else []:
                uuid_value = str(item.get("uuid") or item.get("carId") or "")
                if uuid_value:
                    vehicles.append({"uuid": uuid_value, "vin": str(item.get("vin") or "")})
        except json.JSONDecodeError:
            pass
        self._json({"vehicles": vehicles, "status": result["status"], "exchange_id": result["exchange_id"]})

    def _probe(self, body: dict[str, Any]) -> None:
        self.state.config.scope.check_authorised()
        method = str(body.get("method") or "GET").strip().upper()
        if method not in VALID_METHODS:
            raise ValueError(f"method không hợp lệ ({method}): chỉ hỗ trợ {VALID_METHODS}")

        raw_pairs = body.get("pairs")
        if raw_pairs is None or raw_pairs == []:
            pairs = [{"owner": "owner", "attacker": "attacker"}]
        elif isinstance(raw_pairs, list):
            pairs = []
            for item in raw_pairs:
                if not isinstance(item, dict):
                    raise ValueError("mỗi cặp phải là object {owner, attacker}")
                pairs.append(
                    {"owner": str(item.get("owner") or ""), "attacker": str(item.get("attacker") or "")}
                )
        else:
            raise ValueError("pairs phải là danh sách")

        resolved_pairs: list[tuple[str, str, dict[str, str], dict[str, str]]] = []
        for p in pairs:
            o_tok = self.state.tokens.get(p["owner"])
            a_tok = self.state.tokens.get(p["attacker"])
            if not o_tok or not a_tok:
                raise ValueError(f"thiếu tài khoản đã đăng nhập cho cặp {p['owner']} -> {p['attacker']}")
            resolved_pairs.append((p["owner"], p["attacker"], o_tok, a_tok))

        extra_headers = parse_extra_headers(body.get("headers"))
        req_body_raw = body.get("body")
        req_body_str = (
            json.dumps(req_body_raw)
            if isinstance(req_body_raw, (dict, list))
            else (None if req_body_raw is None else str(req_body_raw))
        )

        template = str(body.get("template") or DEFAULT_TEMPLATE).strip() or DEFAULT_TEMPLATE
        if not template.startswith("http"):
            template = self.state.target_base + (
                template if template.startswith("/") else "/" + template
            )
        mode = str(body.get("match") or "auto")
        if mode not in ("auto", "strict", "json", "digits"):
            raise ValueError(f"chế độ so khớp không hợp lệ: {mode}")

        url, control_url = build_urls(
            template, str(body.get("victim") or ""), str(body.get("control") or "shape")
        )

        pair_results: list[dict[str, Any]] = []
        for owner_slot, attacker_slot, owner_tok, attacker_tok in resolved_pairs:
            rows: dict[str, Any] = {
                "owner": self.state.fetch(
                    url, method=method, token=owner_tok["token"], raw_body=req_body_str, extra_headers=extra_headers
                ),
                "a1": self.state.fetch(
                    url, method=method, token=attacker_tok["token"], raw_body=req_body_str, extra_headers=extra_headers
                ),
                "a2": self.state.fetch(
                    url, method=method, token=attacker_tok["token"], raw_body=req_body_str, extra_headers=extra_headers
                ),
            }
            if control_url:
                rows["control"] = self.state.fetch(
                    control_url,
                    method=method,
                    token=attacker_tok["token"],
                    raw_body=req_body_str,
                    extra_headers=extra_headers,
                )
            pair_verdict = verdict_for(rows, mode)
            pair_results.append(
                {
                    "owner_slot": owner_slot,
                    "attacker_slot": attacker_slot,
                    "rows": rows,
                    "verdict_obj": pair_verdict,
                }
            )

        agg = evaluate_pairs(pair_results, kestrel_available=(self.state.kestrel_bin is not None))
        primary_rows = pair_results[0]["rows"]
        self.state.last_probe = {
            "victim": str(body.get("victim") or ""),
            "method": method,
            "template": template,
            "url": url,
            "control_url": control_url or "",
            "match": mode,
            "rows": primary_rows,
            "pair_results": pair_results,
            "verdict": agg["verdict"],
            "at": utcnow(),
        }
        self._json({"rows": primary_rows, **agg})

    def _packet(self, body: dict[str, Any]) -> None:
        probe = self.state.last_probe
        if not probe:
            raise ValueError("chưa chạy tam giác")
        rows = probe["rows"]
        method = str(probe.get("method") or "GET")
        evidence = []
        arms = [("owner", "owner"), ("attacker", "a1"), ("attacker-replay", "a2")]
        if "control" in rows:
            arms.append(("control", "control"))
        for role, key in arms:
            row = rows[key]
            recorded = self.state.exchange_body(row["exchange_id"])
            evidence.append(
                {
                    "role": role,
                    "method": method,
                    "url": probe["control_url"] if key == "control" else probe["url"],
                    "status": row["status"],
                    "http_exchange_id": row["exchange_id"],
                    "response_excerpt": recorded[:200].strip(),
                    "response_sha256": hashlib.sha256(recorded.encode("utf-8")).hexdigest(),
                }
            )
        host = normalize_host(urlsplit(probe["url"]).hostname or "")
        title = str(body.get("title") or "").strip() or f"BOLA: cross-user {method} access"
        packet = {
            "kind": "kestrel.finding/1",
            "id": f"ui-{uuidlib.uuid4().hex[:8]}",
            "title": title,
            "created_at": utcnow(),
            "verdict": probe["verdict"],
            "asset": {"target": self.state.target_base, "component": urlsplit(probe["url"]).path},
            "scope": {
                "program": self.state.config.scope.program,
                "in_scope_hosts": [host],
                "authorized_by": "reconflow ui",
                "asserted_at": utcnow(),
            },
            "claims": [
                {"claim": "attacker reads/modifies another user's object", "observed": rows["a1"]["excerpt"][:90]},
                {
                    "claim": "body matches owner's response",
                    "observed": f"replay comparison, match mode={probe.get('match', 'auto')}",
                },
            ],
            "evidence": {
                "requests": evidence,
                "runtime": [
                    {"command": f"{method} {probe['url']}", "observed": f"HTTP {rows['a1']['status']} (run 1)"},
                    {"command": f"{method} {probe['url']}", "observed": f"HTTP {rows['a2']['status']} (run 2)"},
                ],
            },
            "controls": (
                [
                    {
                        "name": "same-shape random id",
                        "expected": "not 200",
                        "observed": f"HTTP {rows['control']['status']}",
                    }
                ]
                if "control" in rows
                else []
            ),
            "reproduction": {
                "runs": 2,
                "stability": "2/2" if rows["a1"]["excerpt"] == rows["a2"]["excerpt"] else "1/2",
                "command": f"curl -X {method} -x {self.state.proxy} -H 'Authorization: Bearer $ATTACKER' {probe['url']}",
                "steps": ["login as attacker", f"{method} the victim object"],
            },
            "impact": {
                "data": "object accessible across accounts",
                "who": "any authenticated user",
                "cwe": "CWE-639",
                "cvss": "5.3",
            },
            "kill_criteria": ["attacker arm denied", "control arm returns identical 200"],
        }
        path = self.state.packets_dir / f"{packet['id']}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(packet, indent=2) + "\n", encoding="utf-8")
        self.state.current_packet = path
        self.state.gate_log = []
        seal_ok, _ = self.state.run_gate(["packet", "seal", str(path)])
        check_ok, _ = self.state.run_gate(["packet", "check", str(path)])
        vp = self.state.run_verify_packet_cli(path)
        self.state.gate_log.append(
            {
                "argv": vp["cmd"],
                "output": "\n".join(x for x in (vp["stdout"], vp["stderr"]) if x),
                "code": str(vp["exit_code"]),
            }
        )
        all_pass = bool(seal_ok and check_ok and vp["ok"])
        self.state.last_gate_ok = all_pass
        self._json(
            {
                "packet": str(path),
                "packet_id": packet["id"],
                "log": self.state.gate_log,
                "all_pass": all_pass,
            }
        )

    def _gate_op(self, op: str, body: dict[str, Any]) -> None:
        path = self.state._resolve_packet_path(str(body.get("packet_id") or "") or None)
        if path is None:
            raise ValueError("chưa có packet để kiểm tra")
        if not self.state.kestrel_bin:
            self._json(
                {
                    "cmd": f"kestrel packet {op} {path.name}",
                    "exit_code": 1,
                    "ok": False,
                    "stdout": "",
                    "stderr": "INCONCLUSIVE: thiếu --kestrel-bin",
                }
            )
            return
        res = self.state.run_cmd_detail([self.state.kestrel_bin, "packet", op, str(path)])
        if op == "check":
            self.state.last_gate_ok = bool(res["ok"])
        self._json(res)

    def _gate_verify(self, body: dict[str, Any]) -> None:
        path = self.state._resolve_packet_path(str(body.get("packet_id") or "") or None)
        if path is None:
            raise ValueError("chưa có packet để verify")
        if not self.state.exchanges.is_file():
            self._json(
                {
                    "cmd": f"reconflow verify-packet --packet {path.name}",
                    "exit_code": 1,
                    "ok": False,
                    "stdout": "",
                    "stderr": "INCONCLUSIVE: thiếu exchange log",
                }
            )
            return
        res = self.state.run_verify_packet_cli(path)
        self._json(res)

    def _tamper(self, body: dict[str, Any]) -> None:
        path = self.state._resolve_packet_path(str(body.get("packet_id") or "") or None)
        if path is None:
            raise ValueError("chưa có packet")
        data = json.loads(path.read_text(encoding="utf-8"))
        reqs = (data.get("evidence") or {}).get("requests") or []
        if not reqs:
            raise ValueError("packet không có evidence.requests")
        target = reqs[1] if len(reqs) > 1 else reqs[0]
        excerpt = str(target.get("response_excerpt") or "")
        flipped = excerpt
        for ch_index, char in enumerate(excerpt):
            if char.isdigit():
                flipped = excerpt[:ch_index] + ("9" if char != "9" else "1") + excerpt[ch_index + 1 :]
                break
        if flipped == excerpt:
            flipped = ("X" if not excerpt.startswith("X") else "Y") + excerpt[1:]
        target["response_excerpt"] = flipped

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tmp:
            tmp.write(json.dumps(data, indent=2))
            tmp_path = Path(tmp.name)
        try:
            vp = self.state.run_verify_packet_cli(tmp_path)
            chk = (
                self.state.run_cmd_detail([self.state.kestrel_bin, "packet", "check", str(tmp_path)])
                if self.state.kestrel_bin
                else {"exit_code": None, "stdout": "", "stderr": "", "ok": False}
            )
        finally:
            tmp_path.unlink(missing_ok=True)

        ok = bool(vp["ok"] and (chk["ok"] if self.state.kestrel_bin else True))
        self._json(
            {
                "pass": ok,
                "output": vp["stderr"] or vp["stdout"],
                "verify_exit_code": vp["exit_code"],
                "verify_stderr": vp["stderr"],
                "check_exit_code": chk["exit_code"],
                "check_stdout": chk["stdout"],
                "check_stderr": chk["stderr"],
                "before": excerpt[:80],
                "after": flipped[:80],
            }
        )

    def _ledger_record(self, body: dict[str, Any]) -> None:
        if self.state.ledger is None:
            raise ValueError("thiếu --ledger khi khởi động UI")
        if not self.state.kestrel_bin:
            raise ValueError("thiếu --kestrel-bin: không thể ghi ledger qua cổng (INCONCLUSIVE)")
        surface = str(body.get("surface") or "").strip()
        if not surface:
            raise ValueError("thiếu surface để ghi ledger")
        status = str(body.get("status") or "").strip().upper()
        reason = str(body.get("reason") or "").strip()
        ok, err = validate_ledger_record(status, reason)
        if not ok:
            raise ValueError(err)
        evidence = str(body.get("evidence") or "").strip()
        platform = str(body.get("platform") or "").strip()
        cmd = [
            self.state.kestrel_bin,
            "ledger",
            "add",
            "--file",
            str(self.state.ledger),
            "--target",
            self.state.target_base,
            "--program",
            self.state.config.scope.program,
            "--surface",
            surface,
            "--status",
            status,
            "--reason",
            reason,
        ]
        if evidence:
            cmd.extend(["--evidence", evidence])
        if platform:
            cmd.extend(["--platform", platform])
        res = self.state.run_cmd_detail(cmd)
        output = "\n".join(x for x in (res["stdout"], res["stderr"]) if x)
        self._json({**res, "output": output, "code": str(res["exit_code"])})

    def _ledger_reconcile(self) -> None:
        if self.state.ledger is None:
            raise ValueError("thiếu --ledger khi khởi động UI")
        if not self.state.kestrel_bin:
            raise ValueError("thiếu --kestrel-bin: không thể chạy ledger reconcile")
        res = self.state.run_cmd_detail(
            [
                self.state.kestrel_bin,
                "ledger",
                "reconcile",
                "--file",
                str(self.state.ledger),
                "--packets-dir",
                str(self.state.packets_dir),
            ]
        )
        output = "\n".join(x for x in (res["stdout"], res["stderr"]) if x)
        self._json({**res, "output": output, "code": str(res["exit_code"])})

    def _save_config(self, body: dict[str, Any]) -> None:
        if not self.state.config.source_path:
            raise ConfigError("không có đường dẫn scope.toml để ghi")
        new_cfg = validate_and_write_scope_toml(self.state.config.source_path, body)
        self.state.config = new_cfg
        if self.state._gk_server is not None:
            self.state._gk_server.config = new_cfg
            self.state._gk_server.scope = new_cfg.scope
        self._json({"ok": True, **config_to_dict(new_cfg)})


def serve_ui(
    config: Config,
    *,
    target_base: str,
    proxy: str,
    exchanges: Path,
    packets_dir: Path,
    ledger: Path | None = None,
    kestrel_bin: str | None = None,
    host: str = "127.0.0.1",
    port: int = 8090,
    work_dir: Path | None = None,
) -> ThreadingHTTPServer:
    if host not in LOOPBACK_HOSTS:
        raise ValueError(f"reconflow ui chỉ được phép bind loopback (127.0.0.1), từ chối {host!r}")
    state = UiState(
        config,
        proxy=proxy,
        exchanges=exchanges,
        packets_dir=packets_dir,
        ledger=ledger,
        kestrel_bin=kestrel_bin,
        work_dir=work_dir,
    )
    state.target_base = target_base.rstrip("/")
    handler = type("BoundHandler", (Handler,), {"state": state})
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    return server
