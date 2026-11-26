"""Comprehensive unit and live-server E2E tests for the full kestrel-hunt web UI."""
from __future__ import annotations

import json
import socket
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from reconflow.core import ConfigError, load_config
from reconflow.ui import serve_ui
from reconflow.ui_ops import (
    detect_instruments,
    evaluate_pairs,
    parse_extra_headers,
    ranking_reasons,
    redact_exchange_row,
    redact_headers_dict,
    validate_and_write_scope_toml,
    validate_ledger_record,
)

HERE = Path(__file__).resolve().parent
KESTREL_BIN = HERE.parent.parent / "kestrel-skills" / "bin" / "kestrel"


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _write_scope(path: Path, *, authorized: bool = True) -> None:
    path.write_text(
        f"""[program]
name = "e2e-test"
platform = "local"
authorized = {"true" if authorized else "false"}
authorized_by = "unit-test"

[scope]
include = ["127.0.0.1"]
exclude = ["blocked.example"]
allow_private = true
enforce_ips = false

[identity]
user_agent = "e2e-agent/1.0"
headers = ["X-Researcher: e2e"]

[rate_limit]
requests_per_second = 50.0

[run]
workers = 2
timeout = 5.0
requests_per_second = 50.0
max_body_bytes = 65536
db = "state.db"
out = "recon-out"
verify_tls = false

[external]
enabled = false

[chain]
enabled = false
""",
        encoding="utf-8",
    )


class _DummyTargetHandler(BaseHTTPRequestHandler):
    seen_headers: list[dict[str, str]] = []
    seen_bodies: list[bytes] = []

    def log_message(self, *args) -> None:
        return

    def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        type(self).seen_headers.append({k.lower(): v for k, v in self.headers.items()})
        if self.path == "/":
            self._send(200, b"<html><title>Dummy App</title><body>ok</body></html>", "text/html")
            return
        if self.path.startswith("/api/items/42"):
            self._send(200, b'{"id":42,"secret":"alice-private-data"}')
            return
        self._send(404, b'{"error":"not found"}')

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        type(self).seen_headers.append({k.lower(): v for k, v in self.headers.items()})
        type(self).seen_bodies.append(raw)
        if self.path == "/api/items/42/update":
            self._send(200, b'{"updated":42,"owner":"alice","ok":true}')
            return
        self._send(404, b'{"error":"no such item"}')


class UiOpsUnitTests(unittest.TestCase):
    def test_validate_and_write_scope_toml_blocks_auto_authorize(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scope.toml"
            _write_scope(path, authorized=False)
            with self.assertRaises(ConfigError):
                validate_and_write_scope_toml(path, {"program": {"authorized": True, "name": "x"}})
            cfg = validate_and_write_scope_toml(
                path,
                {
                    "program": {"name": "updated-prog"},
                    "rate_limit": {"requests_per_second": 12.5},
                    "identity": {"user_agent": "ua/2", "headers": ["X-Id: 1"]},
                },
            )
            self.assertFalse(cfg.scope.authorized)
            self.assertEqual(cfg.scope.program, "updated-prog")
            self.assertEqual(cfg.rate_limit.requests_per_second, 12.5)

    def test_validate_and_write_scope_toml_rejects_bad_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scope.toml"
            _write_scope(path, authorized=False)
            with self.assertRaises(ConfigError):
                validate_and_write_scope_toml(path, {"rate_limit": {"requests_per_second": 5000}})
            with self.assertRaises(ConfigError):
                validate_and_write_scope_toml(path, {"scope": {"include": []}})

    def test_extra_headers_parsing_and_crlf_rejection(self) -> None:
        parsed = parse_extra_headers("X-A: 1\nX-B: two:three")
        self.assertEqual(parsed, {"X-A": "1", "X-B": "two:three"})
        with self.assertRaises(ValueError):
            parse_extra_headers("BadHeaderWithoutColon")
        with self.assertRaises(ValueError):
            parse_extra_headers({"X-Bad": "val\r\nInjected: 1"})

    def test_header_and_exchange_redaction(self) -> None:
        red = redact_headers_dict(
            {
                "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.abcdef123456.sig12345678",
                "Cookie": "session=secret",
                "X-Safe": "hello",
            }
        )
        self.assertEqual(red["Authorization"], "[REDACTED]")
        self.assertEqual(red["Cookie"], "[REDACTED]")
        self.assertEqual(red["X-Safe"], "hello")
        row = redact_exchange_row(
            {
                "id": "ex-1",
                "request_headers": {"Authorization": "Bearer secret123456"},
                "response_headers": {"Set-Cookie": "sid=abc"},
                "response_body": '{"jwt":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijkl"}',
            }
        )
        self.assertEqual(row["request_headers"]["Authorization"], "[REDACTED]")
        self.assertEqual(row["response_headers"]["Set-Cookie"], "[REDACTED]")
        self.assertIn("[REDACTED_JWT]", row["response_body"])

    def test_ranking_reasons_and_ledger_validation(self) -> None:
        reasons = ranking_reasons(
            {"url": "http://127.0.0.1/api/v2/user?id=1", "method": "POST", "status": 403, "has_auth_diff": True}
        )
        joined = " ".join(reasons)
        self.assertIn("+25", joined)
        self.assertIn("+15", joined)
        self.assertIn("+35", joined)
        ok, err = validate_ledger_record("PROVEN", "")
        self.assertFalse(ok)
        self.assertIn("lý do", err)
        ok2, _ = validate_ledger_record("CLEAN", "verified 403 across accounts")
        self.assertTrue(ok2)

    def test_evaluate_pairs_and_instruments_fail_closed(self) -> None:
        inst = detect_instruments(proxy_up=False, kestrel_bin=None)
        self.assertFalse(inst["proxy"]["ok"])
        self.assertFalse(inst["kestrel"]["ok"])
        self.assertFalse(inst["oob_listener"]["ok"])

        good_v = {
            "verdict": "CONFIRMED",
            "checks": [{"name": "every arm carries an exchange id", "ok": True, "detail": "log-backed"}],
        }
        res_no_kestrel = evaluate_pairs([{"verdict_obj": good_v}], kestrel_available=False)
        self.assertEqual(res_no_kestrel["verdict"], "INCONCLUSIVE")

        res_multi = evaluate_pairs(
            [{"verdict_obj": good_v}, {"verdict_obj": good_v}], kestrel_available=True
        )
        self.assertEqual(res_multi["verdict"], "CONFIRMED")

    def test_serve_ui_refuses_non_loopback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "scope.toml"
            _write_scope(p, authorized=False)
            cfg = load_config(p)
            with self.assertRaises(ValueError):
                serve_ui(
                    cfg,
                    target_base="http://127.0.0.1:1",
                    proxy="http://127.0.0.1:1",
                    exchanges=Path(tmp) / "ex.jsonl",
                    packets_dir=Path(tmp) / "pkts",
                    host="0.0.0.0",
                )


class FullWorkflowE2ETests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.scope_path = self.root / "scope.toml"
        _write_scope(self.scope_path, authorized=True)

        self.target_srv = ThreadingHTTPServer(("127.0.0.1", 0), _DummyTargetHandler)
        self.target_port = self.target_srv.server_address[1]
        threading.Thread(target=self.target_srv.serve_forever, daemon=True).start()
        self.addCleanup(self._stop_target)

        self.proxy_port = _free_port()
        self.ui_port = _free_port()
        self.exchanges = self.root / "exchanges.jsonl"
        self.packets_dir = self.root / "packets"
        self.ledger_path = self.root / "coverage.json"

        cfg = load_config(self.scope_path)
        self.ui_srv = serve_ui(
            cfg,
            target_base=f"http://127.0.0.1:{self.target_port}",
            proxy=f"http://127.0.0.1:{self.proxy_port}",
            exchanges=self.exchanges,
            packets_dir=self.packets_dir,
            ledger=self.ledger_path,
            kestrel_bin=str(KESTREL_BIN) if KESTREL_BIN.is_file() else None,
            port=self.ui_port,
            work_dir=self.root,
        )
        threading.Thread(target=self.ui_srv.serve_forever, daemon=True).start()
        self.addCleanup(self._stop_ui)

    def _stop_target(self) -> None:
        self.target_srv.shutdown()
        self.target_srv.server_close()

    def _stop_ui(self) -> None:
        try:
            self.post("/api/proxy/stop", {})
        except Exception:
            pass
        self.ui_srv.shutdown()
        self.ui_srv.server_close()

    def get(self, path: str) -> tuple[int, str]:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{self.ui_port}{path}", timeout=5) as r:
                return r.status, r.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8")

    def post(self, path: str, payload: dict) -> tuple[int, dict]:
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.ui_port}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_end_to_end_full_lifecycle(self) -> None:
        # 1. Dead proxy blocks recon & probe
        st, state_raw = self.get("/api/state")
        self.assertEqual(st, 200)
        self.assertFalse(json.loads(state_raw)["proxy_up"])

        code, err_recon = self.post("/api/recon/run", {"stages": ["passive"]})
        self.assertEqual(code, 403)
        self.assertIn("proxy unreachable", err_recon["error"])

        # Missing account -> 400
        code, err_acc = self.post("/api/probe", {"victim": "42"})
        self.assertEqual(code, 400)
        self.assertIn("error", err_acc)

        # 2. Scope check & scope-sync
        code, sc_ok = self.post("/api/scope/check", {"host": "127.0.0.1"})
        self.assertEqual(code, 200)
        self.assertTrue(sc_ok["allowed"])
        self.assertEqual(sc_ok["exit_code"], 0)

        code, sc_bad = self.post("/api/scope/check", {"host": "blocked.example"})
        self.assertEqual(code, 200)
        self.assertFalse(sc_bad["allowed"])
        self.assertEqual(sc_bad["exit_code"], 3)

        code, sync_res = self.post("/api/scope/sync", {})
        self.assertEqual(code, 200)
        self.assertEqual(len(sync_res["files"]), 4)
        for item in sync_res["files"]:
            self.assertTrue(Path(item["path"]).is_file())

        # 3. Start managed gatekeeper proxy
        code, px_start = self.post("/api/proxy/start", {})
        self.assertEqual(code, 200)
        self.assertTrue(px_start["ok"])

        # 4. Run Recon through gatekeeper -> bridge -> queue
        code, _ = self.post("/api/recon/run", {"stages": ["passive", "resolve", "probe", "persist"]})
        self.assertEqual(code, 200)
        recon_done = {}
        for _ in range(40):
            _, s = self.get("/api/recon/status")
            recon_done = json.loads(s)
            if recon_done["status"] in ("done", "error"):
                break
            time.sleep(0.1)
        self.assertEqual(recon_done["status"], "done", recon_done)
        self.assertTrue(Path(recon_done["report_jsonl"]).is_file())

        code, br = self.post("/api/recon/bridge", {"report": recon_done["report_jsonl"]})
        self.assertEqual(code, 200)
        self.assertGreaterEqual(br["count"], 1)

        _, q_raw = self.get("/api/queue")
        q_data = json.loads(q_raw)
        self.assertGreaterEqual(q_data["total"], 1)

        # 5. Multi-pair POST Triangle with body + extra headers
        secret_tok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.secretSignature999"
        for slot in ("owner", "attacker", "attacker_2"):
            c, r = self.post("/api/accounts/add", {"slot": slot, "email": f"{slot}@local", "token": secret_tok})
            self.assertEqual(c, 200)
            self.assertNotIn(secret_tok, json.dumps(r))

        code, probe_res = self.post(
            "/api/probe",
            {
                "method": "POST",
                "template": "/api/items/{ID}/update",
                "victim": "42",
                "control": "int",
                "match": "auto",
                "body": '{"delta":1}',
                "headers": "X-Custom-Header: triangle-e2e",
                "pairs": [
                    {"owner": "owner", "attacker": "attacker"},
                    {"owner": "owner", "attacker": "attacker_2"},
                ],
            },
        )
        self.assertEqual(code, 200, probe_res)
        self.assertEqual(probe_res["verdict"], "CONFIRMED")
        self.assertEqual(len(probe_res["pair_results"]), 2)
        self.assertEqual(_DummyTargetHandler.seen_headers[-1].get("x-custom-header"), "triangle-e2e")

        # Proxy history redaction & pagination check
        _, hist_raw = self.get("/api/proxy/history?q=req.method.eq:POST&page=1&limit=2")
        hist = json.loads(hist_raw)
        self.assertTrue(hist["proxy_up"])
        self.assertEqual(len(hist["items"]), 2)
        req_hdrs = {k.lower(): v for k, v in hist["items"][0]["request_headers"].items()}
        self.assertEqual(req_hdrs.get("authorization"), "[REDACTED]")

        # 6. Seal packet -> Gate check -> verify-packet -> Tamper turns RED
        code, pkt_res = self.post("/api/packet", {"title": "POST BOLA E2E"})
        self.assertEqual(code, 200)
        self.assertTrue(pkt_res["all_pass"], pkt_res)
        pkt_id = pkt_res["packet_id"]

        code, chk_res = self.post("/api/gate/check", {"packet_id": pkt_id})
        self.assertEqual(code, 200)
        self.assertEqual(chk_res["exit_code"], 0)

        code, ver_res = self.post("/api/gate/verify", {"packet_id": pkt_id})
        self.assertEqual(code, 200)
        self.assertEqual(ver_res["exit_code"], 0)

        code, tamp_res = self.post("/api/tamper", {"packet_id": pkt_id})
        self.assertEqual(code, 200)
        self.assertFalse(tamp_res["pass"])
        self.assertNotEqual(tamp_res["verify_exit_code"], 0)
        if KESTREL_BIN.is_file():
            self.assertNotEqual(tamp_res["check_exit_code"], 0)

        # 7. Packet diff, download, redacted Markdown export
        st, pkt_detail_raw = self.get(f"/api/packets/{pkt_id}")
        self.assertEqual(st, 200)
        pkt_detail = json.loads(pkt_detail_raw)
        self.assertTrue(all(d["excerpt_match"] and d["sha256_match"] for d in pkt_detail["diffs"]))
        self.assertNotIn(secret_tok, pkt_detail["markdown"])

        st, dl_raw = self.get(f"/api/packets/{pkt_id}/download")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(dl_raw)["id"], pkt_id)

        # 8. Ledger blocks empty reason -> accepts valid reason -> reconcile agrees
        code, led_bad = self.post(
            "/api/ledger/record",
            {"surface": pkt_id, "status": "PROVEN", "reason": "   ", "evidence": pkt_res["packet"]},
        )
        self.assertEqual(code, 400)
        self.assertIn("lý do", led_bad["error"])

        code, led_ok = self.post(
            "/api/ledger/record",
            {
                "surface": pkt_id,
                "status": "PROVEN",
                "reason": "Human confirmed POST BOLA across 2 attacker accounts, control returned 404",
                "evidence": pkt_res["packet"],
            },
        )
        self.assertEqual(code, 200, led_ok)
        self.assertEqual(led_ok["exit_code"], 0)

        code, rec_res = self.post("/api/ledger/reconcile", {})
        self.assertEqual(code, 200)
        self.assertEqual(rec_res["exit_code"], 0)
        self.assertIn("agree", rec_res["stdout"])

        # 9. Config screen read/write preserves authorized and validates
        st, cfg_raw = self.get("/api/config")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(cfg_raw)["program"]["name"], "e2e-test")
        code, cfg_save = self.post("/api/config", {"rate_limit": {"requests_per_second": 25.0}})
        self.assertEqual(code, 200)
        self.assertEqual(cfg_save["rate_limit"]["requests_per_second"], 25.0)

        # Unknown route & bad JSON return structured JSON error
        code, unk = self.post("/api/does-not-exist", {})
        self.assertEqual(code, 404)
        self.assertIn("error", unk)

    def test_unauthorized_scope_locks_network_actions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sc = root / "scope.toml"
            _write_scope(sc, authorized=False)
            cfg = load_config(sc)
            port = _free_port()
            srv = serve_ui(
                cfg,
                target_base=f"http://127.0.0.1:{self.target_port}",
                proxy=f"http://127.0.0.1:{_free_port()}",
                exchanges=root / "ex.jsonl",
                packets_dir=root / "pkts",
                port=port,
                work_dir=root,
            )
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                def post_u(p: str, data: dict) -> tuple[int, dict]:
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}{p}",
                        data=json.dumps(data).encode(),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    try:
                        with urllib.request.urlopen(req, timeout=5) as r:
                            return r.status, json.loads(r.read())
                    except urllib.error.HTTPError as e:
                        return e.code, json.loads(e.read())

                # Proxy start & recon blocked with 403
                c1, r1 = post_u("/api/proxy/start", {})
                self.assertEqual(c1, 403)
                self.assertIn("error", r1)

                c2, r2 = post_u("/api/recon/run", {"stages": ["passive"]})
                self.assertEqual(c2, 403)
                self.assertIn("error", r2)

                # Config cannot auto-enable authorized
                c3, r3 = post_u("/api/config", {"program": {"authorized": True, "name": "x"}})
                self.assertEqual(c3, 400)
                self.assertIn("authorized", r3["error"])

                # Scope check still works for host verification
                c4, r4 = post_u("/api/scope/check", {"host": "127.0.0.1"})
                self.assertEqual(c4, 200)
                self.assertTrue(r4["allowed"])
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
