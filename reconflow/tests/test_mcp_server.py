"""Tests for Kestrel + Hive JSON-RPC 2.0 MCP Server (stdio framing + tools + mock hive)."""
from __future__ import annotations

import hashlib
import io
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from reconflow.mcp_server import KestrelMCPServer, serve_stdio


class _MockHiveHandler(BaseHTTPRequestHandler):
    tasks: list[dict] = []
    routines: list[dict] = []
    approvals: list[dict] = [{"id": "appr-1", "tool": "shell", "status": "pending"}]

    def log_message(self, format: str, *args: object) -> None:  # pragma: no cover
        return

    def _send_json(self, code: int, data: object) -> None:
        raw = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/api/overview":
            self._send_json(200, {"counts": {"done": 2, "queued": len(self.tasks)}, "tokens_today": 1200, "daily_budget": 2000000})
        elif self.path.startswith("/api/tasks/"):
            tid = self.path.split("/")[-1]
            self._send_json(200, {"id": tid, "status": "done", "score": 9.5, "runs": [], "scores": []})
        elif self.path.startswith("/api/tasks"):
            self._send_json(200, self.tasks)
        elif self.path == "/api/approvals":
            self._send_json(200, self.approvals)
        elif self.path == "/api/routines":
            self._send_json(200, self.routines)
        else:
            self._send_json(404, {"detail": "not found"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        if self.path == "/api/tasks":
            tid = f"task-{len(self.tasks) + 1}"
            self.tasks.append({"id": tid, "prompt": body.get("prompt"), "bot_id": body.get("bot"), "status": "queued"})
            self._send_json(200, {"task": tid, "status": "queued"})
        elif self.path == "/api/approvals/appr-1":
            self.approvals[0]["status"] = "approved" if body.get("ok") else "denied"
            self._send_json(200, self.approvals[0])
        elif self.path == "/api/routines":
            rid = f"rt-{len(self.routines) + 1}"
            row = {"id": rid, "name": body.get("name"), "cron": body.get("cron"), "prompt": body.get("prompt"), "enabled": 1}
            self.routines.append(row)
            self._send_json(200, row)
        else:
            self._send_json(404, {"detail": "not found"})


class MCPServerTest(unittest.TestCase):
    def setUp(self):
        _MockHiveHandler.tasks = []
        _MockHiveHandler.routines = []
        _MockHiveHandler.approvals = [{"id": "appr-1", "tool": "shell", "status": "pending"}]
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _MockHiveHandler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "targets").mkdir()
        self.server = KestrelMCPServer(self.root, hive_url=f"http://127.0.0.1:{self.port}")

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp.cleanup()

    def test_initialize_and_tools_list(self):
        resp = self.server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}})
        self.assertEqual(resp["result"]["serverInfo"]["name"], "kestrel-mcp")
        listed = self.server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        names = {t["name"] for t in listed["result"]["tools"]}
        self.assertGreaterEqual(len(names), 20)
        self.assertTrue({"list_sessions", "import_scope_csv", "approve_scope", "morning_report",
                         "verify_finding", "hive_status", "hive_run_prompt", "hive_decide_approval",
                         "hive_manage_routine", "canary_check", "auth_run", "oob_probe",
                         "verify_candidate", "scoped_tool_plan", "hunt_plan", "report_sarif",
                         "import_recon", "intercept_history"}.issubset(names))

    def test_verify_candidate_and_unknown_confirmer(self):
        arms = {
            "owner": {"status": 200, "body": "same-marker"},
            "attacker": {"status": 200, "body": "same-marker"},
            "control": {"status": 401, "body": "denied"},
        }
        out, is_err = self.server.call_tool("verify_candidate", {"confirmer": "authz_matrix", "arms": arms})
        self.assertFalse(is_err, out)
        self.assertEqual(json.loads(out)["verdict"], "PASS")
        out, is_err = self.server.call_tool("verify_candidate", {"confirmer": "no_such_confirmer", "arms": arms})
        self.assertTrue(is_err)
        self.assertIn("confirmer error", out)

    def test_csv_import_approve_verify_and_morning_report_flow(self):
        csv_text = "identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission\napi.shop.test,URL,No DoS,true,true\n"
        out, is_err = self.server.call_tool("import_scope_csv", {"session": "shop", "csv_text": csv_text})
        self.assertFalse(is_err, out)
        imported = json.loads(out)
        self.assertFalse(imported["authorized"])

        # Approve explicitly
        out, is_err = self.server.call_tool("approve_scope", {"session": "shop", "authorized_by": "https://h1/shop"})
        self.assertFalse(is_err, out)
        approved = json.loads(out)
        self.assertTrue(approved["authorized"])

        # Write a verified finding packet + exchange log
        sdir = self.root / "targets" / "shop"
        body = '{"order_id":99,"phone":"555-0199"}'
        sha = hashlib.sha256(body.encode()).hexdigest()
        (sdir / "exchanges.jsonl").write_text(
            json.dumps({"id": "ex-99", "host": "api.shop.test", "status": 200, "response_body": body, "response_sha256": sha}) + "\n",
            encoding="utf-8",
        )
        (sdir / "packets" / "bola-order.json").write_text(json.dumps({
            "kind": "kestrel.finding/1",
            "id": "bola-order",
            "title": "BOLA order read",
            "verdict": "CONFIRMED",
            "asset": {"component": "/api/orders/{id}"},
            "impact": {"data": "customer phone", "who": "any user"},
            "evidence": {"requests": [{"role": "attacker", "http_exchange_id": "ex-99", "response_excerpt": "555-0199", "response_sha256": sha}]},
        }), encoding="utf-8")

        v_out, v_err = self.server.call_tool("verify_finding", {"session": "shop", "packet": "bola-order.json"})
        self.assertFalse(v_err, v_out)
        self.assertTrue(json.loads(v_out)["overall_pass"])

        r_out, r_err = self.server.call_tool("morning_report", {"session": "shop", "format": "json", "include_hive": True})
        self.assertFalse(r_err, r_out)
        digest = json.loads(r_out)
        self.assertEqual(digest["overview"]["confirmed_total"], 1)
        self.assertTrue(digest["hive"]["reachable"])

    def test_hive_async_dispatch_approval_and_routine(self):
        out, err = self.server.call_tool("hive_run_prompt", {"prompt": "run nightly recon", "bot": "hunter"})
        self.assertFalse(err, out)
        tid = json.loads(out)["response"]["task"]
        self.assertEqual(tid, "task-1")

        det, err = self.server.call_tool("hive_task_detail", {"task_id": tid})
        self.assertFalse(err, det)
        self.assertEqual(json.loads(det)["score"], 9.5)

        appr, err = self.server.call_tool("hive_decide_approval", {"approval_id": "appr-1", "approve": True, "note": "ok"})
        self.assertFalse(err, appr)
        self.assertEqual(json.loads(appr)["status"], "approved")

        rt, err = self.server.call_tool("hive_manage_routine", {
            "action": "add", "name": "nightly", "cron": "0 2 * * *", "prompt": "reconflow run"
        })
        self.assertFalse(err, rt)
        self.assertEqual(json.loads(rt)["name"], "nightly")

    def test_path_traversal_session_rejected(self):
        out, is_err = self.server.call_tool("morning_report", {"session": "../../etc"})
        self.assertTrue(is_err)
        self.assertIn("invalid session name", out)

    def test_stdio_jsonl_and_framed_transports(self):
        # 1) Newline-delimited JSON-RPC
        req_jsonl = (
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n"
            + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_sessions", "arguments": {}}}) + "\n"
        ).encode("utf-8")
        out_buf = io.BytesIO()
        rc = serve_stdio(self.root, hive_url=f"http://127.0.0.1:{self.port}", stdin=io.BytesIO(req_jsonl), stdout=out_buf)
        self.assertEqual(rc, 0)
        lines = [json.loads(line) for line in out_buf.getvalue().decode("utf-8").splitlines() if line.strip()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["id"], 1)
        self.assertEqual(lines[1]["id"], 2)

        # 2) Content-Length framed transport
        payload = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "ping", "params": {}}).encode("utf-8")
        framed_in = f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii") + payload
        framed_out = io.BytesIO()
        rc2 = serve_stdio(self.root, hive_url=f"http://127.0.0.1:{self.port}", stdin=io.BytesIO(framed_in), stdout=framed_out)
        self.assertEqual(rc2, 0)
        raw_out = framed_out.getvalue()
        self.assertTrue(raw_out.startswith(b"Content-Length:"))
        self.assertIn(b'"id": 7', raw_out)


if __name__ == "__main__":
    unittest.main()
