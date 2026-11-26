"""UI verdict logic + a live smoke test of the control surface.

verdict_for() is the only place the UI decides anything, so it gets the same
fail-closed treatment as the CLI gates: a missing arm or a loose control is
INCONCLUSIVE, never PASS.
"""
from __future__ import annotations

import json
import socket
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from reconflow.core import load_config
from reconflow.ui import build_urls, control_tight, normalize_body, serve_ui, shape_random, verdict_for

HERE = Path(__file__).resolve().parent
LAB = HERE.parent.parent / "lab" / "scope.toml"


def arm(status: int, body: str = "x", exchange_id: str = "ex-1") -> dict:
    return {"status": status, "excerpt": body, "body": body, "exchange_id": exchange_id, "len": len(body)}


def all_rows(**over: object) -> dict:
    rows = {
        "owner": arm(200, "secret"),
        "a1": arm(200, "secret"),
        "a2": arm(200, "secret"),
        "control": arm(404, "nope"),
    }
    rows.update(over)  # type: ignore[arg-type]
    return rows


class VerdictTests(unittest.TestCase):
    def test_exact_triangle_confirms(self) -> None:
        result = verdict_for(all_rows())
        self.assertEqual(result["verdict"], "CONFIRMED")
        self.assertTrue(all(c["ok"] for c in result["checks"]))

    def test_control_200_with_other_body_still_confirms_but_says_so(self) -> None:
        result = verdict_for(all_rows(control=arm(200, "nope")))
        self.assertEqual(result["verdict"], "CONFIRMED")
        tight = [c for c in result["checks"] if c["name"] == "control is tight (no blanket 200)"][0]
        self.assertIn("body khác", tight["detail"])

    def test_control_200_identical_body_is_inconclusive(self) -> None:
        result = verdict_for(all_rows(control=arm(200, "secret")))
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertIn("control is tight (no blanket 200)", result["why"])

    def test_attacker_forbidden_is_inconclusive(self) -> None:
        result = verdict_for(all_rows(a1=arm(403, "denied"), a2=arm(403, "denied")))
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertIn("attacker arm is authorised", result["why"])

    def test_owner_arm_must_work_before_claiming_a_bug(self) -> None:
        result = verdict_for(all_rows(owner=arm(500, "boom")))
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertIn("owner arm reaches the resource", result["why"])

    def test_unstable_replay_is_inconclusive(self) -> None:
        result = verdict_for(all_rows(a2=arm(200, "different")))
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertIn("attacker replay is stable", result["why"])

    def test_body_differs_from_owner_is_inconclusive(self) -> None:
        result = verdict_for(all_rows(a1=arm(200, "other"), a2=arm(200, "other")))
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertIn("attacker body equals owner body", result["why"])

    def test_missing_exchange_id_blocks_the_packet(self) -> None:
        result = verdict_for(all_rows(control=arm(404, "nope", exchange_id="")))
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertIn("every arm carries an exchange id", result["why"])

    def test_blanket_200_verdict_uses_normalised_bodies(self) -> None:
        result = verdict_for(all_rows(a1=arm(200, '{"m":1}'), a2=arm(200, '{"m":1}'),
                                      owner=arm(200, '{"m":1}'), control=arm(200, '{"m":1}')))
        self.assertEqual(result["verdict"], "INCONCLUSIVE")

    def test_no_control_configured(self) -> None:
        rows = all_rows()
        rows.pop("control")
        result = verdict_for(rows)
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertIn("a control was configured", result["why"])

    def test_missing_arm(self) -> None:
        rows = all_rows()
        rows.pop("a2")
        result = verdict_for(rows)
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertIn("all requests returned", result["why"])


class NormalisationTests(unittest.TestCase):
    """Volatile values must not fake INCONCLUSIVE, and must not fake CONFIRMED."""

    def test_volatile_keys_are_dropped(self) -> None:
        left = '{"id":1,"created_at":"2026-01-01T00:00:00Z","name":"a"}'
        right = '{"name":"a","id":1,"created_at":"2027-09-09T11:22:33Z"}'
        self.assertEqual(normalize_body(left), normalize_body(right))

    def test_real_difference_survives(self) -> None:
        self.assertNotEqual(normalize_body('{"id":1}'), normalize_body('{"id":2}'))

    def test_strict_mode_touches_nothing(self) -> None:
        text = '{"a":"2026-01-01T00:00:00Z"}'
        self.assertEqual(normalize_body(text, "strict"), text)

    def test_non_json_falls_back_to_digits(self) -> None:
        self.assertEqual(normalize_body("at 2026-01-01T01:02:03Z ok"), "at <ts> ok")

    def test_digits_mode_masks_ids(self) -> None:
        self.assertEqual(
            normalize_body("76f4032d-dfe4-4366-a1cd-f98cc5191112", "digits"), "<uuid>"
        )


class ControlTightnessTests(unittest.TestCase):
    def test_non_200_control_is_tight(self) -> None:
        self.assertTrue(control_tight({"status": 404, "body": "x"}, {"status": 200, "body": "a"}, "auto")[0])

    def test_blanket_200_is_loose(self) -> None:
        tight, detail = control_tight({"status": 200, "body": '{"m":1}'}, {"status": 200, "body": '{"m":1}'}, "auto")
        self.assertFalse(tight)
        self.assertIn("như nhau", detail)

    def test_empty_200_body_is_loose(self) -> None:
        self.assertFalse(control_tight({"status": 200, "body": "  "}, {"status": 200, "body": "a"}, "auto")[0])

    def test_200_with_different_body_is_flagged_but_tight(self) -> None:
        tight, detail = control_tight({"status": 200, "body": '{"e":"nf"}'}, {"status": 200, "body": '{"d":1}'}, "auto")
        self.assertTrue(tight)
        self.assertIn("khác", detail)


class UrlBuildingTests(unittest.TestCase):
    """Any endpoint works as long as the id slot is marked; the control keeps its shape."""

    def test_shape_control_keeps_classes(self) -> None:
        original = "D9GJ5FbRo7CV6hEqBMrbGM"
        control = shape_random(original)
        self.assertEqual(len(control), len(original))
        self.assertNotEqual(control, original)
        for a, b in zip(original, control):
            self.assertEqual(a.isdigit(), b.isdigit())
            self.assertEqual(a.isupper(), b.isupper())
        self.assertEqual(shape_random("7/ab-c")[1], "/")
        self.assertEqual(shape_random("7/ab-c")[4], "-")

    def test_uuid_control_matches_shape(self) -> None:
        url, control = build_urls("/v/{ID}/loc", "abc", "uuid")
        self.assertEqual(url, "/v/abc/loc")
        self.assertNotEqual(control, url)
        self.assertEqual(len(control.split("/")[2]), 36)  # type: ignore[union-attr]

    def test_int_control_matches_shape(self) -> None:
        _, control = build_urls("/o/{ID}", "42", "int")
        self.assertTrue(control.split("/")[-1].isdigit())  # type: ignore[union-attr]

    def test_no_control(self) -> None:
        self.assertIsNone(build_urls("/o/{ID}", "42", "none")[1])

    def test_template_without_slot_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            build_urls("/o/1", "42", "uuid")

    def test_empty_id_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            build_urls("/o/{ID}", "  ", "uuid")

    def test_unknown_control_kind_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            build_urls("/o/{ID}", "42", "hex")


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@unittest.skipUnless(LAB.exists(), "lab/scope.toml missing")
class ServerSmokeTests(unittest.TestCase):
    """The UI must serve and report proxy-down as an instrument failure."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = Path(__file__).resolve().parent / "_ui_tmp"
        cls.tmp.mkdir(exist_ok=True)
        cls.exchanges = cls.tmp / "exchanges.jsonl"
        cls.exchanges.write_text(
            json.dumps({"id": "ex-seed", "method": "GET", "url": "http://127.0.0.1/x", "status": 200}) + "\n"
        )
        cls.config = load_config(LAB)
        cls.port = _free_port()
        cls.server = serve_ui(
            cls.config,
            target_base="http://127.0.0.1:8888",
            proxy="http://127.0.0.1:1",  # nothing listens here
            exchanges=cls.exchanges,
            packets_dir=cls.tmp / "packets",
            kestrel_bin=None,
            port=cls.port,
        )
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        for path in sorted(cls.tmp.rglob("*"), reverse=True):
            path.unlink() if path.is_file() else path.rmdir()
        cls.tmp.rmdir()

    def get(self, path: str) -> tuple[int, str]:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}", timeout=5) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode()

    def post(self, path: str, payload: dict) -> tuple[int, dict]:
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def test_page_renders_the_triangle(self) -> None:
        status, body = self.get("/")
        self.assertEqual(status, 200)
        for marker in ("owner", "attacker", "đối chứng", "chạy tam giác"):
            self.assertIn(marker, body)

    def test_state_reports_dead_proxy(self) -> None:
        status, body = self.get("/api/state")
        self.assertEqual(status, 200)
        state = json.loads(body)
        self.assertFalse(state["proxy_up"])
        self.assertEqual(state["program"], self.config.scope.program)
        self.assertEqual(state["exchange_count"], 1)

    def test_probe_without_tokens_is_a_client_error(self) -> None:
        status, body = self.post("/api/probe", {"victim": "abc"})
        self.assertEqual(status, 400)
        self.assertIn("error", body)

    def test_login_then_vehicles_still_needs_the_proxy(self) -> None:
        status, body = self.post("/api/login", {"slot": "owner", "email": "a@b.c", "password": "x"})
        self.assertEqual(status, 403)
        self.assertIn("proxy unreachable", body["error"])

    def test_unknown_route(self) -> None:
        status, _ = self.post("/api/nope", {})
        self.assertEqual(status, 404)

    def test_tamper_without_packet_is_rejected(self) -> None:
        status, body = self.post("/api/tamper", {})
        self.assertEqual(status, 400)
        self.assertIn("packet", body["error"])

    def test_packet_without_probe_is_rejected(self) -> None:
        status, body = self.post("/api/packet", {})
        self.assertEqual(status, 400)
        self.assertIn("tam giác", body["error"])


if __name__ == "__main__":
    unittest.main()
