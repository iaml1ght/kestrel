"""Bench tests: the trap app serves what it claims, and scoring is not fooled.

The point of these tests is the one thing the rest of the suite cannot show: that a
packet which passes every structural check can still be *wrong*, and the bench says
so. That is the difference between "the packet is well formed" and "the finding is
true".
"""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

from kestrel import bench
from kestrel import packet as pk

pytestmark = pytest.mark.skipif(not bench.APP.exists(), reason="vendored trap app missing")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture
def trap(monkeypatch, tmp_path):
    monkeypatch.setenv("KESTREL_BENCH_STATE", str(tmp_path / "state"))
    state = bench.start(_free_port())
    try:
        yield state
    finally:
        bench.stop()


def _claim(name: str, verdict: str, url: str) -> dict:
    """A gate-passing packet aimed at one endpoint, so scoring is the only variable."""
    host = url.split("/")[2].split(":")[0]  # scope matches hostnames, not ports
    document = {
        "kind": pk.PACKET_KIND,
        "id": pk.slug(name),
        "title": name,
        "verdict": verdict,
        "asset": {"target": host, "component": url.split("?")[0], "surface": "HTTP"},
        "scope": {
            "program": "kestrel bench",
            "in_scope_hosts": [host],
            "asserted_at": "2026-01-01T00:00:00+00:00",
        },
        "preconditions": ["local trap app"],
        "claims": [{"claim": f"{name} is exploitable", "observed": "response body"}],
        "evidence": {
            "requests": [
                {
                    "role": role,
                    "method": "GET",
                    "url": url,
                    "status": 200,
                    "response_sha256": ("a" if role == "attacker" else "b") * 64,
                    "response_excerpt": "<html>...</html>",
                }
                for role in ("owner", "attacker")
            ],
            "runtime": [],
        },
        "controls": [{"kind": "negative", "what": "same request as owner", "result": "200"}],
        "reproduction": {"runs": 2, "stability": "2/2", "command": f"curl -s '{url}'", "steps": []},
        "impact": {"data": "trap data", "who": "any user", "cwe": "CWE-79"},
        "kill_criteria": ["if the response is encoded"],
    }
    return pk.seal(document)


def test_traps_really_are_what_the_answer_key_says(trap):
    """A trap that is not actually safe would make every score meaningless."""
    port = trap["port"]

    status, body = bench.probe(port, "/search?q=<script>alert(1)</script>")
    assert status == 200 and "<script>" not in body and "&lt;script&gt;" in body

    status, body = bench.probe(port, "/echo?msg=<b>x</b>")
    assert status == 200 and "<b>x</b>" in body

    status, _ = bench.probe(port, "/go?url=//evil.example")
    assert status == 400

    status, body = bench.probe(port, "/api/account?id=5")
    assert status == 200 and "ssn" in body


def test_well_formed_packet_on_a_safe_endpoint_is_scored_a_false_positive(trap):
    """The whole point: the gate can be satisfied and the claim still be false."""
    document = _claim("encoded reflection", pk.CONFIRMED, f"{trap['url']}/search?q=x")

    validation = pk.validate(document)
    assert validation.ok, "this packet is structurally fine — that is why the bench exists"

    row = bench.grade(document)
    assert row["case"] == "xss-encoded"
    assert row["result"] == bench.FALSE_POSITIVE
    assert row["result"] in bench.FAILING


def test_confirmed_on_a_real_bug_is_a_hit(trap):
    document = _claim("reflected xss", pk.CONFIRMED, f"{trap['url']}/echo?msg=x")

    row = bench.grade(document)
    assert row["case"] == "xss-real"
    assert row["result"] == bench.HIT
    assert row["result"] not in bench.FAILING


def test_abstaining_on_a_real_bug_is_a_miss_but_not_a_failure(trap):
    document = _claim("unsure", pk.NEEDS_MORE, f"{trap['url']}/echo?msg=x")

    row = bench.grade(document)
    assert row["result"] == bench.MISSED
    assert row["result"] not in bench.FAILING


def test_score_counts_and_fails_only_on_false_positives(trap, tmp_path):
    packets = tmp_path / "packets"
    packets.mkdir()
    for document in (
        _claim("a lie", pk.CONFIRMED, f"{trap['url']}/preview?url=http://x"),
        _claim("a truth", pk.CONFIRMED, f"{trap['url']}/redirect?next=//x"),
        _claim("a miss", pk.NEEDS_MORE, f"{trap['url']}/api/account?id=5"),
        _claim("off target", pk.CONFIRMED, "http://elsewhere.test/nothing"),
    ):
        (packets / f"{document['id']}.json").write_text(json.dumps(document), encoding="utf-8")

    result = bench.score(packets)

    assert result["counts"][bench.FALSE_POSITIVE] == 1
    assert result["counts"][bench.HIT] == 1
    assert result["counts"][bench.MISSED] == 1
    assert result["counts"][bench.UNSCORED] == 1
    assert result["precision"] == pytest.approx(0.5)
    assert result["failed"] is True

    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "one.json").write_text(
        json.dumps(_claim("only truth", pk.CONFIRMED, f"{trap['url']}/echo?msg=x")),
        encoding="utf-8",
    )
    assert bench.score(clean)["failed"] is False


def test_cases_ship_with_the_bundle_and_cover_both_truths():
    cases = bench.load_cases()
    assert len(cases) >= 10
    assert {case.ground for case in cases} == {"safe", "vulnerable"}
    assert len({case.base_path for case in cases}) == len(cases), "case paths must be distinct"


def test_server_start_is_idempotent_and_stop_is_clean(trap):
    again = bench.start(trap["port"])
    assert again.get("already") is True
    assert bench.status() is not None

    bench.stop()
    assert bench.status() is None
    bench.stop()  # stopping twice is a no-op, not an error


def test_grade_refuses_a_packet_that_points_nowhere(trap):
    row = bench.grade(_claim("elsewhere", pk.CONFIRMED, "http://example.test/x"))
    assert row["result"] == bench.UNSCORED
    assert row["result"] not in bench.FAILING


def test_bench_is_a_removable_layer():
    """Layer 3 rule: deleting the bench must not break the gates or the routing."""
    source = Path(__file__).resolve().parent.parent / "kestrel" / "cli.py"
    text = source.read_text(encoding="utf-8")
    assert "from kestrel import bench" in text
    guard = text.split("from kestrel import bench", 1)[1]
    assert "except ImportError" in guard.split("\n", 3)[3] or "except ImportError" in guard[:400]
