"""Tests for the parts that must not silently degrade: gates, routing, install."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kestrel import install, ledger, packet, routes, scope

BUNDLE = Path(__file__).resolve().parent.parent
SKILLS = BUNDLE / "skills"


# ---------------------------------------------------------------------- scope
def test_scope_wildcard_covers_subdomains_but_not_lookalikes() -> None:
    allowed, _ = scope.host_in_scope("https://api.example.com/v1", ["*.example.com"])
    assert allowed
    allowed, _ = scope.host_in_scope("https://example.com", ["*.example.com"])
    assert allowed
    allowed, why = scope.host_in_scope("https://example.com.evil.net", ["*.example.com"])
    assert not allowed and "no in_scope" in why


def test_out_of_scope_wins_over_in_scope() -> None:
    allowed, why = scope.host_in_scope(
        "https://status.example.com", ["*.example.com"], ["status.example.com"]
    )
    assert not allowed and "out_of_scope" in why


def test_bare_host_is_exact_not_wildcard() -> None:
    allowed, _ = scope.host_in_scope("https://uat.unico.app/", ["uat.unico.app"])
    assert allowed
    for bad in ("uconf.uat.unico.app", "127.0.0.1", "http://2852039166/"):
        allowed, _ = scope.host_in_scope(bad, ["uat.unico.app"])
        assert not allowed, f"expected {bad} to be rejected"


def test_scope_file_roundtrip_and_assertion_timestamp(tmp_path: Path) -> None:
    sf = scope.ScopeFile(program="hackerone:example", in_scope=["api.example.com"])
    path = sf.save(tmp_path / "kestrel-scope.json")
    loaded = scope.ScopeFile.load(path)
    assertion = loaded.assert_target("api.example.com")
    assert assertion.allowed
    assert assertion.asserted_at  # a packet copied from this carries the timestamp
    assert loaded.program == "hackerone:example"


def test_scope_discovery_walks_up(tmp_path: Path) -> None:
    (tmp_path / "kestrel-scope.json").write_text('{"in_scope": ["a.test"]}', encoding="utf-8")
    nested = tmp_path / "a" / "b" / "c"
    nested.mkdir(parents=True)
    found = scope.ScopeFile.discover(nested)
    assert found is not None and found.in_scope == ["a.test"]


# --------------------------------------------------------------------- packet
def _confirmed_packet(**overrides: object) -> dict:
    data = {
        "kind": packet.PACKET_KIND,
        "id": "cross-tenant-invoice",
        "title": "Cross-tenant invoice read",
        "verdict": "CONFIRMED",
        "asset": {"target": "api.example.com", "component": "/v1/invoices/{id}", "surface": "REST"},
        "scope": {
            "program": "hackerone:example",
            "in_scope_hosts": ["api.example.com"],
            "asserted_at": "2026-01-01T00:00:00+00:00",
        },
        "preconditions": ["attacker holds a free account"],
        "claims": [{"claim": "A reads B's invoice", "observed": "body of invoice 9001"}],
        "evidence": {
            "requests": [
                {
                    "role": "owner",
                    "method": "GET",
                    "url": "https://api.example.com/v1/invoices/9001",
                    "status": 200,
                    "response_excerpt": '{"owner":"b@example.com","amount":4200}',
                },
                {
                    "role": "attacker",
                    "method": "GET",
                    "url": "https://api.example.com/v1/invoices/9001",
                    "status": 200,
                    "response_excerpt": '{"owner":"b@example.com","amount":4200}',
                },
            ],
            "runtime": [],
        },
        "controls": [{"kind": "negative", "what": "A's own id 4242", "result": "200 with A's data"}],
        "reproduction": {"runs": 2, "stability": "2/2", "command": "curl -s ...", "steps": []},
        "impact": {"data": "other tenant invoices", "who": "any authenticated user", "cwe": "CWE-639"},
        "kill_criteria": ["if invoices are public by design"],
    }
    data.update(overrides)
    return packet.seal(data)


def test_scaffold_is_honest_by_default() -> None:
    data = packet.scaffold("Something", target="api.example.com")
    result = packet.validate(data)
    assert result.ok
    assert result.verdict == packet.NEEDS_MORE


def test_fully_evidenced_packet_passes() -> None:
    result = packet.validate(_confirmed_packet())
    assert result.ok, [p.message for p in result.problems]


def test_confirmed_without_control_fails() -> None:
    data = _confirmed_packet(controls=[])
    result = packet.validate(data)
    assert not result.ok
    assert any(p.code == "NO_CONTROL" for p in result.problems)


def test_confirmed_with_one_run_fails() -> None:
    data = _confirmed_packet(reproduction={"runs": 1, "stability": "1/1", "command": "curl ..."})
    codes = {p.code for p in packet.validate(data).problems}
    assert {"NOT_REPRODUCED", "FLAKY"} & codes


def test_confirmed_with_attacker_arm_only_fails() -> None:
    data = _confirmed_packet()
    requests = data["evidence"]["requests"][1:]
    data["evidence"]["requests"] = requests
    codes = {p.code for p in packet.validate(data).problems}
    assert "NO_BASELINE_ARM" in codes


def test_confirmed_without_scope_assertion_fails() -> None:
    data = _confirmed_packet()
    data["scope"]["asserted_at"] = ""
    codes = {p.code for p in packet.validate(data).problems}
    assert "NO_SCOPE_ASSERTION" in codes


def test_out_of_scope_request_fails_even_when_evidence_is_perfect() -> None:
    data = _confirmed_packet()
    data["evidence"]["requests"][1]["url"] = "https://evil.net/v1/invoices/9001"
    packet.seal(data)
    result = packet.validate(data, scope_hosts=["api.example.com"])
    assert not result.ok
    assert any(p.code == "OUT_OF_SCOPE" for p in result.problems)


def test_refuted_needs_an_executed_probe() -> None:
    data = _confirmed_packet(verdict="REFUTED", refuted_reason="row filter present")
    data["evidence"] = {"requests": [], "runtime": []}
    packet.seal(data)
    codes = {p.code for p in packet.validate(data).problems}
    assert "REFUTED_NOTHING_RAN" in codes


def test_tampering_is_detected() -> None:
    data = _confirmed_packet()
    data["impact"]["data"] = "root"
    codes = {p.code for p in packet.validate(data).problems}
    assert "TAMPERED" in codes


def test_needs_more_without_gap_fails() -> None:
    data = packet.scaffold("x", target="a.test")
    data["gap"] = ""
    packet.seal(data)
    codes = {p.code for p in packet.validate(data).problems}
    assert "GAP" in codes


# --------------------------------------------------------------------- ledger
def test_ledger_rejects_a_verdict_without_content() -> None:
    with pytest.raises(ledger.LedgerError):
        ledger.Entry(surface="api", status="PROVEN")


def test_empty_ledger_is_not_a_clean_result() -> None:
    book = ledger.Ledger(target="api.example.com")
    assert not book.is_clean_result()
    assert "NOTHING WAS TESTED" in book.render()


def test_clean_result_requires_work() -> None:
    book = ledger.Ledger(target="t")
    book.add(ledger.Entry(surface="login", status="CLEAN", reason="no bypass in 9 variants"))
    assert book.is_clean_result()
    book.add(ledger.Entry(surface="api", status="PROVEN", reason="idor"))
    assert not book.is_clean_result()


def test_ledger_retest_replaces_instead_of_stacking() -> None:
    book = ledger.Ledger()
    book.add(ledger.Entry(surface="s", status="NOT_TESTED", reason="todo"))
    book.add(ledger.Entry(surface="s", status="CLEAN", reason="tested"))
    assert len(book.entries) == 1 and book.entries[0].status == "CLEAN"


def test_reconcile_flags_confirmed_packet_without_proven_row() -> None:
    book = ledger.Ledger(target="t")
    problems = ledger.reconcile(book, [{"id": "x", "verdict": "CONFIRMED"}])
    assert problems


# ---------------------------------------------------------------------- routes
def test_route_picks_the_right_class() -> None:
    skills = routes.load_skills(SKILLS)
    top = routes.route("cross tenant invoice idor", skills, limit=1)
    assert top and top[0].skill.name == "idor"


def test_short_trigger_does_not_fire_on_a_longer_word() -> None:
    skills = routes.load_skills(SKILLS)
    top = routes.route("electron preload ipc", skills, limit=1)
    assert top and top[0].skill.name == "electron-surface-map"


def test_every_skill_has_routable_metadata() -> None:
    skills = routes.load_skills(SKILLS)
    assert len(skills) >= 60
    for skill in skills:
        assert skill.description and len(skill.description) >= 40, skill.path
        assert skill.triggers, skill.path


def test_vulnerability_skills_carry_a_proof_gate() -> None:
    skills = routes.load_skills(SKILLS)
    missing = [
        s.path.name
        for s in skills
        if "vulnerabilities" in str(s.path) and "kestrel packet check" not in s.path.read_text()
    ]
    assert not missing, missing


# --------------------------------------------------------------------- install
def test_plan_covers_every_skill_for_a_skill_harness() -> None:
    plans = install.plan_install(["claude"], bundle_root=BUNDLE)
    copies = [a for a in plans[0].actions if a.kind == "copy"]
    expected = {p.parent for p in SKILLS.glob("**/SKILL.md")}
    assert len(copies) == len(expected)
    assert all(a.src.parent == SKILLS / a.src.parent.name for a in copies)


def test_rules_harness_gets_an_index_instead_of_copies(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    plans = install.plan_install(["cursor"], bundle_root=BUNDLE)
    actions = {a.kind for a in plans[0].actions}
    assert "rules" in actions and "copy" not in actions


def test_managed_block_is_idempotent_and_removable(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    agents = tmp_path / "AGENTS.md"
    agents.write_text("# user content\n", encoding="utf-8")
    block = install._agents_block(BUNDLE, install._BY_KEY["codex"])
    assert install._write_managed(agents, block) == "created"
    assert install._write_managed(agents, block) == "unchanged"
    text = agents.read_text(encoding="utf-8")
    assert "# user content" in text and "Kestrel security skills" in text
    install._strip_block(agents)
    assert "# user content" in agents.read_text(encoding="utf-8")
    assert "kestrel:begin" not in agents.read_text(encoding="utf-8")


def test_install_then_doctor_then_uninstall(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    plans = install.plan_install(["codex"], bundle_root=BUNDLE)
    install.execute(plans[0], bundle_root=BUNDLE, mode="copy")
    dest = tmp_path / ".agents" / "skills" / install.BUNDLE_NAME
    assert (dest / "idor" / "SKILL.md").is_file()

    report = install.doctor(BUNDLE)
    row = next(r for r in report["harnesses"] if r["harness"] == "codex")
    assert row["status"] == "ok"

    install.uninstall("codex")
    assert not dest.exists()


def test_state_file_records_hashes(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    plans = install.plan_install(["codex"], bundle_root=BUNDLE)
    install.execute(plans[0], bundle_root=BUNDLE, mode="copy")
    state = json.loads((tmp_path / install.STATE_REL).read_text())
    entry = state["targets"]["codex"]
    assert entry["files"] and entry["hashes"]


def test_entry_mode_installs_one_routing_skill(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    plans = install.plan_install(["agents"], bundle_root=BUNDLE, entry=True)
    kinds = [a.kind for a in plans[0].actions]
    assert kinds == ["entry"]
    install.execute(plans[0], bundle_root=BUNDLE)
    skill = tmp_path / ".agents" / "skills" / "kestrel" / "SKILL.md"
    assert skill.is_file()
    text = skill.read_text(encoding="utf-8")
    assert text.startswith("---\nname: kestrel\n")
    assert "kestrel route" in text and "packet check" in text
    # It must route, not enumerate: no per-skill names dumped into the eager prompt.
    assert "vulnerabilities/idor" not in text
    # No global AGENTS.md was created or touched in entry mode.
    assert not (tmp_path / "AGENTS.md").exists()


def test_slash_template_is_one_command_not_a_flood() -> None:
    from kestrel import slash

    text = slash.slash_text(BUNDLE)
    assert text.startswith("---\ndescription:")
    assert "kestrel route" in text and "packet check" in text and "ledger add" in text
    # The local skill hub deletes templates carrying its marker; this one must survive.
    assert "Skills Hub" not in text
    # It routes; it does not enumerate. One command, not 77.
    assert "vulnerabilities/idor" not in text


def test_link_promotes_one_skill_and_unlink_refuses_foreign_dirs(tmp_path: Path) -> None:
    from kestrel import link as linker

    skills = routes.load_skills(SKILLS)
    dest = tmp_path / "skills"
    skill = linker.resolve(skills, "idor")
    path = linker.link(skill, dest_dir=dest)
    assert path.is_symlink()
    assert (path / "SKILL.md").is_file()
    assert linker.linked(dest, SKILLS) == ["idor"]

    # a real directory that merely shares the name is not ours to delete
    foreign = tmp_path / "foreign"
    (foreign / "idor").mkdir(parents=True)
    with pytest.raises(linker.LinkError):
        linker.unlink("idor", dest_dir=foreign, bundle_skills=SKILLS)

    linker.unlink("idor", dest_dir=dest, bundle_skills=SKILLS)
    assert not path.exists()


def test_imported_tradecraft_skills_are_attributed_and_gated() -> None:
    imported = [
        p
        for p in SKILLS.glob("*/*/SKILL.md")
        if "generated_by: tools/import_cbh.py" in p.read_text(encoding="utf-8")
    ]
    assert len(imported) >= 40, "the Claude-BugHunter import should be present"
    for path in imported:
        text = path.read_text(encoding="utf-8")
        assert "license: CC-BY-4.0" in text, path
        assert "sources: claude-bughunter" in text, path
        assert "upstream: claude-bughunter/skills/" in text, path
        assert "modified:" in text, path
        assert "## Proof gate" in text, path
        assert "kestrel packet" in text, path


def test_tradecraft_twin_does_not_steal_the_class_keyword() -> None:
    skills = routes.load_skills(SKILLS)
    for query, expected in (
        ("idor cross tenant", "idor"),
        ("idor payloads bypass chain", "hunt-idor"),
        ("xss reflected stored", "xss"),
        ("xss payloads bypass", "hunt-xss"),
    ):
        top = routes.route(query, skills, limit=1)
        assert top and top[0].skill.name == expected, (query, top[0].skill.name if top else None)


def test_imported_skill_subresources_come_along() -> None:
    osint = SKILLS / "reconnaissance" / "offensive-osint"
    assert (osint / "SKILL.md").is_file()
    assert (osint / "scripts").is_dir(), "upstream scripts/ must be copied with the skill"


def test_no_duplicate_skill_names_across_sources() -> None:
    names = [p.parent.name for p in SKILLS.glob("*/*/SKILL.md")]
    assert len(names) == len(set(names))


def test_bundle_rebuilds_without_the_app_checkout() -> None:
    """The app repo is archived; the knowledge tree must live in this repo."""
    assert (BUNDLE / "vendor" / "strix-skills").is_dir()
    assert len(list((BUNDLE / "vendor" / "strix-skills").rglob("*.md"))) >= 80


# ------------------------------------------------------------------ ingest + mcp
def _har(tmp_path: Path, url: str = "https://api.example.com/v1/invoices/9001") -> Path:
    payload = {
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": url,
                        "headers": [
                            {"name": "Authorization", "value": "Bearer A"},
                            {"name": "Host", "value": "api.example.com"},
                        ],
                    },
                    "response": {
                        "status": 200,
                        "content": {"mimeType": "application/json", "text": '{"owner":"b@example.com"}'},
                    },
                }
            ]
        }
    }
    path = tmp_path / "cap.har"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_har_ingest_records_real_bytes_and_hashes(tmp_path: Path) -> None:
    from kestrel import ingest

    captures = ingest.har_captures(_har(tmp_path))
    assert len(captures) == 1
    assert captures[0].status == 200
    assert len(captures[0].response_sha256) == 64
    data = packet.scaffold("x", target="api.example.com")
    result = ingest.ingest(data, captures, role="attacker", in_scope=["api.example.com"])
    assert result.added == 1
    record = data["evidence"]["requests"][0]
    assert record["role"] == "attacker" and record["status"] == 200
    assert record["response_excerpt"].startswith("{")
    assert "captured_via" in record
    # header hygiene: Host is noise, Authorization is evidence
    assert "Host" not in record["request_headers"]
    assert "Authorization" in record["request_headers"]


def test_har_base64_content_is_decoded(tmp_path: Path) -> None:
    import base64

    body = '{"ok":true}'
    payload = {
        "log": {
            "entries": [
                {
                    "request": {"method": "GET", "url": "https://api.example.com/x", "headers": []},
                    "response": {
                        "status": 200,
                        "content": {
                            "mimeType": "application/json",
                            "encoding": "base64",
                            "text": base64.b64encode(body.encode()).decode(),
                        },
                    },
                }
            ]
        }
    }
    path = tmp_path / "b64.har"
    path.write_text(json.dumps(payload), encoding="utf-8")
    from kestrel import ingest

    captures = ingest.har_captures(path)
    assert captures[0].response_excerpt == body


def test_curl_parse_extracts_method_headers_and_body() -> None:
    from kestrel import ingest

    capture = ingest.parse_curl(
        "curl -s -X POST 'https://api.example.com/v1/x' -H 'authorization: Bearer B' "
        "-H 'content-type: application/json' -d '{\"a\":1}'",
        status=201,
        response='{"ok":true}',
    )
    assert capture.method == "POST"
    assert capture.status == 201
    assert capture.request_body == '{"a":1}'
    assert capture.request_headers["authorization"] == "Bearer B"


def test_ingest_refuses_out_of_scope_and_response_less_captures(tmp_path: Path) -> None:
    from kestrel import ingest

    data = packet.scaffold("x", target="api.example.com")
    out_of_scope = ingest.har_captures(_har(tmp_path, "https://evil.net/x"))
    result = ingest.ingest(data, out_of_scope, role="attacker", in_scope=["api.example.com"])
    assert result.added == 0 and "no in_scope pattern" in result.skipped[0]

    empty = ingest.Capture(method="GET", url="https://api.example.com/y", status=200)
    result = ingest.ingest(data, [empty], role="owner", in_scope=["api.example.com"])
    assert result.added == 0 and "no response captured" in result.skipped[0]


def test_ingest_does_not_turn_a_packet_into_a_finding(tmp_path: Path) -> None:
    """Captured requests are evidence, not proof: the gate still demands the rest."""
    from kestrel import ingest

    data = packet.scaffold("Cross-tenant read", target="api.example.com")
    ingest.ingest(data, ingest.har_captures(_har(tmp_path)), role="attacker", in_scope=["api.example.com"])
    data["verdict"] = "CONFIRMED"
    packet.seal(data)
    codes = {p.code for p in packet.validate(data).problems}
    assert {"NO_CONTROL", "NO_BASELINE_ARM", "NOT_REPRODUCED", "NO_SCOPE_ASSERTION"} <= codes


def test_mcp_writes_pi_config_once_and_backs_up(tmp_path: Path, monkeypatch) -> None:
    from kestrel import mcp

    agent = tmp_path / "agent"
    agent.mkdir()
    (agent / "settings.json").write_text("{}", encoding="utf-8")
    monkeypatch.setenv("PI_AGENT_DIR", str(agent))

    changes = mcp.configure(["pi"], ["burp"])
    assert changes[0].action == "created"
    written = json.loads((agent / "mcp.json").read_text())
    entry = written["mcpServers"]["burp"]
    assert entry["command"] == "java" and "9876" in " ".join(entry["args"])

    again = mcp.configure(["pi"], ["burp"])
    assert again[0].action == "unchanged"

    changes = mcp.configure(["pi"], ["playwright"])
    assert changes[0].action == "updated"
    assert list(agent.glob("mcp.json.bak-*")), "an edit must leave a backup"


def test_mcp_codex_toml_block_is_appended_not_duplicated(tmp_path: Path, monkeypatch) -> None:
    from kestrel import mcp

    home = tmp_path / "home"
    (home / ".codex").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    codex = mcp.HarnessConfig("codex", "Codex", "~/.codex/config.toml", "toml")
    change = mcp.write_toml(codex, {"burp": mcp.SERVERS["burp"]}, dry_run=False)[0]
    assert change.action == "appended"
    text = (home / ".codex" / "config.toml").read_text()
    assert text.count("[mcp_servers.burp]") == 1
    again = mcp.write_toml(codex, {"burp": mcp.SERVERS["burp"]}, dry_run=False)[0]
    assert again.action == "unchanged"


def test_lean_install_keeps_the_gates_and_refuses_optional_layers(tmp_path: Path) -> None:
    """The promise behind "it's just a skill": layers 3 can be deleted, gates still run."""
    import os
    import shutil
    import subprocess
    import sys

    lean = tmp_path / "lean"
    shutil.copytree(
        BUNDLE,
        lean,
        ignore=shutil.ignore_patterns(".venv", ".git", "__pycache__", ".pytest_cache", ".ruff_cache"),
    )
    for module in ("mcp", "ingest", "install", "link", "slash"):
        (lean / "kestrel" / f"{module}.py").unlink()

    env = {**os.environ, "PYTHONPATH": str(lean)}

    def run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603
            [sys.executable, str(lean / "bin" / "kestrel"), *args],
            capture_output=True,
            text=True,
            env=env,
            cwd=tmp_path,
            timeout=120,
        )

    routed = run("route", "cross tenant idor")
    assert routed.returncode == 0 and "idor" in routed.stdout

    created = run("packet", "new", "--title", "x", "--target", "a.test")
    assert created.returncode == 0
    checked = run("packet", "check", str(tmp_path / "packets" / "x.json"))
    assert checked.returncode == 0 and "PASS" in checked.stdout

    rendered = run("ledger", "render")
    assert "NOTHING WAS TESTED" in rendered.stdout

    refused = run("mcp", "list")
    assert refused.returncode == 1 and "lean build" in refused.stderr
