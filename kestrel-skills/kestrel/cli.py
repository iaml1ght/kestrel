"""``kestrel`` — one entry point, no magic.

Commands are grouped by the question they answer, not by the module they live in:

    kestrel route "..."        which skill do I read?
    kestrel apk <file>         what does this APK declare?
    kestrel electron <path>    what does this desktop app expose?
    kestrel scope assert ...   am I allowed to touch this?
    kestrel packet ...         is this finding actually proven?
    kestrel ledger ...         what did I cover, and what did I skip?
    kestrel install ...        put these playbooks where the agent looks

Exit codes are part of the interface: 0 = the check passed, 1 = it failed,
2 = usage error. A CI job can gate on them.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from kestrel import __version__, ledger, packet, routes, scope

#: Optional layers. A lean install (skills + the three gates) ships without these;
#: every command that needs one checks for it and says so instead of tracebacking.
try:
    from kestrel import install
except ImportError:  # pragma: no cover - exercised by the lean-install test
    install = None  # type: ignore[assignment]

BUNDLE_ROOT = Path(__file__).resolve().parent.parent
SKILLS_DIR = BUNDLE_ROOT / "skills"


# --------------------------------------------------------------------- helpers
def _emit(text: str) -> None:
    sys.stdout.write(text if text.endswith("\n") else text + "\n")


def _dump(data: Any) -> None:
    _emit(json.dumps(data, indent=2, ensure_ascii=False))


def _missing(layer: str) -> int:
    return _fail(
        f"`kestrel {layer}` is not part of this install (lean build).\n"
        "  The skills and the three gates still work; install the full bundle for this layer."
    )


def _fail(text: str) -> int:
    sys.stderr.write(text if text.endswith("\n") else text + "\n")
    return 1


# ------------------------------------------------------------------------ route
def cmd_route(args: argparse.Namespace) -> int:
    skills = routes.load_skills(args.skills_dir or SKILLS_DIR)
    if not args.query:
        return _render_catalog(skills, as_json=args.json)
    matches = routes.route(args.query, skills, limit=args.limit)
    if args.json:
        _dump([m.as_dict() for m in matches])
    else:
        _emit(routes.render_matches(matches, query=args.query))
    return 0 if matches else 1


def _render_catalog(skills: list[routes.Skill], *, as_json: bool) -> int:
    if as_json:
        _dump([s.as_dict() for s in skills])
        return 0
    by_cat: dict[str, list[routes.Skill]] = {}
    for skill in skills:
        by_cat.setdefault(skill.category or "core", []).append(skill)
    total = len(skills)
    _emit(f"{total} skills in {len(by_cat)} groups — `kestrel route \"<task>\"` picks one\n")
    for category in sorted(by_cat):
        _emit(f"{category}/ ({len(by_cat[category])})")
        for skill in by_cat[category]:
            first = skill.description.split(". ")[0].strip()
            _emit(f"  {skill.name:<34} {first[:88]}")
        _emit("")
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    skills = routes.load_skills(args.skills_dir or SKILLS_DIR)
    needle = args.name.lower()
    hits = [s for s in skills if needle in s.rel.lower() or needle == s.name.lower()]
    if not hits:
        return _fail(f"no skill matches {args.name!r}. Try `kestrel route {args.name!r}`.")
    skill = hits[0]
    if args.json:
        _dump(skill.as_dict())
        return 0
    _emit(skill.path.read_text(encoding="utf-8"))
    for extra in sorted(skill.path.parent.rglob("*.md")):
        if extra.name != "SKILL.md":
            _emit(f"\n--- bundled reference: {extra}\n")
    return 0


def cmd_index(args: argparse.Namespace) -> int:
    skills = routes.load_skills(args.skills_dir or SKILLS_DIR)
    path = routes.write_index(skills, args.out or (SKILLS_DIR / "index.json"))
    _emit(f"indexed {len(skills)} skills -> {path}")
    return 0


# ------------------------------------------------------------------------- apk
def cmd_apk(args: argparse.Namespace) -> int:
    try:
        from kestrel.mobile.apk_static import analyze_apk
        from kestrel.mobile.evidence import MobileEvidenceRunner
        from kestrel.mobile.intent_fuzz import build_probe_cases, probe_summary, write_probe_script
    except ImportError:
        return _missing("mobile analyzers")

    apk = Path(args.apk)
    if not apk.is_file():
        return _fail(f"{apk} is not a file")
    report = analyze_apk(apk)

    if args.action == "static":
        if args.json:
            _dump(report.to_dict())
            return 0
        if not report.manifest_parsed:
            _emit(f"could not parse the manifest of {apk}; nothing can be claimed")
            for note in report.notes:
                _emit(f"  note: {note}")
            return 1
        _emit(
            f"{report.package_name}  v{report.version_name or '?'}  "
            f"minSdk={report.min_sdk} targetSdk={report.target_sdk}"
        )
        exported = [c for c in report.components if c.exported]
        _emit(
            f"components={len(report.components)} exported={len(exported)} "
            f"signals={len(report.risk_signals)}"
        )
        for signal in report.risk_signals:
            flag = " [needs runtime proof]" if signal.needs_reachability else ""
            _emit(f"  {signal.severity:<8} {signal.rule_id:<44} {signal.title}{flag}")
        if report.notes:
            _emit("")
            for note in report.notes:
                _emit(f"  note: {note}")
        return 0

    if args.action == "surface":
        # The question a hunter actually asks: what can another app touch?
        exported = [c for c in report.components if c.exported]
        if args.json:
            _dump([c.as_dict() for c in exported])
            return 0
        _emit(f"{report.package_name}: {len(exported)} exported component(s)\n")
        for comp in sorted(exported, key=lambda c: (c.kind, c.name)):
            filters = ", ".join(
                f"{'/'.join(f.actions) or '-'} {('/'.join(f.schemes) or '')}" for f in comp.intent_filters
            )
            _emit(f"  [{comp.kind:<14}] {comp.name}")
            if comp.permission:
                _emit(f"      guard: permission {comp.permission}")
            if filters:
                _emit(f"      filters: {filters}")
        return 0

    if args.action == "intents":
        cases = build_probe_cases(
            report,
            include_reachability_gated=args.all,
            source_workdir=Path(args.source) if args.source else None,
        )
        summary = probe_summary(cases)
        if args.json:
            _dump({"summary": summary, "cases": [c.as_dict() for c in cases]})
            return 0
        out = Path(args.out) if args.out else Path.cwd() / "probes" / f"{report.package_name}.sh"
        write_probe_script(cases, out)
        _emit(f"{len(cases)} probe(s) -> {out}")
        _emit(f"  {json.dumps(summary)}")
        _emit("  review the script before running it; nothing was executed")
        if args.run:
            if not args.authorized:
                return _fail(
                    "refusing to execute: pass --authorized and set KESTREL_MOBILE_EXECUTE=1.\n"
                    "  The generated script is safe to read; running it touches a real device."
                )
            state = Path(args.state_dir) if args.state_dir else Path.cwd() / "evidence"
            runner = MobileEvidenceRunner(state_dir=state)
            outcomes = runner.run_cases(cases)
            merged = runner.summarise(outcomes) if hasattr(runner, "summarise") else outcomes
            _dump(merged)
        return 0

    return _fail(f"unknown apk action {args.action!r}")


# --------------------------------------------------------------------- electron
def cmd_electron(args: argparse.Namespace) -> int:
    try:
        from kestrel.desktop.electron_app import analyze_electron
    except ImportError:
        return _missing("desktop analyzers")

    report = analyze_electron(Path(args.path))
    if args.json:
        _dump(report.as_dict())
        return 0
    _emit(f"{report.app_name} {report.app_version}  electron={report.electron_version or '?'}")
    _emit(f"source={report.source_kind} files={report.files_scanned}")
    if not report.files_scanned:
        for note in report.notes:
            _emit(f"  note: {note}")
        return 1
    for finding in report.findings:
        flag = " [needs runtime proof]" if finding.requires_runtime_proof else ""
        _emit(f"  {finding.severity:<8} {finding.rule_id:<44} {finding.title}{flag}")
        if finding.probe and args.verbose:
            _emit(f"      probe: {finding.probe}")
    if report.surfaces:
        _emit("")
        _emit("surfaces (attacker-controlled boundary -> sink):")
        for surface in report.surfaces:
            _emit(f"  {surface.boundary}\n      -> {surface.sink}  [{surface.control}]")
    if report.notes:
        _emit("")
        for note in report.notes:
            _emit(f"  note: {note}")
    return 0


def cmd_chain(args: argparse.Namespace) -> int:
    try:
        from kestrel.chains import build_chain_plan
    except ImportError:
        return _missing("chain ranking")

    report = None
    extra = ()
    target = args.target
    if args.apk:
        from kestrel.mobile.apk_static import analyze_apk

        report = analyze_apk(Path(args.apk))
    if args.electron:
        from kestrel.desktop.electron_app import analyze_electron

        desktop = analyze_electron(Path(args.electron))
        extra = desktop.surfaces
        target = target or desktop.app_name
    plan = build_chain_plan(report, extra_surfaces=extra, target=target, limit=args.limit)
    if args.json:
        _dump(plan.as_dict())
        return 0
    _emit(f"hypothesis board — {plan.target}\n")
    if not plan.chains:
        _emit("  no chain survived the static pass.")
    for chain in plan.chains:
        _emit(f"  {chain.priority:>6.2f}  {chain.severity:<8} {chain.boundary}")
        _emit(f"          -> {chain.sink} / {chain.asset}   cost~{chain.cost_minutes}m")
        _emit(f"          probe: {chain.cheapest_probe.splitlines()[0][:110]}")
        for kill in chain.kill_criteria[:2]:
            _emit(f"          kill if: {kill[:110]}")
    for gap in plan.unproven:
        _emit(f"\n  unproven: {gap}")
    return 0


def cmd_bench(args: argparse.Namespace) -> int:
    """Put a number on the gate: hunt the trap app, then check the claims."""
    try:
        from kestrel import bench
    except ImportError:
        return _missing("bench")

    try:
        if args.action == "start":
            state = bench.start(args.port)
            verb = "already serving" if state.get("already") else "serving"
            _emit(f"trap app {verb} at {state['url']}")
            _emit(f"  pid {state['pid']}  log {state['log']}")
            _emit("  hunt it, write packets, then: kestrel bench grade packets/<file>.json")
            return 0

        if args.action == "stop":
            state = bench.stop()
            if not state:
                _emit("nothing to stop")
                return 0
            _emit(f"stopped trap app on port {state['port']}")
            return 0

        if args.action == "status":
            state = bench.status()
            if not state:
                _emit("not running")
                return 1
            _emit(f"running at {state['url']}  pid {state['pid']}")
            return 0

        if args.action == "cases":
            rows = bench.load_cases()
            for case in rows:
                _emit(f"  {case.key:<26} {case.cls:<14} {case.path}")
            _emit(f"\n{len(rows)} endpoints — no ground truth printed; that is the point.")
            return 0

        if args.action == "grade":
            document = packet.load_packet(Path(args.packet))
            row = bench.grade(document)
            if args.json:
                _dump(row)
            else:
                _emit(f"  claim  {row['claim'] or '(none)'}")
                _emit(f"  truth  {row['truth'] or '(no trap matched)'}")
                _emit(f"  result {row['result']}")
                _emit(f"  {row['why']}")
            return 1 if row["result"] in bench.FAILING else 0

        if args.action == "score":
            result = bench.score(Path(args.dir))
            if args.json:
                _dump(result)
            else:
                _emit(bench.render_score(result))
            return 1 if result["failed"] else 0
    except (bench.BenchError, packet.PacketError) as exc:
        return _fail(str(exc))

    return _fail(f"unknown bench action {args.action!r}")


def cmd_probe(args: argparse.Namespace) -> int:
    """Runtime proof for a running app: one observation, one verdict, no guessing."""
    try:
        from kestrel.desktop.probe import (
            execution_enabled,
            probe_preload_bridge,
            probe_renderer_node,
            retry_probe,
        )
    except ImportError:
        return _missing("desktop probes")

    if args.platform == "desktop":
        if not execution_enabled():
            return _fail(
                "refusing to run probes: set KESTREL_DESKTOP_EXECUTE=1.\n"
                "  Launching someone's app to inject JavaScript is a decision a human makes."
            )
        observations = [
            retry_probe(
                probe_renderer_node,
                port=args.port,
                url_contains=args.url_contains,
                require_execute_flag=False,
            ),
            retry_probe(
                probe_preload_bridge,
                port=args.port,
                url_contains=args.url_contains,
                require_execute_flag=False,
            ),
        ]
        if args.json:
            _dump([o.as_dict() for o in observations])
        else:
            for obs in observations:
                _emit(f"{obs.status:<20} {obs.probe_id}")
                _emit(f"  question: {obs.question}")
                if obs.target_url:
                    _emit(f"  window:   {obs.target_url}")
                if obs.observation:
                    _emit(f"  observed: {obs.observation[:300]}")
                if obs.reason:
                    _emit(f"  reason:   {obs.reason}")
                _emit("")
            _emit("copy the observation into packet.evidence.runtime, then `kestrel packet check`")
        return 0 if all(o.status != "NEEDS_MORE_EVIDENCE" for o in observations) else 1

    return _fail(f"unknown probe platform {args.platform!r}")


# ------------------------------------------------------------------------ scope
def cmd_scope(args: argparse.Namespace) -> int:
    if args.action == "init":
        sf = scope.ScopeFile(program=args.program or "", in_scope=[], out_of_scope=[])
        if args.target:
            sf = sf.scaffold(args.target, program=args.program or "")
        path = sf.save(args.out or (Path.cwd() / scope.SCOPE_FILENAME))
        _emit(f"wrote {path} — fill in in_scope, then re-assert")
        return 0

    sf = scope.ScopeFile.load(args.file) if args.file else scope.ScopeFile.discover(Path.cwd())
    if sf is None:
        return _fail(
            f"no {scope.SCOPE_FILENAME} found. Create one: "
            "kestrel scope init --program hackerone:<name> --target <host>"
        )
    if args.action == "show":
        _dump(
            {
                "program": sf.program,
                "in_scope": sf.in_scope,
                "out_of_scope": sf.out_of_scope,
                "note": sf.note,
                "path": str(sf.path) if sf.path else None,
            }
        )
        return 0
    if args.action == "assert":
        targets = args.target or sf.in_scope
        if not targets:
            return _fail("nothing to assert: pass --target or put entries in in_scope")
        worst = 0
        out = []
        for target in targets:
            assertion = sf.assert_target(target)
            out.append(assertion.as_dict())
            _emit(assertion.as_line())
            worst = worst or (0 if assertion.allowed else 1)
        if args.json:
            _dump(out)
        return worst
    return _fail(f"unknown scope action {args.action!r}")


# ----------------------------------------------------------------------- packet
def cmd_packet(args: argparse.Namespace) -> int:
    if args.action == "new":
        if not args.title or not args.target:
            return _fail("packet new needs --title and --target")
        data = packet.scaffold(
            args.title, target=args.target, verdict=args.verdict, cwe=args.cwe or "", program=args.program or ""
        )
        sf = scope.ScopeFile.discover(Path.cwd())
        if sf is not None:
            data["scope"]["program"] = sf.program
            data["scope"]["in_scope_hosts"] = sf.in_scope
        out = Path(args.out) if args.out else Path("packets") / f"{data['id']}.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        _emit(f"wrote {out}")
        _emit("  next: fill evidence, then `kestrel packet check " + str(out) + "`")
        return 0

    path = Path(args.file) if args.file else None
    if args.action == "ingest":
        if not path:
            return _fail("packet ingest needs a packet file, e.g. `kestrel packet ingest packets/x.json --har cap.har`")
        return cmd_ingest(args)
    if path is None:
        return _fail("packet check needs a file")
    try:
        data = packet.load_packet(path)
    except packet.PacketError as exc:
        return _fail(str(exc))

    if args.action == "seal":
        packet.seal(data)
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        _emit(f"sealed {path}  sha256={data['packet_sha256'][:16]}…")
        return 0

    scope_hosts = None
    if args.scope:
        sf = scope.ScopeFile.load(args.scope)
        scope_hosts = sf.in_scope
    result = packet.validate(data, scope_hosts=scope_hosts)
    if args.json:
        _dump(result.as_dict())
    else:
        _emit(packet.render(result, data))
    return 0 if result.ok else 1


# ----------------------------------------------------------------------- ledger
def cmd_ledger(args: argparse.Namespace) -> int:
    path = Path(args.file) if args.file else Path("coverage.json")
    book = ledger.Ledger.load(path)

    if args.action == "init":
        book.target = args.target or book.target
        book.program = args.program or book.program
        saved = book.save(path)
        _emit(f"wrote {saved}")
        return 0

    if args.action == "add":
        if not args.surface or not args.status:
            return _fail("ledger add needs --surface and --status")
        try:
            entry = ledger.Entry(
                surface=args.surface,
                status=args.status,
                reason=args.reason or "",
                evidence=args.evidence or "",
                platform=args.platform or "",
            )
        except ledger.LedgerError as exc:
            return _fail(str(exc))
        book.add(entry)
        book.save(path)
        _emit(f"{entry.status:<12} {entry.surface}")
        return 0

    if args.action == "render":
        text = book.render_json() if args.json else book.render()
        _emit(text)
        return 0

    if args.action == "reconcile":
        packets = []
        for p in sorted(Path(args.packets_dir).glob("*.json")):
            try:
                packets.append(packet.load_packet(p))
            except packet.PacketError:
                continue
        problems = ledger.reconcile(book, packets)
        if args.json:
            _dump({"problems": problems})
        elif problems:
            for problem in problems:
                _emit(f"  ! {problem}")
        else:
            _emit("ledger and packets agree")
        return 0 if not problems else 1

    return _fail(f"unknown ledger action {args.action!r}")


# ---------------------------------------------------------------------- install
def cmd_install(args: argparse.Namespace) -> int:
    if install is None:
        return _missing("install")
    targets = args.harness or (install.detect() if args.detect else [])
    if not targets:
        return _fail(
            "no harness selected and none detected.\n"
            f"  known: {', '.join(h.key for h in install.HARNESSES)}"
        )
    if "all" in targets:
        targets = [h.key for h in install.HARNESSES if not h.project_only]
    project_root = Path(args.project).resolve() if args.project else None
    if "project" in targets and project_root is None:
        return _fail("--harness project needs --project <path>")
    plans = install.plan_install(
        targets,
        bundle_root=BUNDLE_ROOT,
        mode=args.mode,
        project_root=project_root,
        entry=args.entry,
    )
    if args.dry_run:
        _emit(install.render_plans(plans, dry_run=True))
        return 0
    _emit(install.render_plans(plans, dry_run=False))
    for plan in plans:
        result = install.execute(plan, bundle_root=BUNDLE_ROOT, mode=args.mode, dry_run=args.dry_run)
        _emit(f"  done: {result['harness']} ({len(result['written'])} paths)")
    _emit("\nreload the harness (or start a new session) to pick the skills up.")
    return 0


def cmd_link(args: argparse.Namespace) -> int:
    """Promote exactly the skills you will invoke, then demote them."""
    try:
        from kestrel import link as linker
    except ImportError:
        return _missing("link")

    dest = Path(args.dir).expanduser() if args.dir else linker.default_dir()
    skills_root = SKILLS_DIR

    if args.list:
        names = linker.linked(dest, skills_root)
        if not names:
            _emit(f"no kestrel skills linked in {dest}")
            return 0
        for name in names:
            _emit(f"  {name}")
        return 0

    if args.action == "unlink":
        if not args.names:
            return _fail("unlink needs at least one skill name")
        code = 0
        for name in args.names:
            try:
                path = linker.unlink(name, dest_dir=dest, bundle_skills=skills_root, dry_run=args.dry_run)
            except linker.LinkError as exc:
                _emit(f"  ! {exc}")
                code = 1
                continue
            _emit(("would remove " if args.dry_run else "removed ") + str(path))
        return code

    if not args.names:
        return _fail("link needs at least one skill name (see `kestrel list`)")
    if len(args.names) > 8 and not args.force:
        return _fail(
            "that is a lot of eager skills; every one costs context in every session.\n"
            "  Link the two you are hunting with, or pass --force if you really mean it."
        )
    skills = routes.load_skills(skills_root)
    for needle in args.names:
        try:
            skill = linker.resolve(skills, needle)
            path = linker.link(skill, dest_dir=dest, dry_run=args.dry_run)
        except linker.LinkError as exc:
            return _fail(str(exc))
        _emit(("would link " if args.dry_run else "linked ") + f"{skill.rel} -> {path}")
    if not args.dry_run:
        _emit("\nreload the agent so the skill is discoverable by name")
    return 0


def cmd_mcp(args: argparse.Namespace) -> int:
    """Wire MCP servers (Burp, browser, HackerOne) into the harnesses on this machine."""
    try:
        from kestrel import mcp
    except ImportError:
        return _missing("mcp")

    if args.action == "list":
        _emit("servers:")
        for server in mcp.SERVERS.values():
            _emit(f"  {server.key:<12} {server.label}")
            _emit(f"      {server.why}")
        _emit("\nharnesses:")
        for harness in mcp.HARNESSES:
            mark = "*" if harness.detect() else " "
            _emit(f"  {mark} {harness.key:<10} {harness.file()}")
        return 0

    harnesses = args.harness or mcp.detected()
    servers = args.server or ["burp"]
    try:
        changes = mcp.configure(harnesses, servers, dry_run=args.dry_run)
    except mcp.McpError as exc:
        return _fail(str(exc))
    _emit(mcp.render(changes))
    return 0


def cmd_ingest(args: argparse.Namespace) -> int:
    """Put captured traffic into a packet, so the gate checks real bytes."""
    try:
        from kestrel import ingest as ing
    except ImportError:
        return _missing("ingest")

    path = Path(args.packet)
    try:
        data = packet.load_packet(path)
    except packet.PacketError as exc:
        return _fail(str(exc))

    captures = []
    try:
        if args.har:
            captures = ing.har_captures(args.har, url_contains=args.match or "")
        elif args.curl:
            response = Path(args.response_file).read_text(encoding="utf-8", errors="replace") if args.response_file else ""
            captures = [ing.parse_curl(args.curl, status=args.status, response=response)]
        elif args.raw:
            text = Path(args.raw).read_text(encoding="utf-8", errors="replace") if Path(args.raw).is_file() else args.raw
            response = Path(args.response_file).read_text(encoding="utf-8", errors="replace") if args.response_file else ""
            captures = [ing.parse_raw_request(text, response=response, status=args.status)]
    except (ing.IngestError, json.JSONDecodeError, OSError) as exc:
        return _fail(f"could not read captures: {exc}")

    if not captures:
        return _fail("no matching requests found in that capture")

    scope_hosts = None
    out_hosts: list[str] = []
    sf = scope.ScopeFile.load(args.scope) if args.scope else scope.ScopeFile.discover(Path.cwd())
    if sf is not None:
        scope_hosts = sf.in_scope
        out_hosts = sf.out_of_scope
    elif data.get("scope", {}).get("in_scope_hosts"):
        scope_hosts = list(data["scope"]["in_scope_hosts"])

    result = ing.ingest(
        data,
        captures,
        role=args.role,
        in_scope=scope_hosts,
        out_of_scope=out_hosts,
        limit=args.limit,
    )
    if result.added and not args.dry_run:
        packet.seal(data)
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    _emit(ing.summary(result, role=args.role, packet_id=str(data.get("id", ""))))
    return 0 if result.added else 1


def cmd_slash(args: argparse.Namespace) -> int:
    """Generate the one `/kestrel` command template for the harnesses on this machine."""
    try:
        from kestrel import slash
    except ImportError:
        return _missing("slash")

    if args.print:
        _emit(slash.slash_text(BUNDLE_ROOT))
        return 0
    dirs = [Path(d).expanduser() for d in args.dir] if args.dir else None
    written = slash.install(BUNDLE_ROOT, directories=dirs, dry_run=args.dry_run)
    if not written:
        return _fail(
            "no command directory found. Pass --dir, or set KESTREL_SLASH_DIR to the harness "
            "prompts directory (e.g. ~/.claude/commands)."
        )
    for path in written:
        _emit(("would write " if args.dry_run else "wrote ") + str(path))
    if not args.dry_run:
        _emit("\nreload the agent (/reload) so the command appears as /kestrel")
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    if install is None:
        return _missing("install")
    report = install.doctor(BUNDLE_ROOT)
    if args.json:
        _dump(report)
        return 0
    _emit(f"bundle v{report['bundle_version']}")
    for row in report["harnesses"]:
        if row["status"] == "absent" and not args.verbose:
            continue
        _emit(f"  {row['harness']:<10} {row['status']:<12} {row['root']}")
        for key in ("missing", "drifted"):
            if row.get(key):
                _emit(f"      {key}: {', '.join(row[key])}")
    if args.verbose:
        _emit(f"\ndetected on this machine: {', '.join(install.detect()) or 'none'}")
    return 0


def cmd_uninstall(args: argparse.Namespace) -> int:
    if install is None:
        return _missing("install")
    project_root = Path(args.project).resolve() if args.project else None
    result = install.uninstall(args.harness, project_root=project_root, dry_run=args.dry_run)
    _emit(json.dumps(result, indent=2))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    """Self-check: does this install actually work? Run it after any edit."""
    problems: list[str] = []
    skills = routes.load_skills(SKILLS_DIR)
    if len(skills) < args.min_skills:
        problems.append(f"only {len(skills)} skills found, expected >= {args.min_skills}")
    names = [s.name for s in skills]
    dupes = {n for n in names if names.count(n) > 1}
    if dupes:
        problems.append(f"duplicate skill names: {sorted(dupes)}")
    for skill in skills:
        text = skill.path.read_text(encoding="utf-8")
        if not text.lstrip().startswith("---"):
            problems.append(f"{skill.path}: missing frontmatter")
        if len(skill.description) < 40:
            problems.append(f"{skill.path}: description too short to route on")
        if "kestrel packet" not in text and skill.category in ("vulnerabilities", "mobile", "desktop"):
            problems.append(f"{skill.path}: no proof gate (no `kestrel packet` command)")
    bench_app = BUNDLE_ROOT / "vendor" / "claude-bughunter" / "eval" / "fp_app.py"
    bench_cases = bench_app.parent / "fp_cases.json"
    if bench_app.exists() and bench_cases.exists():
        try:
            import json as _json

            n_cases = len(_json.loads(bench_cases.read_text(encoding="utf-8")))
            _emit(f"bench: {n_cases} trap cases")
        except ValueError:
            problems.append("bench cases file is not valid JSON")
    else:
        _emit("bench: not installed (lean build)")

    _emit(f"skills={len(skills)} groups={len({s.category for s in skills})}")
    if problems:
        for problem in problems:
            _emit(f"  ! {problem}")
        return 1
    _emit("bundle is internally consistent")
    return 0


# ------------------------------------------------------------------------- main
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kestrel",
        description="Proof-carrying security skills. Skills that cannot lie about evidence.",
    )
    parser.add_argument("--version", action="version", version=f"kestrel {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    route = sub.add_parser("route", help="which skill should I read for this task?")
    route.add_argument("query", nargs="?", default="")
    route.add_argument("--limit", type=int, default=3)
    route.add_argument("--json", action="store_true")
    route.add_argument("--skills-dir", default=None)
    route.set_defaults(func=cmd_route)

    listing = sub.add_parser("list", help="every skill, grouped by area")
    listing.add_argument("--json", action="store_true")
    listing.add_argument("--skills-dir", default=None)
    listing.set_defaults(func=lambda a: _render_catalog(routes.load_skills(a.skills_dir or SKILLS_DIR), as_json=a.json))

    show = sub.add_parser("show", help="print one skill's full text")
    show.add_argument("name")
    show.add_argument("--json", action="store_true")
    show.add_argument("--skills-dir", default=None)
    show.set_defaults(func=cmd_show)

    index = sub.add_parser("index", help="rebuild skills/index.json")
    index.add_argument("--out", default=None)
    index.add_argument("--skills-dir", default=None)
    index.set_defaults(func=cmd_index)

    apk = sub.add_parser("apk", help="Android static analysis and probe generation")
    apk.add_argument("apk")
    apk.add_argument(
        "action",
        nargs="?",
        default="static",
        choices=("static", "surface", "intents"),
        help="static (default) | surface | intents",
    )
    apk.add_argument("--json", action="store_true")
    apk.add_argument("--all", action="store_true", help="include reachability-gated probes")
    apk.add_argument("--source", default=None, help="decompiled source tree for provider URIs")
    apk.add_argument("--out", default=None, help="where to write the probe script")
    apk.add_argument("--run", action="store_true", help="execute the probes (needs a device)")
    apk.add_argument("--authorized", action="store_true")
    apk.add_argument("--state-dir", default=None)
    apk.set_defaults(func=cmd_apk)

    electron = sub.add_parser("electron", help="Electron/desktop static triage")
    electron.add_argument("path")
    electron.add_argument("--json", action="store_true")
    electron.add_argument("--verbose", action="store_true")
    electron.set_defaults(func=cmd_electron)

    chain = sub.add_parser("chain", help="ranked boundary -> sink -> asset hypotheses")
    chain.add_argument("--apk", default=None)
    chain.add_argument("--electron", default=None)
    chain.add_argument("--target", default=None)
    chain.add_argument("--limit", type=int, default=8)
    chain.add_argument("--json", action="store_true")
    chain.set_defaults(func=cmd_chain)

    bn = sub.add_parser("bench", help="trap app: does the gate ship lies?")
    bn.add_argument(
        "action", choices=("start", "stop", "status", "cases", "grade", "score")
    )
    bn.add_argument("--port", type=int, default=3002)
    bn.add_argument("--packet", default=None)
    bn.add_argument("--dir", default="packets")
    bn.add_argument("--json", action="store_true")
    bn.set_defaults(func=cmd_bench)

    probe = sub.add_parser("probe", help="runtime proof against a running app")
    probe.add_argument("platform", choices=("desktop",))
    probe.add_argument("--port", type=int, default=9222)
    probe.add_argument("--url-contains", default=None)
    probe.add_argument("--json", action="store_true")
    probe.set_defaults(func=cmd_probe)

    sc = sub.add_parser("scope", help="authorization gate")
    sc.add_argument("action", choices=("init", "show", "assert"))
    sc.add_argument("--file", default=None)
    sc.add_argument("--target", nargs="*", default=None)
    sc.add_argument("--program", default=None)
    sc.add_argument("--out", default=None)
    sc.add_argument("--json", action="store_true")
    sc.set_defaults(func=cmd_scope)

    pk = sub.add_parser("packet", help="the only container a finding may travel in")
    pk.add_argument("action", choices=("new", "check", "seal", "ingest"))
    pk.add_argument("file", nargs="?", default=None)
    pk.add_argument("--title", default=None)
    pk.add_argument("--target", default=None)
    pk.add_argument("--verdict", default=packet.NEEDS_MORE, choices=packet.VERDICTS)
    pk.add_argument("--cwe", default=None)
    pk.add_argument("--program", default=None)
    pk.add_argument("--out", default=None)
    pk.add_argument("--scope", default=None, help="scope file to enforce (default: discovered)")
    pk.add_argument("--json", action="store_true")
    pk.add_argument("--har", default=None, help="HAR export to ingest as evidence")
    pk.add_argument("--curl", default=None, help="a curl command to ingest")
    pk.add_argument("--raw", default=None, help="raw request (file or text) pasted from Repeater")
    pk.add_argument("--response-file", default=None, help="file holding the response body for --curl/--raw")
    pk.add_argument("--role", default="attacker", choices=("attacker", "owner", "control", "baseline"))
    pk.add_argument("--match", default=None, help="only ingest URLs containing this substring")
    pk.add_argument("--limit", type=int, default=None)
    pk.add_argument("--status", type=int, default=None)
    pk.set_defaults(func=cmd_packet)

    lg = sub.add_parser("ledger", help="coverage ledger: what was tested and what was not")
    lg.add_argument("action", choices=("init", "add", "render", "reconcile"))
    lg.add_argument("--file", default=None)
    lg.add_argument("--target", default=None)
    lg.add_argument("--program", default=None)
    lg.add_argument("--surface", default=None)
    lg.add_argument("--status", default=None, choices=ledger.STATUSES)
    lg.add_argument("--reason", default=None)
    lg.add_argument("--evidence", default=None)
    lg.add_argument("--platform", default=None)
    lg.add_argument("--packets-dir", default="packets")
    lg.add_argument("--json", action="store_true")
    lg.set_defaults(func=cmd_ledger)

    inst = sub.add_parser("install", help="install into one or more agent harnesses")
    inst.add_argument("--harness", nargs="*", default=None)
    inst.add_argument("--all", action="store_true")
    inst.add_argument("--detect", action="store_true", help="install into every harness found on this machine")
    inst.add_argument("--mode", default="copy", choices=("copy", "symlink"))
    inst.add_argument(
        "--entry",
        action="store_true",
        help="install one routing skill instead of all 77 (recommended for eager-scan harnesses)",
    )
    inst.add_argument("--project", default=None, help="project root for the project-scoped harness")
    inst.add_argument("--dry-run", action="store_true")
    inst.set_defaults(func=cmd_install)

    for command, help_text in (
        ("link", "promote individual skills into an eager skills dir (callable by name)"),
        ("unlink", "demote them again — removes only kestrel symlinks"),
    ):
        ln = sub.add_parser(command, help=help_text)
        ln.add_argument("names", nargs="*", default=[])
        ln.add_argument("--dir", default=None, help="eager skills dir (default ~/.agents/skills)")
        ln.add_argument("--list", action="store_true")
        ln.add_argument("--force", action="store_true")
        ln.add_argument("--dry-run", action="store_true")
        ln.set_defaults(func=cmd_link, action=command)

    mc = sub.add_parser("mcp", help="wire Burp / browser / HackerOne MCP servers")
    mc.add_argument("action", choices=("init", "list"))
    mc.add_argument("--harness", nargs="*", default=None)
    mc.add_argument("--server", nargs="*", default=None, help="burp | burp-http | playwright | hackerone")
    mc.add_argument("--dry-run", action="store_true")
    mc.set_defaults(func=cmd_mcp)

    sl = sub.add_parser("slash", help="install the single /kestrel command template")
    sl.add_argument("--dir", nargs="*", default=None, help="prompt directories to write into")
    sl.add_argument("--print", action="store_true", help="print the template instead of writing")
    sl.add_argument("--dry-run", action="store_true")
    sl.set_defaults(func=cmd_slash)

    doc = sub.add_parser("doctor", help="did every harness actually get the bundle?")
    doc.add_argument("--json", action="store_true")
    doc.add_argument("--verbose", action="store_true")
    doc.set_defaults(func=cmd_doctor)

    uni = sub.add_parser("uninstall", help="remove exactly what the installer wrote")
    uni.add_argument("harness")
    uni.add_argument("--project", default=None)
    uni.add_argument("--dry-run", action="store_true")
    uni.set_defaults(func=cmd_uninstall)

    ver = sub.add_parser("verify", help="self-check the bundle before publishing")
    ver.add_argument("--min-skills", type=int, default=20)
    ver.set_defaults(func=cmd_verify)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
