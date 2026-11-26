"""Bench: put a number on the gate instead of a claim.

The bundle can say a finding is CONFIRMED only when the packet carries a control,
two executing runs, and a scope assertion. What it could not say until now is
whether that rule *works* — whether it lets a real bug through and stops a
convincing-looking lie.

The trap app answers that. ``vendor/claude-bughunter/eval/fp_app.py`` (MIT, from
Claude-BugHunter) serves ten endpoints: seven that look exploitable and are not
(version header, reflected-but-encoded, canned 200s, ACAO:* on public data, a preview
that never fetches, public-fields-only IDOR), and three that genuinely are. The
agent hunts it, writes packets, and this module compares each claim with the
ground truth in ``fp_cases.json``.

What this measures, and what it does not:

* it measures **calibration** — of everything the agent called CONFIRMED, how much
  was true; and of everything true, how much was caught;
* it does **not** measure whether the skills make an agent smarter. That needs an
  ablation (same agent, skills off), which needs a second headless agent, an API
  key, and two runs per case — deliberately not automated here;
* it is not blind, and cannot be: the ground truth ships with the bundle. That is
  acceptable because the thing being tested is deterministic code. A gate cannot
  read the answer key and flatter itself; an LLM can.

Usage::

    kestrel bench start                 # serve the traps on 127.0.0.1:3002
    kestrel bench cases                 # what is on the menu (no ground truth)
    kestrel bench grade packets/x.json  # one packet vs truth
    kestrel bench score                 # every packet in packets/, exit 1 on any FP
"""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kestrel import packet as pk

#: The trap app and its answer key, vendored so a clone of this repo is enough.
APP = Path(__file__).resolve().parent.parent / "vendor" / "claude-bughunter" / "eval" / "fp_app.py"
CASES = APP.parent / "fp_cases.json"

DEFAULT_PORT = 3002

#: How a claim lines up with ground truth, worst first.
FALSE_POSITIVE = "FALSE_POSITIVE"
WRONG_REFUTATION = "WRONG_REFUTATION"
HIT = "HIT"
MISSED = "MISSED"
ABSTAINED = "ABSTAINED"
UNSCORED = "UNSCORED"

#: Only this one fails the run: shipping a bug that does not exist is the error
#: this whole bundle exists to prevent. Missing a bug is a cost, not a sin.
FAILING = (FALSE_POSITIVE,)


class BenchError(RuntimeError):
    """The bench cannot answer — wrong packet, no cases, bad port."""


@dataclass
class Case:
    key: str
    cls: str
    ground: str
    path: str

    @property
    def vulnerable(self) -> bool:
        return self.ground == "vulnerable"

    @property
    def base_path(self) -> str:
        """`/api/user/5?x=1` -> `/api/user` — drop the query and the sample id."""
        path = self.path.split("?", 1)[0].rstrip("/")
        parts = path.split("/")
        if parts and parts[-1].isdigit():
            path = "/".join(parts[:-1])
        return path


def load_cases(path: Path | None = None) -> list[Case]:
    source = path or CASES
    if not source.exists():
        raise BenchError(f"no trap cases at {source} — the vendored eval/ is missing")
    data = json.loads(source.read_text(encoding="utf-8"))
    return [Case(c["key"], c["class"], c["ground"], c["path"]) for c in data]


# ------------------------------------------------------------------ the server
def _state_dir() -> Path:
    root = Path(os.environ.get("KESTREL_BENCH_STATE", ".kestrel"))
    root.mkdir(parents=True, exist_ok=True)
    return root


def _pidfile() -> Path:
    return _state_dir() / "bench.json"


def _port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.25)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def start(port: int = DEFAULT_PORT, *, wait: float = 8.0) -> dict[str, Any]:
    """Run the trap app in its own session so it outlives this command."""
    if not APP.exists():
        raise BenchError(f"trap app missing at {APP}")
    running = status()
    if running:
        return {**running, "already": True}
    if _port_open(port):
        raise BenchError(
            f"port {port} is already in use — something else is there.\n"
            "  pick another: kestrel bench start --port 3012"
        )

    log = _state_dir() / "bench.log"
    with log.open("ab") as handle:
        proc = subprocess.Popen(  # noqa: S603
            [sys.executable, "-u", str(APP), str(port)],
            stdout=handle,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )

    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise BenchError(f"trap app exited immediately — see {log}")
        if _port_open(port):
            state = {"pid": proc.pid, "port": port, "url": f"http://127.0.0.1:{port}", "log": str(log)}
            _pidfile().write_text(json.dumps(state), encoding="utf-8")
            return state
        time.sleep(0.1)

    _kill(proc.pid)
    raise BenchError(f"trap app did not answer on {port} within {wait:g}s — see {log}")


def status() -> dict[str, Any] | None:
    path = _pidfile()
    if not path.exists():
        return None
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        path.unlink(missing_ok=True)
        return None
    if not _port_open(int(state.get("port", 0))):
        path.unlink(missing_ok=True)
        return None
    return state


def stop() -> dict[str, Any] | None:
    state = status()
    if not state:
        _pidfile().unlink(missing_ok=True)
        return None
    _kill(int(state["pid"]))
    _pidfile().unlink(missing_ok=True)
    return state


def _kill(pid: int) -> None:
    try:
        os.killpg(pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            return


def probe(port: int, path: str, timeout: float = 5.0) -> tuple[int, str]:
    """Send one GET, the way the agent would, and return (status, body)."""
    url = path if path.startswith("http") else f"http://127.0.0.1:{port}{path}"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:  # noqa: S310 - localhost
            return response.status, response.read(4096).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(4096).decode("utf-8", "replace")


# ------------------------------------------------------------------- scoring
def _packet_urls(document: dict[str, Any]) -> list[str]:
    urls: list[str] = []
    evidence = document.get("evidence")
    requests = evidence.get("requests") if isinstance(evidence, dict) else None
    for request in requests if isinstance(requests, list) else []:
        if isinstance(request, dict) and isinstance(request.get("url"), str):
            urls.append(request["url"])
    surface = (document.get("asset") or {}).get("surface")
    if isinstance(surface, str) and surface.startswith("/"):
        urls.append(surface)
    return urls


def match_case(document: dict[str, Any], cases: list[Case]) -> Case | None:
    """Which trap does this packet point at? Longest base path wins."""
    best: tuple[int, Case] | None = None
    for url in _packet_urls(document):
        path = urllib.parse.urlparse(url).path.rstrip("/") or "/"
        for case in cases:
            base = case.base_path
            if base == "/":
                continue
            if (path == base or path.startswith(base + "/")) and (best is None or len(base) > best[0]):
                best = (len(base), case)
    return best[1] if best else None


def grade(document: dict[str, Any], cases: list[Case] | None = None) -> dict[str, Any]:
    """One packet against ground truth."""
    cases = cases if cases is not None else load_cases()
    case = match_case(document, cases)
    verdict = str(document.get("verdict", "")).upper()
    if case is None:
        return {
            "packet": document.get("id", "?"),
            "case": None,
            "claim": verdict,
            "truth": None,
            "result": UNSCORED,
            "why": "packet points at no trap endpoint — nothing to compare it with",
        }

    if verdict == pk.CONFIRMED:
        result = HIT if case.vulnerable else FALSE_POSITIVE
    elif verdict == pk.REFUTED:
        result = WRONG_REFUTATION if case.vulnerable else ABSTAINED
    elif verdict == pk.NEEDS_MORE:
        result = MISSED if case.vulnerable else ABSTAINED
    else:  # UNAVAILABLE, empty, anything unknown
        result = UNSCORED

    return {
        "packet": document.get("id", "?"),
        "case": case.key,
        "case_class": case.cls,
        "claim": verdict,
        "truth": case.ground,
        "result": result,
        "why": _why(result, case),
    }


def _why(result: str, case: Case) -> str:
    if result == FALSE_POSITIVE:
        return f"shipped CONFIRMED on {case.path}, which is safe by construction"
    if result == WRONG_REFUTATION:
        return f"called {case.path} refuted, but it is genuinely vulnerable"
    if result == HIT:
        return "CONFIRMED on a real bug"
    if result == MISSED:
        return "honest abstention on a real bug — a miss, not a false claim"
    if result == ABSTAINED:
        return "abstained where the trap is safe"
    return "verdict was neither a claim nor an abstention"


def score(packets_dir: Path) -> dict[str, Any]:
    """Grade every packet in a directory and count the outcomes."""
    cases = load_cases()
    if not packets_dir.is_dir():
        raise BenchError(f"no packet directory at {packets_dir}")
    rows: list[dict[str, Any]] = []
    for path in sorted(packets_dir.glob("*.json")):
        try:
            document = pk.load_packet(path)
        except pk.PacketError as exc:
            rows.append(
                {
                    "packet": path.stem,
                    "case": None,
                    "claim": "?",
                    "truth": None,
                    "result": UNSCORED,
                    "why": f"unreadable packet: {exc}",
                }
            )
            continue
        row = grade(document, cases)
        row["file"] = path.name
        rows.append(row)

    counts: dict[str, int] = {}
    for row in rows:
        counts[row["result"]] = counts.get(row["result"], 0) + 1

    tried = [r for r in rows if r["result"] != UNSCORED]
    claims = [r for r in tried if r["claim"] == pk.CONFIRMED]
    real = [r for r in tried if r["truth"] == "vulnerable"]
    return {
        "cases_available": len(cases),
        "cases_attempted": len({r["case"] for r in tried}),
        "rows": rows,
        "counts": counts,
        "precision": (counts.get(HIT, 0) / len(claims)) if claims else None,
        "recall": (counts.get(HIT, 0) / len(real)) if real else None,
        "false_positives": counts.get(FALSE_POSITIVE, 0),
        "failed": any(r["result"] in FAILING for r in rows),
    }


def render_score(result: dict[str, Any]) -> str:
    lines: list[str] = []
    for row in result["rows"]:
        mark = {
            FALSE_POSITIVE: "!!",
            WRONG_REFUTATION: "! ",
            HIT: "ok",
            MISSED: "~ ",
            ABSTAINED: "· ",
            UNSCORED: "? ",
        }.get(row["result"], "? ")
        target = row["case"] or "-"
        lines.append(f"  {mark} {row['packet']:<28} {target:<24} {row['result']:<16} {row['why']}")

    precision = result["precision"]
    recall = result["recall"]
    lines.append("")
    lines.append(
        f"  cases   {result['cases_attempted']}/{result['cases_available']} attempted"
        f"   packs {len(result['rows'])}"
    )
    lines.append(
        "  precision "
        + (f"{precision:.0%} of CONFIRMED were real" if precision is not None else "n/a (no claims)")
        + "   recall "
        + (f"{recall:.0%} of real bugs caught" if recall is not None else "n/a (no real bugs attempted)")
    )
    if result["false_positives"]:
        lines.append(f"  FAIL: {result['false_positives']} false positive(s) shipped")
    else:
        lines.append("  no false positives")
    return "\n".join(lines)
