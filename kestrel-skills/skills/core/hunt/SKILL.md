---
name: hunt
description: Run the whole hunting loop end to end (W0 brief to W5 report) with the merged toolchain. Use when the user says hunt, run the loop, start hunting this target, continue yesterday's hunt, or hands over a program scope and expects work to begin. Coordinates reconflow (recon, gatekeeper, bridge) with kestrel (playbooks, confirmers, packet gate, ledger) instead of re-deriving either half.
triggers:
  - hunt
  - run the loop
  - start hunting
  - continue the hunt
  - full run
  - merged workflow
  - reconflow
  - weekly delta
platform: [web, api, android, desktop]
version: 0.1.0
license: Apache-2.0
---

# /hunt — the merged loop

Six phases, W0 to W5. Each phase has one job, one command, and one way to be
wrong. Do not start a phase before the previous phase's gate passes; a skipped
gate is the only reason a false positive survives to the report.

Two halves, one direction of data:

```
reconflow  (network, scope, proxy, delta)  ──►  bridge  ──►  kestrel (playbooks, gates, ledger)
```

`reconflow` never decides a finding. `kestrel` never opens the network on its own.
The bridge is the only seam.

---

## W0 — Brief and one scope file

```bash
mkdir -p targets/<program> && cd targets/<program>
reconflow init --path scope.toml
reconflow scope  --config scope.toml
reconflow scope-sync --config scope.toml --out .
```

Rules:

- `authorized = true` only after you read the program page in this session. The
  pipeline exits 2 before opening a socket otherwise.
- In-scope lines are quoted from the program page, not typed from memory.
- Bare `host.tld` is **exact**, `*.host.tld` is **subdomains only**. When the
  program says "all subdomains including apex", write both entries.
- Accounts: two accounts of the same role (IDOR), two roles (privesc), two tenants
  if the product is multi-tenant. No accounts, no authz testing — say so early.

**Gate W0:** `reconflow scope --host <in-scope>` prints ALLOWED, and
`--host <lookalike>` prints DENIED with exit 3. If the lookalike passes, stop and
fix the scope before spending tokens.

---

## W1 — Recon, delta, binary intake

```bash
reconflow run --config scope.toml                      # first run
reconflow run --config scope.toml --passive-only       # sensitive programs
reconflow run --config scope.toml                      # later runs reuse state.db
```

Recon gives you assets, tech, URLs, JS endpoints, secrets and auth differentials.
It gives you no proof. Treat every row as a lead.

Desktop and mobile surfaces, when in scope:

```bash
kestrel apk <app.apk> surface
kestrel electron <app-dir>
kestrel chain --apk <app.apk>
```

**Gate W1:** `recon-out/report-*.md` exists and `state.db` reports a delta of 0 new
assets on a second identical run (idempotence). If the second run invents new
assets, the state layer is lying — fix it before Phase W2.

---

## W2 — Triage bridge: leads become work

```bash
reconflow recon-to-kestrel \
  --report recon-out/report-<run>.jsonl \
  --exchanges exchanges.jsonl \
  --out . --target <program>
```

This writes `coverage.json` (all `NOT_TESTED`) and `priority-ranking.json`. Read the
queue, not the raw report. Priority order is deliberate:

```
delta + auth/authz (2-account)  >  auth differential / client secrets  >  high-value tech  >  injection
```

Route each surface to a playbook:

```bash
kestrel route "<method> <path> <tech>"
kestrel show <skill-name>
```

Read the **operator** half of the skill first (oracle + kill criteria). Open the
**tradecraft** half only when you need payloads or bypasses.

**Gate W2:** every row in the queue names a skill, and `coverage.json` has no row
without a `NOT_TESTED` reason. A queue row with no skill is unowned work; fix it now.

---

## W3 — Targeted probing, falsify first

Per surface, in queue order:

1. State the hypothesis in one line: *boundary → sink → asset*.
2. Run the cheapest probe that could kill it. Cheapest first, always.
3. Capture **both** arms through the gatekeeper, plus a control:

| arm | what it proves |
|---|---|
| `attacker` | the resource is reachable by the wrong principal |
| `owner` / `baseline` | the same resource is genuinely theirs (isolates the cause) |
| `control` | the probe is not just "everything returns 200" |

4. Hit a kill criterion → stop, write `KILLED` with the reason, move on. Do not
   nurse a dead hypothesis.

Confirmers available (deterministic, offline-verifiable):

```bash
python3 -c "from reconflow.confirmers import ..."   # library use
```

| confirmer | verdict basis |
|---|---|
| `authz_matrix` | owner ok + attacker ok + control denied + identical body hash |
| `diff_3req` | true-arm delta ≥ 8 bytes, false-arm returns to baseline, status stable |
| `verify_xss` | nonce lands in an executable context, not escaped |
| `oob_callback` | token appears in the listener log |

**Gate W3:** each candidate has three arms recorded in `exchanges.jsonl` with
`http_exchange_id`s. A candidate without a control arm is not a candidate.

---

## W4 — Proof gate

```bash
kestrel packet ingest packets/<id>.json --har <capture.har> --role owner
kestrel packet ingest packets/<id>.json --har <capture.har> --role attacker
kestrel packet seal  packets/<id>.json
kestrel packet check packets/<id>.json          # must print PASS, exit 0
reconflow verify-packet --packet packets/<id>.json --exchanges exchanges.jsonl
reconflow verify-packet --packet packets/<id>.json --exchanges exchanges.jsonl --config scope.toml --replay
```

`packet check` answers "is the claim complete?"; `verify-packet` answers "did the
bytes actually come from the wire?". Both must pass. `--replay` re-issues the
request twice and requires stability `2/2`.

Tampered excerpt, invented exchange id, wrong `response_sha256` → FAIL immediately.
Never edit prose to make a FAIL pass; go back to W3 and collect the missing arm.

**Gate W4:** `packet check` PASS, `verify-packet` PASS, `ledger reconcile` 0 conflicts.

---

## W5 — Report and the delta loop

```bash
kestrel ledger render > coverage.md
kestrel ledger reconcile
```

Write the report from packet fields only — impact, endpoint, status, excerpt,
CVSS. If a sentence is not backed by a packet field, delete it.

Then close the loop: re-run W1 on a schedule (weekly, or on release). Only the delta
enters W2. `state.db` is the memory; deleting it throws away every "already tested".

**Gate W5:** `kestrel ledger reconcile` returns 0 conflicts, and `coverage.md` lists
every `KILLED`/`BLOCKED`/`NOT_TESTED` surface with a reason.

---

## Failure table

| Symptom | Cause | Fix |
|---|---|---|
| pipeline exits 2 | `authorized = false` | read the scope page, set it true |
| lookalike host passes scope | bare host treated as wildcard | `exact:host` or upgrade `scope.py` |
| 451 through the proxy | out of scope — the gatekeeper is right | fix scope or drop the request |
| request loop / 429 storm | rate limit above program allowance | lower `[rate_limit] requests_per_second` |
| `packet check` FAIL `stability` | probe is flaky | re-run the arm, record 2 clean runs |
| `verify-packet` FAIL `EXCERPT_MISMATCH` | transcript edited by hand | re-ingest from HAR |
| agent runs outside the budget | sandbox bypassed | run through `sandbox/` (`exact:<host>`) |
| coverage looks empty | ledger was never seeded | rerun W2 |

## Non-negotiables

- One scope file, generated outward to kestrel/Caido/Burp/Gatekeeper. Never hand-edit
  the generated copies.
- Identity header + rate limit on every request, including confirmers and replays.
- Redaction before any content reaches an LLM: `redact_for_llm` in `gatekeeper.py`.
- A finding is `PROVEN` only when both gates pass. "Looks vulnerable" is `NOT_TESTED`.
