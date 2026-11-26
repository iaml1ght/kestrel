# Architecture

Two halves, one seam. Every claim in this file maps to a file that exists.

```
                 ┌──────────── reconflow (network side) ────────────┐
 scope.toml ──►  core.Scope ──► pipeline ──► state.db (delta)
                    │              │
                    │              └──► reports/report-*.jsonl
                    ▼
              gatekeeper (proxy: allowlist, identity, rate limit, redaction, exchanges.jsonl)
                    │
                    ▼
                 bridge (recon_to_kestrel, verify_exchange_evidence, replay_2x2)
                    │
                    ▼
                 ┌──────────── kestrel (evidence side) ─────────────┐
              routes ──► skills/*/SKILL.md ──► confirmers ──► packet ──► ledger
```

## 1. Layers

| Layer | Lives in | Owns | Never does |
|---|---|---|---|
| Scope | `reconflow/core.py` (`Scope`, `Pattern`) | authoritative allow/deny, fingerprint | decide a finding |
| Transport | `reconflow/net.py` (`fetch`, `RateLimiter`, pinned connections) | one request, DNS pinning, rate | interpret content |
| Gatekeeper | `reconflow/gatekeeper.py` | the only egress, identity injection, exchange log, `redact_for_llm` | retry forever |
| Pipeline | `reconflow/pipeline.py`, `adapters.py` | 8 stages, delta, auth differential | prove anything |
| Bridge | `reconflow/bridge.py` | queue + evidence validation + replay 2/2 | invent evidence |
| Confirmers | `reconflow/confirmers.py` | deterministic verdicts from recorded arms | call a model |
| Browser proof | `reconflow/xss.py` (optional `playwright`) | did the payload *execute* | guess from markup |
| Playbooks | `kestrel-skills/skills/**/SKILL.md` | method, oracle, kill criteria | run the network |
| Gates | `kestrel-skills/kestrel/{packet,ledger,scope}.py` | packet completeness, coverage ledger | soften a FAIL |
| Sandbox | `sandbox/` | network boundary for full-auto runners | trust the agent |

## 2. Why the seam is where it is

`reconflow` can discover a surface but cannot certify it, because certification
needs a *control arm* and a *second clean replay*, which are per-hypothesis, not
per-crawl. `kestrel` can certify but has no crawler, no delta memory and no proxy.

So the boundary is drawn at **"lead" vs "claim"**:

- left of the seam: volume, delta, cost control, scope enforcement;
- right of the seam: three arms, hashes, replay, coverage.

`bridge.recon_to_kestrel` only ever writes `NOT_TESTED`. There is no code path that
lets a crawl result become `PROVEN` without passing `kestrel packet check`.

## 3. Data contracts

| Artifact | Written by | Consumed by | Required keys |
|---|---|---|---|
| `scope.toml` | human | `load_config` | `[program] authorized`, `[scope] include` |
| `kestrel-scope.json` | `scope_sync` | `kestrel scope`, packet gate | `include`, `exclude`, `fingerprint` |
| `state.db` | `state.py` | `pipeline` | assets, urls, runs (SQLite WAL) |
| `report-*.jsonl` | `report.py` | `recon_to_kestrel` | `url`, `status`, `template`, `source` |
| `exchanges.jsonl` | `gatekeeper` | `verify-packet`, `recon_to_kestrel` | `id`, `url`, `status`, `response_body`, `response_sha256` |
| `coverage.json` | `recon_to_kestrel`, `kestrel ledger` | agent, `ledger reconcile` | `entries[].surface`, `entries[].status` |
| `priority-ranking.json` | `recon_to_kestrel` | agent | `url`, `score`, `skill`, `has_auth_diff` |
| `packets/<id>.json` | `kestrel packet ingest` | `kestrel packet check`, report | `evidence.requests[].http_exchange_id`, `claims[]`, `controls[]` |

`http_exchange_id` is the join key between a claim and the wire. It is issued by
the gatekeeper (`X-Gatekeeper-Exchange-Id`), never typed by a human.

## 4. Scope semantics (single source of truth)

| Pattern | Means | Does not mean |
|---|---|---|
| `host.tld` | exactly `host.tld` | `*.host.tld` |
| `*.host.tld` | any subdomain | the apex |
| `exact:host.tld` | exactly `host.tld`, explicit | anything wider |
| `203.0.113.10` | that address | the /24 |

`scope_sync` refuses to *widen*: converting `scope.toml` to `kestrel-scope.json`
warns when the kestrel matcher would treat a bare host as a wildcard. Both engines
are tested against the same regression set in `reconflow/tests/test_step2.py`
(`uat.unico.app` accepted; `uconf.uat.unico.app`, `127.0.0.1`, `http://2852039166/`
and a cross-domain 302 rejected).

## 5. Trust boundaries

1. **Target content is untrusted.** Everything fetched lands in `exchanges.jsonl`
   and passes `redact_for_llm` before it can reach a model.
2. **The agent is untrusted for scope.** It cannot widen scope: gatekeeper returns
   `451` and never opens a socket. A rogue runner still cannot leave the sandbox.
3. **The report is untrusted until gated.** `packet check` (completeness) and
   `verify-packet` (bytes came from the wire) are independent; both must pass.

## 6. Missing instruments

`reconflow/xss.py` imports Playwright lazily (`pip install reconflow[browser]`). When
the browser is absent the verdict is `INCONCLUSIVE`, never `PASS`: an unmeasured
claim is not a clean claim. Same rule everywhere — a gate that cannot run must not
report success.

## 7. Cost model

| Mode | Token cost | Use when |
|---|---|---|
| proxy + agent reads traffic/JS | low | default: authz, logic, IDOR |
| single-pass agent over a queue row | medium | deep dive on one surface |
| full-auto multi-agent (`sandbox/`) | high | narrow, locked, already-triaged scope |

The queue exists to keep the third mode expensive and rare.
