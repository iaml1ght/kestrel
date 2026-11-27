# Scope and gates

Four gates, in order. Each one answers a different question, and each one fails
closed: no input means no PASS.

| Gate | Question | Implemented in | Failure looks like |
|---|---|---|---|
| G1 scope | may this request leave the machine? | `reconflow/core.py` + `gatekeeper.py` | HTTP 451, no socket opened |
| G2 authority | is the bytes-source the wire? | `bridge.verify_exchange_evidence` | `EXCERPT_MISMATCH`, `UNKNOWN_EXCHANGE_ID` |
| G3 completeness | does the claim carry its proof? | `kestrel packet check` | non-zero exit, named missing field |
| G4 coverage | what was *not* tested? | `kestrel ledger reconcile` | conflict count > 0 |

## G1 — Scope

One file, `scope.toml`, is authoritative. Everything else is generated:

```
scope.toml  ──►  kestrel-scope.json   (kestrel scope / packet gate)
            ──►  caido-scope.json     (plugin filter)
            ──►  burp-scope.json      (extension filter)
            ──►  gatekeeper-scope.json(proxy allowlist)
```

Rules:

- `authorized = false` → the pipeline exits **2** before opening a socket;
  the gatekeeper refuses to start.
- `exclude` beats `include`, always, including for subdomains of an included apex.
- Bare host = exact. `*.host` = subdomains only. `exact:host` = explicit exact.
- Private and non-global addresses are rejected unless `allow_private = true`
  (self-test labs only).
- Scope is re-checked at **every redirect hop**, not just the first URL.

Lookalike regression set (must stay green):

| Input | Expected |
|---|---|
| `uat.unico.app` | ALLOWED |
| `uconf.uat.unico.app` | DENIED |
| `127.0.0.1` | DENIED (unless `allow_private`) |
| `http://2852039166/` (decimal IP) | DENIED |
| 302 → different domain | DENIED before follow |

Cost of getting this wrong: requests on someone else's asset, which is the fastest
way to lose a program's goodwill and a report's credibility.

## G2 — Authority (did the bytes exist?)

A claim is only as good as its link to recorded traffic. `verify_exchange_evidence`
checks three things per evidence request:

1. `http_exchange_id` exists in `exchanges.jsonl` / the live `ExchangeStore`;
2. `response_excerpt` is an **exact substring** of the stored `response_body`;
3. `response_sha256` matches `sha256(stored body)` when present.

One edited character is enough to fail. That is intentional: hand-transcribed
excerpts are how invented findings get submitted.

Verdicts have three values, and only one of them is a pass: `PASS`, `FAIL`, and
`INCONCLUSIVE` (instrument missing: no browser, no listener, no second run).
`INCONCLUSIVE` never counts as clean.

`replay_2x2` closes the loop for non-deterministic bugs: the same request twice from
a clean state, both arms must match status **and** the expected substring, giving
`stability = "2/2"`. Anything less is not reproducible.

## G3 — Completeness (does the packet hold?)

`kestrel packet check` fails a packet unless it carries:

- ≥ 2 arms (`attacker` plus `owner|control|baseline`) — one arm proves nothing;
- ≥ 1 negative `controls[]` — otherwise "everything returns 200" passes;
- `reproduction.runs >= 2` and `stability == "2/2"`;
- `scope.asserted_at` — proof the scope gate ran in this session;
- `impact.data` and `impact.who` — a bug with no impact is an observation;
- `claims[]` with `observed` — each claim tied to an observation;
- `packet_sha256` — the packet itself is sealed, so later edits are detectable.

## G4 — Coverage (what did you *not* test?)

A ledger with no rows reports `NOTHING WAS TESTED`. Every surface ends in exactly one
state:

| State | Means | Requires |
|---|---|---|
| `PROVEN` | packet PASS | `packets/<id>.json` |
| `KILLED` | hypothesis died | a reason |
| `CLEAN` | tested, nothing found | a reason |
| `BLOCKED` | could not test | a reason (missing account, WAF, time) |
| `NOT_TESTED` | inherited from recon | — |
| `OUT_OF_SCOPE` | excluded by G1 | — |

`ledger reconcile` cross-checks both directions: every `PROVEN` row has a packet,
every packet has a row. Coverage is the part of the report nobody wants to write and
everybody needs to read.

## Gate wiring in one place

```bash
reconflow scope   --config scope.toml                       # G1 static
reconflow gatekeeper --config scope.toml                    # G1 runtime (451)
reconflow verify-packet --packet p.json --exchanges exchanges.jsonl        # G2
reconflow verify-packet --packet p.json --exchanges exchanges.jsonl \
         --config scope.toml --replay                       # G2 + stability
kestrel packet check p.json                                 # G3
kestrel ledger reconcile                                    # G4
```

Every one of these exits non-zero on failure, so they compose in CI:

```bash
reconflow verify-packet --packet p.json --exchanges exchanges.jsonl \
  && kestrel packet check p.json \
  && kestrel ledger reconcile
```

## Sandbox (G1 for full-auto runners)

`sandbox/docker-compose.yml` puts the runner on an `internal: true` network whose
only route out is the gatekeeper container. Verified:

- `curl --noproxy '*' http://example.com` → DNS fails;
- `curl --noproxy '*' http://93.184.215.14` → connect fails;
- in-scope through proxy → 200; out-of-scope → 451;
- `XALGORIX_TARGET` must be `exact:<host>`; budget must be > 0.

The agent cannot widen scope even if it tries, because there is no route to try.

## G5 — Instrument gates (OOB, account, WAF)

These are not target scope gates; they decide whether a *measurement* is admissible:

| Gate | Passes only when | Otherwise |
|---|---|---|
| OOB | the callback carries the registered token and the recorded source, and the payload was actually placed in the target request | `INCONCLUSIVE` (no listener / no callback) |
| Account | the vault is 0600, the canary saw an authenticated 200, and the run used that exact slot | `EXPIRED` / abort the run |
| WAF breaker | the host is below `failure_threshold` in `window_seconds` | stop the host for `cooldown_seconds`; report coverage, do not rotate identities to evade |
| Dashboard | token cookie + `X-Requested-With` + same-origin and a path-jailed session name | `401` / `403` / `400` |

An OOB hit proves *a request arrived*, not that the vulnerable parameter caused it.
Correlate it with the exact payload, timestamp and exchange id before writing a claim.
A WAF trip is a stop signal for that host, never an invitation to bypass the WAF.

## G6 — Evidence for write/BOLA arms

`write_bola` and SQLi/SSTI/LFI confirmers consume arms, not prose. Keep all of:

- the owner-before and owner-after reads (same object id);
- the attacker write and the attacker read-back;
- a negative control (no credential, wrong object, or malformed input);
- the exact gatekeeper `http_exchange_id` for every arm.

If any arm is missing, the confirmer returns `FAIL` or `INCONCLUSIVE`; the packet
gate still has the final say. A write test must use a disposable object and must not
delete or pay; if the program forbids state change, the arm stays `NOT_TESTED`.
