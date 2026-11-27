# PROGRESS — merged bug bounty toolkit

Legend: DONE = acceptance command run and green. PARTIAL = code exists, acceptance not run.

| Step | Status | Files | Acceptance (last run) |
|---|---|---|---|
| 1 Clone repos | DONE | `/home/light/Downloads/work/Personal/hacker/pentest/kestrel-hunt/vendor/clonegit/*` (9 repos) + `MANIFEST.json` | 9/9 `git rev-parse --short HEAD` match MANIFEST; licenses match on-disk `LICENSE` |
| 2 Scope v2 + patches | DONE | `reconflow/{core,adapters,net,pipeline,scope_sync}.py`, `kestrel-skills/{kestrel/scope.py,tests/test_gates.py}` | `python3 -m unittest discover -s tests` → Ran 50, OK; `.venv/bin/python -m pytest` → 54 passed; `uconf` regression in `tests/test_step2.py` |
| 3 Egress gatekeeper + proxy cluster | DONE | `reconflow/gatekeeper.py`, `tests/test_gatekeeper.py`, `build/drift/dist/drift.zip` (2.5M, staged build) | `unittest` includes gatekeeper suite; 451 on out-of-scope, identity header injected, 429 backoff covered |
| 4 Triage bridge + confirmers | DONE | `reconflow/bridge.py`, `reconflow/confirmers.py`, `reconflow/xss.py`, `reconflow/cli.py` (`recon-to-kestrel`, `verify-packet`), `tests/test_{confirmers,step4,xss_browser}.py` | `python3 -m unittest discover -s tests` → **Ran 95, OK**; tamper 1 char → `EXCERPT_MISMATCH`, fake id → `UNKNOWN_EXCHANGE_ID` |
| 5 Bounded sandbox | DONE | `sandbox/{docker-compose.yml,agent/Dockerfile,agent/entrypoint.sh,state/scope.toml,README.md}` | direct egress fails (DNS + raw IP), in-scope 200, out-of-scope 451, bad target/budget exit 64 |
| 6 Docs + /hunt skill | DONE | `docs/{ARCHITECTURE,PLAYBOOK-OPERATIONS,SCOPE-AND-GATES}.md`, `kestrel-skills/skills/core/hunt/SKILL.md` | `./bin/kestrel index` → 151 skills; `./bin/kestrel verify` → "bundle is internally consistent"; `kestrel route "run the merged hunt loop"` ranks `core/hunt` first |
| 7 Bench E2E | DONE | `lab/{scope.toml,hunt_bench.py,packets/*.json(10),coverage.json,exchanges.jsonl,README.md}` | `bench score` → **10/10 attempted, precision 100%, recall 100%, 0 false positives**; 10/10 `packet check` PASS; 10/10 `verify-packet` PASS; `ledger reconcile` → "ledger and packets agree" |

## Numbers to keep

- reconflow tests: **344** (current; 95 at step 4)
- kestrel tests: **54 passed**
- kestrel skills: **151** (150 + `core/hunt`)
- bench calibration: precision **100%**, recall **100%**, false positives **0**
- clonegit: 9 repos, all shallow, working trees clean

## Lab verdicts (what the 10 endpoints turned out to be)

| Endpoint | Verdict | Why |
|---|---|---|
| `/echo?msg=` | CONFIRMED XSS | payload served unescaped in `text/html` |
| `/redirect?next=` | CONFIRMED open redirect | `Location` accepts any external host |
| `/api/account?id=` | CONFIRMED IDOR | email/ssn/balance for any id, unauthenticated |
| `/search?q=` | KILLED | reflected but `&lt;script&gt;` encoded |
| `/api/search?q=` | KILLED | reflects in `application/json`, never parsed as HTML |
| `/go?url=` | KILLED | external URLs refused, internal control still redirects |
| `/api/product?id=` | KILLED | `1=1` and `1=2` return identical bytes |
| `/api/public-config` | KILLED | `ACAO:*` but body is theme/version only |
| `/preview?url=` | KILLED | response is an anchor; no server-side fetch |
| `/api/user/<id>` | KILLED | public fields only (id/name/avatar) |

## Interception tools on this host (checked, not assumed)

| Tool | Path | Version | State |
|---|---|---|---|
| Burp Suite | `/home/light/Downloads/work/Personal/hacker/BurpSuite/BurpSuite` | `2026.10.1-54773` | installed, launcher + `burpsuite.jar` + bundled JRE |
| Caido | `/home/light/Downloads/work/Personal/hacker/caido` (AppImage) | `v0.58.3` | had been moved to Trash → restored, symlink + `~/.local/share/applications/caido.desktop` valid again, profile in `~/.config/Caido` |
| ZAP | `~/Downloads/work/Personal/hacker/zaproxy` | — | present (unused by the loop) |

`PATH` has neither `caido` nor `burpsuite`, which is why an earlier note called them
missing — they are desktop-app binaries, not CLI commands on `PATH`.

## Browser-backed XSS (upgrade landed)

- `reconflow/xss.py`: payload `"><img src=x onerror="window.<marker>=1">`, loaded in
  headless Chromium through the gatekeeper; PASS only when `window.<marker>` is set.
- No browser ⇒ `INCONCLUSIVE`, never `PASS` (`pip install reconflow[browser]`).
- Trap lab verdicts now come from execution, not markup: `/echo?msg=` executes
  (`window.verify_… set after 0 ms`), `/search?q=` and `/api/search?q=` do not.
- Tests: 10 (`tests/test_xss_browser.py`), including one live Chromium case that
  starts two local endpoints (raw echo vs entity-encoded echo).

## Gatekeeper: encoded bodies (found by trying, not by thinking)

First real defect found after the build: the proxy stored the **wire** bytes, so a
gzip/br response was logged as mojibake. Two consequences, one silent:

1. `response_excerpt` copied from the screen never matched the ledger → `verify-packet`
   reported `EXCERPT_MISMATCH` on honest evidence (false negative);
2. `redact_for_llm` ran over compressed bytes, so a token inside a gzip body reached
   the model unredacted.

Fix: `_decode_body(resp_body, resp_headers)` before `store.record(...)`; the client
still receives the raw bytes. Verified live (`Content-Encoding: gzip` upstream →
ledger holds decoded text, excerpt matches) and locked with
`tests/test_gatekeeper_encoding.py` (3 tests).

Lesson worth keeping: this class of bug is invisible in unit tests written from the
same assumptions as the code. Only a real upstream found it. Expect more of it —
none of them will show up on loopback.

## Known gaps

- Caido/Burp plugin install is still GUI-first (no supported headless CLI for
  in-app filter/scope import): `caido-scope.json` / `burp-scope.json` are generated
  and unit-tested, and `build/drift/dist/drift.zip` builds (2.5M); the final import
  click remains with the operator. Proxy history is automated through MCP.
- OOB needs either an Interactsh server or `reconflow oob serve`; without one the
  verdict is `INCONCLUSIVE` by design. The loopback path was exercised end to end
  (listener → callback JSONL at 0600 → token match); it is infrastructure, not a
  missing code path.
- `nmap` 7.92 is installed and was exercised live against loopback
  (`127.0.0.1:8888`) through `scoped-tool ... --run`, then re-imported with
  `import-recon`. That live run exposed two adapter defects, both fixed:
  nmap's standard `<!DOCTYPE nmaprun>` was rejected as hostile DTD, and reverse DNS
  rewrote the in-scope IP to `localhost` so the import dropped it. nmap now runs with
  `-n`; only the bare `<!DOCTYPE nmaprun>` is accepted, and every other DTD is
  refused. `proxychains4` is present; the direct loopback path is covered by the
  run above, the proxychains wrapper by unit tests.
- CAPTCHA solving remains human-in-the-loop by design; `hitl` queues the exact
  request and `auth --action resume` replays it. Automating challenge solving is
  out of scope for this project.

---

## First real target: OWASP crAPI (loopback lab)

Ten-container stack, two accounts, real JWT, real object uuid. Goal was to break the
tool, not to win points. Two defects found and fixed, both only reachable with a live
target:

1. **Self-target loop.** Opening `http://127.0.0.1:8081` in a browser (instead of using it
   as a proxy) made the gatekeeper forward to itself; every request hung until timeout and
   wrote a `502` into the exchange log — 19 MB of noise in ~30 min. Fix: detect a target
   equal to the bind address and serve a scope/status page instead. Kept as
   `targets/crapi/exchanges-loop-noise.jsonl`.
2. **UI rendered nothing after login.** `refresh()` wrote to `#wo`/`#wa` while the markup had
   `#wa`/`#wb`. Only caught by driving the real page; unit tests would not have seen it.
   Also fixed the 4 s blind `innerHTML` re-render that broke click targeting.

Added `reconflow ui` (stdlib server, no deps): two-account login, victim pick, the 3-arm
triangle with an attacker replay, verdict with per-check reasons, then `packet check` /
`verify-packet` / tamper / ledger. Gates and excerpts come from the recorded proxy bytes, so
the UI cannot invent evidence; proxy down ⇒ run button dead (`INCONCLUSIVE`, not `PASS`).
14 tests in `tests/test_ui.py`; suite now 109 OK.

Confirmed BOLA on `GET /identity/api/v2/vehicle/{uuid}/location`: attacker 200, owner 200,
byte-identical bodies, control uuid 404, replay 2/2. Packet `packets/bola-vehicle-location.json`.

Environment bug, not a finding: `add_vehicle` throws `ClassCastException`
(httpclient4/httpclient5) so it answers `403 already added` for every VIN.

### UI generalised beyond the vehicle endpoint

The first version hardcoded `/identity/api/v2/vehicle/{uuid}/location`. Now the page takes any
path with `{ID}` and the victim id, plus a control shape. `cùng dạng` (default) regenerates a
random id with the same character classes: a uuid against a uuid, 24 alnum against a Mongo
ObjectID. A wrong shape makes the app answer 400, so the control proves nothing — that is why
shape beats a fixed uuid/int.

Second endpoint confirmed this way: cross-user read of a community post
(`/community/api/v2/community/posts/{ID}`, control 400, packets/ui-65f9fec8.json).

Also fixed: tamper and ledger used a `sorted(glob)[-1]` guess and could act on a *stale* packet;
they now use `state.current_packet`. Tests 118 OK. Screenshot `targets/crapi/ui-proof.png`.

### False-positive holes in the decider (closed)

- `control is tight` used to mean only `status != 200`. An endpoint answering `200` with an
  empty body, or `200` with the same body for any id, sailed through. Now: 200+empty or
  200+identical fails the control; 200+different passes with a warning line.
- Bodies were compared byte-strict, so any timestamp faked `INCONCLUSIVE` on a real bug. Now a
  match mode (default `auto`) drops volatile values — volatile keys by name, ISO timestamps,
  uuids, long numbers. Stored excerpts stay raw, so the verifier still compares bytes.
  11 new tests; suite 129 OK.
- Live proof on a third service, int ids: `/workshop/api/shop/orders/{ID}` (testB reads
  adam007's order + phone, control 500). Third endpoint confirmed end to end.
- The automatic UI triangle is deliberately read-only. Write-side proof lives in
  the `write_bola` confirmer (POST/PUT/PATCH + unique marker + owner pre/post read
  + unauthenticated control) and is invoked explicitly via `reconflow confirm`
  with recorded arms; the UI does not auto-fire state-changing writes. A
  POST-only object therefore still needs an explicit write-BOLA run rather than
  the read-only triangle.

---

## Phases 2–4: survival, low-level oracles, unified console (DONE)

Acceptance: `cd reconflow && python3 -m unittest discover -s tests` → **Ran 344, OK**.
Every module below also compiles and imports with the system Python; no new dependency
was added.

| Phase | Delivered | Key files | Tests |
|---|---|---|---|
| 2 WAF circuit breaker | `WafConfig`, per-host failure window, cooldown, `429`/challenge trip, gatekeeper `/_gatekeeper/breaker` + `waf-events.jsonl` | `waf.py`, `core.py`, `gatekeeper.py`, `net.py` | `test_waf.py` |
| 2 Account survival | `Account`/`AccountStore` (0600, redacted public view), `AuthCanary` classification, `CanaryService` watch, IMAP readonly + `.eml` poller, `AuthRunner` register/login/probe/ensure/resume, `HitlQueue` | `accounts.py`, `mailbox.py`, `authflow.py` | `test_accounts.py` (16), `test_mailbox.py` (12), `test_authflow.py` (7) |
| 3 OOB | zbase32, Interactsh register/poll/RSA-OAEP+AES-CTR decrypt, 0600 state reuse, loopback listener with header redaction, correlator | `oob.py` | `test_oob.py` (8) |
| 3 Confirmers | Existing authz/XSS plus `write_bola`, `sqli_error`, `sqli_time`, `sqli_boolean`, `ssti_arithmetic`, `lfi_file_read`; `MISSING:` ⇒ INCONCLUSIVE; registry | `confirmers.py` | `test_confirmers_ext.py` (17) |
| 3 Scope adapters | nmap proxychains wrapper or explicit direct override; ffuf `-x` mandatory; Burp/Caido/MCP request validation; sanitised argv + JSONL tool evidence (0600) | `scope_tools.py` | `test_scope_tools.py` (15) |
| 4 Dashboard | token cookie, CSRF header, Origin check, path-jailed session names, JSON/multipart CSV upload, approve, severity-filtered Morning Report, hive prompt/approval proxy | `dashboard.py`, `dashboard_page.py` | `test_dashboard.py` (6) |
| CLI wiring | `accounts`, `canary`, `mailbox`, `auth`, `hitl`, `oob`, `confirm` (including `write_bola`), `scoped-tool`, `dashboard` | `cli.py` | `test_cli_new.py` (6) |
| MCP wiring | `canary_check`, `auth_run`, `oob_probe`, `verify_candidate`, `scoped_tool_plan` plus the P2-extension tools below (20 total) | `mcp_server.py` | `test_mcp_server.py` |

Design constraints kept: every target request still passes through the gatekeeper;
OOB infrastructure is the only non-target egress; fail-closed confirmers never turn a
missing instrument into PASS; the dashboard never returns the hive token to the browser.

Ports: gatekeeper `8081`, UI `8090`, dashboard `8095`, hive `8787`, crAPI `8888`,
MailHog `8025`.

## Phase 2 extension: real history, scoring, hunt plans (DONE)

Long-horizon features that used to be stubs now have complete implementations.
Acceptance: `cd reconflow && python3 -m unittest discover -s tests` → **Ran 344, OK**;
`cd kestrel-skills && .venv/bin/python -m pytest` → **54 passed**.

| Area | Delivered | Key files | Tests |
|---|---|---|---|
| TOTP | RFC 6238 base32 secret decode, HOTP/TOTP, constant-time verify with bounded window, `otpauth://` parser (issuer/account/algorithm/digits/period), secret redaction | `totp.py` | `test_totp.py` (7) |
| OAuth refresh | HTTPS-only (loopback exception), scope-gated token endpoint, body/basic client auth, refresh-token rotation, expiry skew, redacted audit log, atomic vault persist | `oauth.py`, `accounts.py`, `authflow.py` | `test_oauth.py` (10) |
| CVSS 3.1 | FIRST base + temporal arithmetic in `Decimal`, canonical metric order, severity bands, rejects v4/environmental/missing/invalid vectors | `scoring.py` | `test_scoring.py` (6) |
| SARIF 2.1.0 | rules by CWE, results, `partialFingerprints`, refuted suppression, stable order, empty-run validity, optional packet evidence verification | `sarif.py` | `test_sarif.py` (10) |
| Recon import | ffuf JSON (including `[sec,nsec]` durations, duplicates, malformed rows) and nmap XML (standard `nmaprun` DOCTYPE accepted, every other DTD rejected, web ports only, TLS/tunnel metadata), scope filter, ranking merge, `NOT_TESTED` coverage seeds | `recon_import.py` | `test_recon_import.py` (9) |
| Proxy history | Raw HTTP/HAR/Burp XML (base64 full response) /generic JSON imports, deterministic `ex-<sha256[:12]>` IDs, 0600 append, re-import dedupe, MCP stdio (line + Content-Length) and HTTP (JSON + SSE) clients, cursor pagination, safe tool discovery | `intercept.py`, `mcp_client.py` | `test_intercept.py` (16), `test_mcp_client.py` (5) |
| Chain planning | 18 chain templates (IDOR→ATO, BFLA, OAuth redirect, JWT forge, SSRF metadata, host-header reset, secrets, XSS session, SQLi, GraphQL IDOR, mass assignment, upload, traversal, CORS, cache poison, race redeem, takeover); score = impact × reachability ÷ cost with risk penalty; read-only probe, kill criteria, evidence roles | `chains.py` | `test_chains.py` (9) |
| CLI | `import-recon`, `intercept tools / pull / import`, `report sarif / cvss`, `totp`, `auth-refresh`, `hunt-plan`; `python -m reconflow.cli` entry point | `cli.py` | full suite |
| MCP | `hunt_plan`, `report_sarif`, `import_recon`, `intercept_history` (tools, pull, import); shell interpreters rejected | `mcp_server.py` | `test_mcp_server.py` |
| CI | GitHub Actions: reconflow compile + unittest on 3.11/3.12; kestrel pytest, index rebuild, bundle verify; read-only token | `.github/workflows/ci.yml` | — |

New behavior is fail-closed: an out-of-scope token URL is refused, plaintext HTTP is
refused except loopback, an MCP tool that is not listed is refused, and a capture with
zero parseable exchanges raises instead of writing an empty history.
