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

- reconflow tests: **95** (baseline before step 4 was 50)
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

- Caido/Burp plugin install was not driven from the CLI (both are GUI-first, no
  `PATH` binary): `caido-scope.json` / `burp-scope.json` are generated and
  unit-tested, and `build/drift/dist/drift.zip` builds (2.5M), but the in-app filter step is
  still a manual import.
- `oob_callback` needs a listener the operator runs; without one the verdict is
  `INCONCLUSIVE` by design.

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
- Known regression risk documented: only `GET` is wired, so a POST-only object stays
  `INCONCLUSIVE`.
