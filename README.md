# kestrel-hunt

Proof-carrying hunt loop: scope-gated recon, one egress, and a packet gate that
fails closed. Merged from kestrel-skills + reconflow, with the good parts of nine
public tools read (not vendored into the code) as design input.

## Layout

| Path | What it is | Kind |
|---|---|---|
| `reconflow/` | scope, gatekeeper proxy, 8-stage recon, bridge, confirmers, browser XSS, WAF breaker, account survival, OOB, scoped tools, dashboard | Python 3.11+ stdlib (browser check needs the `browser` extra) |
| `kestrel-skills/` | 151 playbooks + the three gates (`packet`, `ledger`, `scope`) + trap bench | skill bundle + Python gates |
| `docs/` | `ARCHITECTURE.md`, `PLAYBOOK-OPERATIONS.md`, `SCOPE-AND-GATES.md` | docs |
| `sandbox/` | Docker: runner with exactly one way out (the gatekeeper) | config |
| `lab/` | 10 packets on the trap app, replayable anytime | self-test |
| `vendor/clonegit/` | 9 reference repos, shallow, SHAs in `MANIFEST.json`, read-only | clones |
| `vendor/drift-1.0.0.zip` | built Caido plugin package | artefact |
| `prompts/` | the prompts that built this, per step | docs |
| `PROGRESS.md` | what is done, what was measured, what is still open | state |

## Quick start

```bash
# 1. a target, scope first, authorisation off
mkdir -p targets/<program> && cd targets/<program>
../../reconflow/bin/reconflow init --path scope.toml
$EDITOR scope.toml                                      # include/exclude quoted from the program page
../../reconflow/bin/reconflow scope --config scope.toml --host <in-scope>   # ALLOWED
../../reconflow/bin/reconflow scope --config scope.toml --host x.<in-scope> # DENIED, exit 3

# 2. flip authorized = true, generate the derived scope files, open the proxy
../../reconflow/bin/reconflow scope-sync --config scope.toml --out .
../../reconflow/bin/reconflow gatekeeper --config scope.toml --port 8081 --log exchanges.jsonl

# 3. recon, then a ranked queue
../../reconflow/bin/reconflow run --config scope.toml
../../reconflow/bin/reconflow recon-to-kestrel --report recon-out/report-<run>.jsonl --exchanges exchanges.jsonl --out .

# 4. one queue row at a time: attacker / owner / control, then two gates
../kestrel-skills/bin/kestrel packet check packets/<id>.json
../../reconflow/bin/reconflow verify-packet --packet packets/<id>.json --exchanges exchanges.jsonl

# 5. or drive the same triangle from a browser instead of typing
../../reconflow/bin/reconflow ui --config scope.toml --target http://127.0.0.1:8888 \
  --proxy http://127.0.0.1:8081 --exchanges exchanges.jsonl --packets packets \
  --ledger coverage.json --kestrel-bin ../../kestrel-skills/bin/kestrel --port 8090
```

## The UI is a control surface, not a shortcut

`reconflow ui` runs the identical machinery: every request goes through the gatekeeper
(so it is logged and scope-enforced), and the packet is built from the *recorded* exchange
bytes rather than from what the browser shows. Gates run the real `kestrel packet check`
and the real verifier — the page never decides PASS on its own.

It refuses to degrade: with the proxy down the run button is dead, because unlogged traffic
is not evidence.

Any authenticated **GET** endpoint works: paste its path with `{ID}` where the object id goes,
paste the victim's id, and pick the control shape (`cùng dạng` is the default — a random 24-char id against
a Mongo ObjectID, a random uuid against a uuid). A wrong-shaped control makes the app answer 400
and the control proves nothing, so the shape is preserved rather than invented.

Control tightness is not just "not 200": a 200 with an empty body, or a 200 whose body is
identical to the resource, fails the control — that is the blanket-200 false positive. A 200
with a *different* body passes but says so, because only you can judge it.
Match mode defaults to dropping volatile values (keys like `created_at`, timestamps, uuids,
long numbers) so a clock field cannot fake INCONCLUSIVE. The stored excerpt is never
normalised, so `verify-packet` still compares raw bytes.

The quick UI flow wires authenticated `GET`; POST/PUT/BOLA arms are available through `reconflow confirm` and the MCP `verify_candidate` tool. Tokens stay server-side; the page only sees `eyJhbG…XyZ1`. The
"thử sửa 1 ký tự" button re-runs the verifier on a deliberately corrupted packet and must
turn red, which proves the excerpt is pinned rather than trusted.

## Rules that are enforced, not requested

- Out of scope → `451`, no socket opened.
- Bare `host.tld` is exact; `*.host.tld` is subdomains only.
- Three arms and one negative control, or the packet is not `CONFIRMED`.
- One edited character in an excerpt fails `verify-packet`.
- No browser ⇒ XSS is `INCONCLUSIVE`, never `PASS`.

## Re-measure the gates

```bash
cd kestrel-skills && ./bin/kestrel bench start --port 3002
cd .. && (cd reconflow && python3 -m reconflow gatekeeper --config ../lab/scope.toml --port 8090 --log ../lab/exchanges.jsonl &)
cd lab && python3 hunt_bench.py http://127.0.0.1:8090
../kestrel-skills/bin/kestrel bench score --dir packets   # must stay: 0 false positives
```

## Autonomous orchestration (CSV scope + Hive + MCP)

Control `kestrel-hunt` and a local `hive` daemon (`http://127.0.0.1:8787`) from any MCP client (Antigravity, DeepAI, Claude Desktop, Cursor):

```bash
# 1. Import a HackerOne / Bugcrowd / Intigriti / YesWeHack scope CSV (always authorized = false)
./reconflow/bin/reconflow scope-import --csv scope.csv --program acme --out targets/acme

# 2. Generate a Morning Report (CONFIRMED by severity, SUSPECT, HYPOTHESIS, BLOCKED, KILLED + live hive)
./reconflow/bin/reconflow digest --session targets/crapi \
  --kestrel-bin ./kestrel-skills/bin/kestrel --hive-url http://127.0.0.1:8787

# 3. Register bin/kestrel-mcp as an MCP stdio server in your AI app
```

```json
{
  "mcpServers": {
    "kestrel": {
      "command": "/home/light/Downloads/work/Personal/hacker/pentest/kestrel-hunt/bin/kestrel-mcp"
    }
  }
}
```


## Auto-auth and survival (phase 2)

Bots that die at login are useless overnight. The vault, canary and mail poller keep
two accounts alive without putting secrets in prompts or reports:

```bash
# Account vault (0600, secrets redacted on every read path)
./reconflow/bin/reconflow accounts add --slot primary --email hunter@lab.test --password-stdin
./reconflow/bin/reconflow accounts list

# Detect a dead session: 401 / login redirect / login form => EXPIRED, exit 1
./reconflow/bin/reconflow canary --config targets/acme/scope.toml \
  --proxy http://127.0.0.1:8081 --url primary=https://app.example.test/account \
  --alive-marker "Sign out" --event-log canary.jsonl

# HITL CAPTCHA queue: list, approve, then replay the flow with the answer
./reconflow/bin/reconflow hitl list
./reconflow/bin/reconflow hitl approve --id <id> --answer 123456
./reconflow/bin/reconflow auth --config targets/acme/scope.toml --profile auth.json \
  --base-url https://app.example.test --action ensure --slots primary secondary \
  --proxy http://127.0.0.1:8081 --mail-file-dir inbox
```

`auth.json` is a small state machine (`register`/`login`/`probe` steps, CSRF field,
mail wait). `mailbox` is read-only IMAP (`BODY.PEEK[]`, `readonly=True`) or offline
`.eml` files; it never marks mail as seen. A missing CAPTCHA answer or a missing
listener is `INCONCLUSIVE`, never a silent pass.

## OOB and low-level confirmers (phase 3)

```bash
# Loopback OAST listener for SSRF / blind RCE / blind SQLi in a lab
./reconflow/bin/reconflow oob serve --host 127.0.0.1 --port 9099 --log oob.jsonl

# Interactsh: register saves a 0600 state file (key + correlation id + token),
# then poll reuses it and decrypts callbacks; --deregister releases the id
./reconflow/bin/reconflow oob register --server https://oast.pro
./reconflow/bin/reconflow oob poll --timeout 120 --json

# Fail-closed confirmers: authz matrix, BOLA write, error/time/boolean SQLi,
# SSTI arithmetic, LFI file read. Missing instrument => INCONCLUSIVE.
./reconflow/bin/reconflow confirm --input arms.json

# Scope adapters: nmap is proxychains-wrapped or explicitly --allow-direct;
# ffuf requires -x proxy. Burp/Caido/MCP requests are validated, not assumed.
./reconflow/bin/reconflow scoped-tool --config targets/acme/scope.toml nmap \
  --target app.example.test --ports 80,443 --proxy http://127.0.0.1:8081
./reconflow/bin/reconflow scoped-tool --config targets/acme/scope.toml ffuf \
  --url https://app.example.test/FUZZ --wordlist words.txt \
  --proxy http://127.0.0.1:8081
./reconflow/bin/reconflow scoped-tool --config targets/acme/scope.toml validate \
  --method POST --url https://app.example.test/api/orders --proxy http://127.0.0.1:8081
```

## Unified dashboard (phase 4)

One localhost console replaces tab-hopping between session CSV upload, approvals and
the Morning Report:

```bash
export RECONFLOW_DASHBOARD_TOKEN="$(openssl rand -hex 24)"
./reconflow/bin/reconflow dashboard --sessions-root targets --port 8095 \
  --require-token --hive-url http://127.0.0.1:8787
```

Open `http://127.0.0.1:8095`, paste the token, then: upload a HackerOne/Bugcrowd CSV
(stored as `authorized=false`), approve it after human review, and read the Morning
Report filtered CRITICAL→INFO. Prompt and Approval Queue panels proxy to hive through
the server, so the hive token never reaches the browser. The page is token-gated,
CSRF-header checked, path-jailed and CSP-locked; it renders with `textContent` only.

## Real traffic in, ranked chains out (P2 extension)

The long-horizon stubs are now real: pull Burp/Caido history over MCP, import the
tools you already ran, and produce a deterministic hunt plan instead of a flat list.

```bash
# Discover history-capable MCP tools (read-only; no target traffic)
./reconflow/bin/reconflow intercept tools \
  --command npx -y burp-mcp-server --json

# Pull through MCP, follow cursor pagination, write 0600 JSONL + dedupe on re-pull
./reconflow/bin/reconflow intercept pull --session targets/acme \
  --command npx -y burp-mcp-server --tool get_proxy_history --max-pages 20

# Or import a HAR / Burp XML / generic proxy export / raw HTTP capture
./reconflow/bin/reconflow intercept import --session targets/acme --input capture.har

# Merge ffuf + nmap output into the ranking and coverage ledger
./reconflow/bin/reconflow import-recon --session targets/acme \
  --config targets/acme/scope.toml --ffuf ffuf.json --nmap nmap.xml

# 18 chain templates -> score, cost, risk, read-only probe, kill criteria
./reconflow/bin/reconflow hunt-plan --session targets/acme \
  --config targets/acme/scope.toml --top 12
```

Every MCP command is operator-supplied and validated; an unlisted history tool is
refused, and re-import is idempotent (`ex-<sha256[:12]>`). Out-of-scope rows are
dropped before ranking, and an unparseable capture raises instead of writing an empty
history.

## Scoring, SARIF, TOTP and OAuth refresh

```bash
# Canonical CVSS v3.1 (base + temporal); v4/environmental vectors are refused
./reconflow/bin/reconflow report cvss CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H

# SARIF 2.1.0 for CI/code scanning; --verify binds each result to exchanges.jsonl
./reconflow/bin/reconflow report sarif --session targets/acme --verify

# RFC 6238 code from a base32 secret or an otpauth:// provisioning URI
./reconflow/bin/reconflow totp --otpauth "otpauth://totp/Acme:alice?secret=..." --json

# Refresh expired OAuth tokens for one slot or every slot with a refresh_token
./reconflow/bin/reconflow auth-refresh --config targets/acme/scope.toml --all --force
```

Token endpoints must be HTTPS (loopback HTTP is allowed for labs) and in scope.
Refresh tokens rotate; secrets stay in the 0600 vault and are redacted from every
public view and event log.

## Tests

```bash
cd reconflow && python3 -m unittest discover -s tests   # 342
cd ../kestrel-skills && .venv/bin/python -m pytest      # 54
```

CI runs the reconflow suite on Python 3.11 and 3.12, then runs the kestrel pytest,
index and bundle-verify jobs.

## Optional apps

Caido (plugin package in `vendor/`) and Burp Suite are UI layers for reading
traffic. Neither is imported by the code; both are optional.
