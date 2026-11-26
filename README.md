# kestrel-hunt

Proof-carrying hunt loop: scope-gated recon, one egress, and a packet gate that
fails closed. Merged from kestrel-skills + reconflow, with the good parts of nine
public tools read (not vendored into the code) as design input.

## Layout

| Path | What it is | Kind |
|---|---|---|
| `reconflow/` | scope, gatekeeper proxy, 8-stage recon, bridge, confirmers, browser XSS | Python 3.11+ stdlib (browser check needs the `browser` extra) |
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

Only `GET` is wired today; POST/PUT arms (and their CSRF quirks) are not. Tokens stay server-side; the page only sees `eyJhbG…XyZ1`. The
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

## Tests

```bash
cd reconflow && python3 -m unittest discover -s tests   # 148
cd ../kestrel-skills && .venv/bin/python -m pytest      # 54
```

## Optional apps

Caido (plugin package in `vendor/`) and Burp Suite are UI layers for reading
traffic. Neither is imported by the code; both are optional.
