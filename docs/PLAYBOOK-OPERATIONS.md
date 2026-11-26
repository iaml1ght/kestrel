# Playbook operations

How to actually run a hunt. Commands are copy-paste; each block ends with the
check that says whether it worked.

Working directory for all of this: the engagement folder (`targets/<program>/`).

## 0. One-time setup

```bash
mkdir -p targets/<program> && cd targets/<program>
reconflow init --path scope.toml
$EDITOR scope.toml                      # [program] authorized=true, [scope] include
reconflow scope --config scope.toml
reconflow scope-sync --config scope.toml --out .
mkdir -p recon captures packets reports
```

Expected: `authorized : True`, `scope hash : <16 hex>`, four generated scope files.

## 1. Start the proxy you will live in

```bash
reconflow gatekeeper --config scope.toml --port 8081 --log exchanges.jsonl
```

Point the browser or client at `http://127.0.0.1:8081`. Two consequences worth
knowing:

- anything out of scope returns **451** and never leaves the machine;
- every forwarded exchange is appended to `exchanges.jsonl` with a
  `response_sha256`, and the response carries `X-Gatekeeper-Exchange-Id`.

Browse the app by hand for 10 minutes before any automation: register, log in,
create, edit, export. That traffic is the cheapest evidence you will ever get.

## 2. Recon

```bash
reconflow run --config scope.toml
```

Read `recon-out/report-*.md` — not the JSONL — then check idempotence:

```bash
reconflow run --config scope.toml     # delta should be 0 new assets
```

If the second run invents assets, fix state before continuing. A crawler that is
not idempotent makes the weekly loop useless.

## 3. Build the queue

```bash
reconflow recon-to-kestrel \
  --report recon-out/report-<run>.jsonl \
  --exchanges exchanges.jsonl \
  --out . --target <program>
```

Output: `coverage.json` (all `NOT_TESTED`), `priority-ranking.json`, and a printed
hunt queue. Work top-down. `score` already weights delta, auth/authz, method,
parameterisation and auth-differential.

## 4. Work one row

```bash
kestrel route "GET /api/v1/invoice?<token> next-app"
kestrel show idor
```

Read the operator half first. Write the hypothesis in one line, then run the
cheapest probe that can kill it.

Three arms, captured through the gatekeeper:

```bash
curl -sS -H "Authorization: Bearer $ATTACKER" "https://tld/api/v1/invoice?id=7" -D /tmp/a.h
curl -sS -H "Authorization: Bearer $OWNER"    "https://tld/api/v1/invoice?id=7" -D /tmp/o.h
curl -sS                                       "https://tld/api/v1/invoice?id=7" -D /tmp/c.h   # control
```

Grab the `X-Gatekeeper-Exchange-Id` from each response header — that is what you
will cite later, not the URL.

For XSS, prefer the browser verdict — markup survival and execution are different facts:

```python
from reconflow.xss import verify_xss, playwright_navigator
result, payload = verify_xss("https://tld/echo?msg=", navigator=playwright_navigator("http://127.0.0.1:8081"))
print(result.verdict, result.claims)   # PASS/FAIL/INCONCLUSIVE, plus the payload sent
```

Decide with the library, not with vibes:

```bash
python3 - <<'PY'
import json
from reconflow.confirmers import Arm, authz_matrix
rows = {i: json.loads(l) for i, l in ((r["id"], r) for r in map(json.loads, open("exchanges.jsonl")))}
def arm(name, ex_id):
    r = rows[ex_id]
    return Arm(name=name, url=r["url"], status=r["status"], body=r["response_body"], http_exchange_id=ex_id)
res = authz_matrix(arm("owner", "$OWNER_ID"), arm("attacker", "$ATTACKER_ID"), arm("control", "$CTRL_ID"))
print(res.verdict, res.reasons)
PY
```

`PASS` → packet. `FAIL` → read the reason (`ATTACKER_DENIED`, `CONTROL_NOT_DENIED`,
`BODY_DIVERGES`) and either fix the probe or write `KILLED`.

## 5. Packet and the two gates

```bash
kestrel packet ingest packets/<id>.json --har captures/<id>.har --role owner
kestrel packet ingest packets/<id>.json --har captures/<id>.har --role attacker
kestrel packet seal  packets/<id>.json
kestrel packet check packets/<id>.json                        # completeness
reconflow verify-packet --packet packets/<id>.json --exchanges exchanges.jsonl   # bytes
reconflow verify-packet --packet packets/<id>.json --exchanges exchanges.jsonl \
         --config scope.toml --replay                         # + stability 2/2
```

Exit codes: `0` pass, `1` fail. Messages are actionable on purpose:

| Message | Meaning | Fix |
|---|---|---|
| `EXCERPT_MISMATCH` | excerpt not an exact substring of the recorded body | re-ingest from HAR, do not retype |
| `UNKNOWN_EXCHANGE_ID` | id not in proxy history | capture again through the gatekeeper |
| `MISSING_EXCHANGE_ID` | hand-written evidence | add the id from the response header |
| `SHA256_MISMATCH` | body changed after capture | re-capture |
| `NO_REQUEST_EVIDENCE` | empty `evidence.requests` | ingest at least one arm |

## 6. Coverage and report

```bash
kestrel ledger reconcile
kestrel ledger render > coverage.md
```

Report from packet fields only. Every number, status, endpoint and excerpt is
copied, not remembered. Then loop:

```bash
reconflow run --config scope.toml     # weekly, or on release
reconflow recon-to-kestrel --report recon-out/report-<new>.jsonl --exchanges exchanges.jsonl --out .
```

Only the delta enters the queue; `coverage.json` keeps `PROVEN`/`KILLED` intact, so
you never re-hunt a dead surface.

## 7. When to switch modes

| Situation | Mode |
|---|---|
| authz / IDOR / business logic | proxy + agent reading traffic (default) |
| open-source target with repo access | white-box: read code first, then probe (shannon-style) |
| one locked asset, budget approved | sandbox full-auto (`sandbox/docker-compose.yml`) |
| broad wildcard scope, no accounts | recon only — do not burn tokens on blind probing |

## 8. Stop conditions (write these in `notes.md` before starting)

- blast radius: no `DELETE`, no payment, no email to third parties unless the
  program allows it;
- rate: never above `[rate_limit] requests_per_second`, ever, including replays;
- depth: three arms and one replay per candidate, then decide;
- time: if two hours produce no candidate above `score 60`, report the coverage
  and stop — silence is a result.
