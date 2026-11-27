# reconflow

A scope-gated recon pipeline for **authorised** bug bounty and penetration-test
engagements. Python 3.11+, no third-party runtime dependencies.

Most public recon automation is a bash pipeline that will happily scan whatever
you point it at. reconflow makes the engagement scope an *executable control*:
every network operation passes through one allow list, and the tool refuses to
start without an explicit authorisation attestation.

## Safety model

| Control | Behaviour |
|---|---|
| Fail closed | An empty `scope.include` is a config error, not "everything". |
| Authorisation gate | `program.authorized = false` makes `run` exit 2 before any socket opens. |
| Redirect re-check | Redirects are manual; each hop is re-validated, so an in-scope host cannot bounce you out of scope. |
| Private address block | `resolve` drops any host that only resolves to non-global addresses unless `scope.allow_private = true`. |
| Exclusions win | `scope.exclude` always beats `scope.include`. |
| No shell | External tools are executed from argument lists, never a shell string. |
| Narrow scanning | `nuclei` runs only `tech`, `exposure`, `misconfig` by default, with intrusive/fuzz/brute-force/DOS/default-login excluded. |
| Redaction | Secret-shaped strings are truncated in reports and JSONL. |

## Install

```bash
cd reconflow
pip install -e .
```

Optional external binaries are auto-detected and skipped when missing:
`subfinder`, `httpx` (ProjectDiscovery), `katana`, `nuclei`, `gau`.
Everything else works without them.

## Quickstart

```bash
reconflow init --path scope.toml
# edit scope.toml: set [scope] include, then set authorized = true
reconflow scope --config scope.toml --host app.example.com   # dry-run the allow list
reconflow run   --config scope.toml
```

Useful variants:

```bash
reconflow run --config scope.toml --passive-only      # OSINT sources only, no packets to the target
reconflow run --config scope.toml --stages passive resolve probe
reconflow run --config scope.toml --quiet
```

## Scope syntax

| Entry | Matches |
|---|---|
| `example.com` | the apex and every subdomain |
| `*.example.com` | subdomains only (not the apex) |
| `exact:api.example.com` | that host only |
| `203.0.113.10` | that address |

## Stages

| Stage | What it does |
|---|---|
| `passive` | `subfinder` plus certificate transparency (`crt.sh`), always including the listed apex |
| `resolve` | DNS resolution, wildcard/dead filtering, public-address gate |
| `probe` | `httpx` JSON mode when available, stdlib HTTP fallback, title/server/tech fingerprint |
| `urls` | `katana`, `gau`, `robots.txt` and `sitemap.xml` harvesting |
| `js` | fetches script bundles, extracts endpoint paths, absolute URLs and secret-shaped strings |
| `chain` | read-only credential harvest + auth-differential replay (see below) |
| `scan` | `nuclei` with the narrow tag set above |
| `persist` | writes SQLite state, computes the delta, emits the ranked report |

## Chaining: auth differentials

`chain` is the only stage that combines two discoveries, and it stays read-only.

1. **Harvest** - GET every endpoint discovered so far (JS paths, robots, sitemap)
   and look for named credential fields: `hostKey`, `apiToken`, `secretKey`, ...
   The field name must end in key/token/secret/password and the value must look
   like a token. Hits appear in the report as `cred:<field>`.
2. **Replay** - for each credential, GET a same-host endpoint anonymously, then
   again with `Authorization: Bearer <value>` (falling back to `X-Api-Key`).
   Only `401/403 -> 2xx` is recorded, at most three hits per credential.

Hard rules: GET only, never POST. A credential is never sent to a host other than
the one that served it. The stage is capped by `chain.max_requests` (default 40).

The shape this catches is the common one: a public config endpoint leaks a host
key, and that key turns out to be a working Bearer token on the API next to it.
What it cannot do is invent endpoints it never saw - discovery still has to find
the API surface first.

## Output

```
recon-out/
  report-<run>-<stamp>.md     ranked markdown report
  report-<run>-<stamp>.jsonl  machine-readable assets, urls, findings, secrets
  reconflow.log               JSONL run log
```

`state.db` (SQLite, WAL) keeps every run. The delta between runs is the point:
**new assets are the highest-signal finding in recon**, and a changed title or
status on an admin panel is a lead worth chasing.

## Extending

* **Fingerprint**: add a `(name, needle)` pair to `BODY_SIGS` in `techdb.py`, or a
  `(name, header, needle)` triple to `HEADER_SIGS`.
* **External tool**: add a function to `adapters.py` returning a `ToolResult` with
  `parsed` filled in, then call it from a stage.
* **Stage**: add `stage_<name>` to `Pipeline`, append the name to `STAGE_ORDER`;
  `_timed` handles logging, timing and error isolation automatically.

## Tests

```bash
python3 -m unittest discover -s tests -t . -v
```

344 tests cover scope matching, authorisation refusal, private-address blocking,
redirect escape attempts, state diffing, credential harvest, read-only replay,
WAF/account survival, OOB and low-level confirmers, recon import, MCP history,
TOTP/OAuth, CVSS/SARIF, hunt planning, dashboard auth and a stubbed end-to-end run.

## Known limitations

* Scope entries cannot carry a port, so a lab server on `:8080` is not addressable.
* `resolve` and `fetch` resolve DNS independently; a rebinding attacker could in
  principle change the answer between the two. The address gate is a guard rail,
  not a sandbox.
* No JavaScript rendering: SPA routes that only exist at runtime are under-collected.
* `chain` only replays against endpoints it already discovered; it does not wordlist
  or guess paths, and it never mutates state (no POST/PUT/DELETE).
* The automatic UI triangle is read-only. Write BOLA needs an explicit
  `reconflow confirm` input with `write_bola` and four recorded arms (owner before,
  attacker write, owner after, unauthenticated control); it is not auto-fired.
* OOB needs Interactsh or `reconflow oob serve`; without a listener the verdict is
  `INCONCLUSIVE` by design.
* Burp/Caido in-app scope/filter import is GUI-first. `scope-sync` writes
  `burp-scope.json` and `caido-scope.json`; proxy history can be pulled through MCP,
  but the final in-app import click is the operator's.
* SQLite is single-writer; do not run two engagements against the same `state.db`.

## Legal

Run this only against assets you own or are explicitly authorised to test, inside
the published scope of a program. The authorisation gate is there to stop
accidents, not to grant permission. The operator is responsible for every packet
sent.
