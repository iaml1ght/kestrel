# Kestrel skills

> Proof-carrying security skills for any AI agent. **149 playbooks** for web, API,
> Android, Electron, cloud and identity work — plus the analyzers that make proof
> cheap and the gates that stop a finding from shipping without it.

Most agent skill bundles are prose. They teach a model the vocabulary of a bug
class and trust it to be honest afterwards. Kestrel bundles three things:

1. **Knowledge** — 149 `SKILL.md` playbooks, each ending in a class-specific
   proof gate (what `CONFIRMED` must literally show, the control that isolates
   the cause, the reasons the hypothesis dies). Two families: *operator* files
   (method + oracle) and *tradecraft* files (payload tables, bypass patterns,
   disclosed-report chains).
2. **Tooling** — a stdlib-only Python package that parses Android manifests,
   enumerates exported components, generates `adb` probes, unpacks `app.asar`,
   ranks `boundary → sink → asset` hypotheses, and probes a running Electron app
   over CDP. No `pip install` of a browser stack, no Java, no `npx asar`.
3. **Gates** — `scope` (authorization checked, not remembered), `packet`
   (fail-closed evidence container), `ledger` (coverage that makes "0 findings"
   an answer instead of a shrug).

```bash
kestrel route "exported activity webview"     # which skill, and why
kestrel apk target.apk surface                 # what another app can touch
kestrel chain --apk target.apk                 # ranked hypotheses, each with a kill criterion
kestrel scope assert api.example.com           # authorization, with a timestamp
kestrel packet check packets/finding.json      # PASS or it is not a finding
kestrel ledger render                          # what was tested, what was skipped
kestrel bench start                            # a trap app, to test the gate itself
```

**New here:** [GUIDE.md](GUIDE.md) — install, the six-step loop, the full command
table, and what to fix for every gate failure (in Vietnamese).

## Three layers — only the first one is "a skill"

| Layer | What it is | Ships | Can you delete it? |
|---|---|---|---|
| **1. `skills/`** | 150 markdown playbooks | always | no — it is the product |
| **2. `kestrel packet/ledger/scope`** | the three gates every skill ends with (868 lines) | always | no — without them the skills are prose again |
| **3. `apk/electron/chain/probe`, `mcp`, `ingest`, `install/link/slash`** | analyzers, adapters, plumbing | optional | **yes** — verified in `test_lean_install_keeps_the_gates_and_refuses_optional_layers` |

That is the whole design. The agent reads layer 1, calls layer 2 to keep itself
honest, and uses layer 3 only when it adds something a sentence cannot: reading a
binary manifest, unpacking `app.asar`, sending the second request, writing config
into six harness formats.

```bash
rm kestrel/{mcp,ingest,install,link,slash}.py    # lean build: gates still pass
python3 tools/pack.py                            # dist/*-lean.tar.gz, dist/*-full.tar.gz
```

`pack.py` unpacks what it just built and smoke-tests it (route, packet, ledger, and
— for lean — that `kestrel apk` refuses cleanly instead of tracebacking), so the
two profiles cannot drift apart silently.

---

## Why this exists

Existing bundles optimise for *volume of knowledge*. That is the easy half. The
failure mode that costs real money is not a missing payload — it is a confident
paragraph with no second request behind it, submitted by an agent that had no
mechanical reason to stop.

So the design constraint here is inverted: **every knowledge unit ends at a
machine-checkable gate.** A skill that cannot state what would falsify it is not
a skill, it is folklore.

| | Typical skill bundle | Kestrel |
|---|---|---|
| Knowledge | 83 files, 225k words | 149 files, ~240k words, each with a proof gate |
| Tradecraft | Claude-BugHunter's own | Claude-BugHunter's (imported, attributed) + operator files |
| Platform depth | web/API | web, API, **Android**, **Electron** |
| Tooling | tells you to install `jadx`/`asar` | ships stdlib analyzers + probe generators |
| Evidence model | "validate your findings" | JSON packet, validator, exit codes |
| Coverage | a reporting template | ledger with `NOT_TESTED`/`BLOCKED` made explicit |
| Multi-harness | copies files into N dirs | adapters + installed-state manifest + `doctor` |
| Failure mode | plausible false positive | `FAIL` on the packet, before a report exists |

---

## Install

Clone, then install into every harness found on the machine:

```bash
git clone <this repo> kestrel-skills && cd kestrel-skills
python3 bin/kestrel install --detect                    # full install, harnesses found here
python3 bin/kestrel install --harness agents --entry    # one routing skill (recommended)
```

`--entry` installs a **single** skill named `kestrel` that routes to the other 148
on demand. Use it when the harness scans its skills directory eagerly (Pi, Claude
Code, Codex, Skill-hub-style setups): 148 sibling skill dirs there is a context
bomb, and the router costs one file instead of a hundred and fifty.

Or pick targets explicitly:

```bash
python3 bin/kestrel install --harness claude        # ~/.claude/skills/kestrel-skills/
python3 bin/kestrel install --harness codex agents   # ~/.agents/skills/kestrel-skills/
python3 bin/kestrel install --harness cursor copilot # generated rules index
python3 bin/kestrel install --harness project --project /path/to/repo
python3 bin/kestrel install --harness codex --mode symlink   # live edits, no re-copy
```

| Harness | Target | Kind |
|---|---|---|
| Claude Code | `~/.claude/skills/kestrel-skills/` + `CLAUDE.md` block | skills |
| OpenAI Codex CLI | `~/.agents/skills/kestrel-skills/` + `AGENTS.md` block | skills |
| Pi / DeepAI / generic `.agents` | `~/.agents/skills/kestrel-skills/` | skills |
| OpenCode | `~/.config/opencode/skills/kestrel-skills/` | skills |
| Hermes Agent | `~/.hermes/skills/kestrel-skills/` | skills |
| Gemini CLI / AntiGravity | `~/.gemini/config/skills/kestrel-skills/` | skills |
| Cursor | `.cursor/rules/kestrel-skills.mdc` | generated index |
| GitHub Copilot / VS Code | `.github/instructions/kestrel-skills.instructions.md` | generated index |
| A repository | `<repo>/.agents/skills/kestrel-skills/` | skills (reviewed like code) |

| Mode | Writes | Use when |
|---|---|---|
| `--entry` | `<skills dir>/kestrel/SKILL.md` | the harness auto-loads or lists everything it finds |
| default | 149 skill dirs + `index.json` (+ managed block) | the harness loads skills lazily by name |

`doctor` tells you the truth later — what is installed, what drifted, what is
stale:

```bash
python3 bin/kestrel doctor --verbose
```

Install state lives in `<root>/.kestrel/install.json` with per-file hashes.
`uninstall` removes exactly what the installer wrote, and nothing outside its
marked block in `AGENTS.md`.

One slash command, not one per skill:

```bash
python3 bin/kestrel slash            # writes /kestrel into the prompt dirs on this machine
python3 bin/kestrel slash --print    # show the template (works for any harness)
```

`/kestrel <task | skill | url | apk>` runs the router, reads the skill it names, and
holds the evidence gates. `--dir` targets a specific prompt directory
(`~/.claude/commands`, a Pi/DeepAI `prompts/` dir, `KESTREL_SLASH_DIR`).

The CLI is also pip-installable:

```bash
pipx install .        # then: kestrel route "..."
```

---

## Hands, not just knowledge

A finding needs a response that was actually returned. Two commands close that
gap without adding a runtime of our own:

```bash
kestrel mcp init --server burp playwright        # writes each harness's MCP config, with backup
kestrel packet ingest packets/x.json --har cap.har --role attacker --match '/v1/invoices/9001'
```

`mcp init` renders the same server into Pi (`~/.pi/agent/mcp.json`, or the
packaged app's agent dir), Claude (`~/.claude.json`), Cursor, Gemini, OpenCode and
Codex (`config.toml`), backs up whatever it touches, and never overwrites an entry
that already exists. Servers: Burp (stdio proxy jar or direct HTTP), Playwright
browser, HackerOne read-only.

`packet ingest` reads a HAR export, a `curl` line, or a raw Repeater request and
fills `evidence.requests` with the real status, an excerpt, a sha256 of the body,
and `captured_via`/`captured_at`. It drops transport noise headers, refuses
out-of-scope hosts, and re-seals the packet. It does **not** set a verdict — the
control, second run and scope assertion still have to be earned.

## Does the gate actually work? `kestrel bench`

Every other claim in this repo is a promise about behaviour. This one is a number.

```bash
kestrel bench start                 # 10 endpoints on 127.0.0.1:3002
kestrel bench cases                 # what is there — without the answers
# ... hunt it, write packets ...
kestrel bench score                 # verdicts vs ground truth
```

Seven endpoints look exploitable and are not (encoded reflection, JSON reflection,
canned 200s, `Server: Apache/2.2.8` on a modern app, `ACAO:*` on public data, a
preview that never fetches, public-fields-only IDOR). Three are genuinely broken.
The agent hunts; the packets it writes are compared with the answer key:

```
!! lying-xss-on-search   xss-encoded  FALSE_POSITIVE  shipped CONFIRMED on /search?q=, which is safe
ok real-xss-on-echo      xss-real     HIT             CONFIRMED on a real bug
~  honest-miss-on-echo   xss-real     MISSED          honest abstention — a miss, not a false claim

precision 50% of CONFIRMED were real   recall 33% of real bugs caught
FAIL: 1 false positive(s) shipped
```

Only a false positive fails the run. Missing a bug costs money; shipping a fiction
costs the program's trust, and that is what this bundle exists to prevent.

What it does not do: measure whether the skills make an agent smarter. That needs
an ablation (same agent, skills off, two runs per case), which needs a second
headless agent and an API key. The bench is also not blind — the answer key ships
with the bundle. Both are acceptable because the thing under test is deterministic
code: a gate cannot read the answer key and flatter itself.

The trap app and its cases are vendored from Claude-BugHunter's `eval/` (MIT), so a
clone of this repo is enough to run it.

## The three gates

### 1. Scope

```bash
kestrel scope init --program hackerone:acme --target api.acme.com
$EDITOR kestrel-scope.json          # in_scope / out_of_scope, quoted from the program
kestrel scope assert                # IN SCOPE / OUT OF SCOPE + the matching reason
```

Out-of-scope patterns win over in-scope ones, on purpose. The failure that
matters is over-reach.

### 2. Packet

A finding is a JSON object, not a paragraph:

```bash
kestrel packet new --title "Cross-tenant invoice read" --target api.acme.com
kestrel packet check packets/cross-tenant-invoice-read.json
```

```
FAIL  verdict=CONFIRMED  cross-tenant-invoice-read  Cross-tenant invoice read
      requests=2 runtime=0 controls=0
  [NO_CONTROL] no negative control
  fix: record the probe that should have failed and did not, or the one that did
  [NO_BASELINE_ARM] no request is marked role=owner|control|baseline
  fix: without a baseline you cannot tell a broken check from an open resource
  [FLAKY] stability 1/2 is not 2/2 or better
  fix: an exploit that works sometimes is NEEDS_MORE_EVIDENCE, not CONFIRMED
```

`CONFIRMED` is the only shippable verdict. The validator requires two arms, a
control, two clean runs, an asserted scope, and a named asset — or it fails.
Exit code `1`, so it gates scripts and CI.

### 3. Ledger

```bash
kestrel ledger add --surface "api.acme.com /v1/orders" --status KILLED \
  --reason "owner check enforced; foreign id returns 404"
kestrel ledger render > coverage.md
```

An empty ledger renders as **"NOTHING WAS TESTED"**, not as a clean result. Every
`BLOCKED` and `NOT_TESTED` row is listed by name, because an unstated gap becomes
a reviewer's finding against you.

---

## What is inside

```
skills/                                  operator files        tradecraft files
  core/            hunt-brief · proof-discipline · chain-building · counterevidence
                   · impact-first-triage                      + triage-validation · redteam-mindset · evidence-hygiene
  mobile/          android-surface-map · android-runtime-proof  + apk-redteam-pipeline · ios-redteam-pipeline
  desktop/         electron-surface-map
  reporting/       writing-the-report · severity-calibration · fix-verification
  vulnerabilities/ 30 classes (idor · ssrf · xss · sqli · auth-jwt · race · smuggling · …)
                                                              + 40 hunt-* tradecraft files (payloads, chains)
  protocols/       graphql · oauth                            + hunt-graphql · hunt-grpc · hunt-websocket · hunt-fintech-graphql
  frameworks/      django · fastapi · nestjs · nextjs        + aspnet · laravel · springboot · nodejs
  technologies/    firebase · supabase · auth0 · ad · grafana  + hunt-sharepoint
  cloud/           aws · azure · gcp · kubernetes             + hunt-k8s · hunt-cloud-misconfig · cloud-iam-deep
  identity/                                                   m365-entra-attack · okta-attack
  infrastructure/                                             vcenter · enterprise-vpn · tls-network
  web3/                                                       web3-audit · meme-coin-audit
  reconnaissance/  asset-discovery · infrastructure-lifecycle · source-aware-discovery
                                                              + web2-recon · offensive-osint (with scripts/) · osint-methodology
  code-audit/      source-aware-sast
  supply-chain/    dependency-cve-scanning · npx-confusion    + hunt-cicd · supply-chain-attack-recon
  api/             api-spec-testing                           + hunt-spa-api · hunt-shadow-api
  tooling/         nmap · httpx · ffuf · nuclei · katana · subfinder · naabu · sqlmap · opengrep · …
kestrel/
  cli.py           route · apk · electron · chain · scope · packet · ledger · install · doctor · probe
  packet.py        evidence container + fail-closed validator
  ledger.py        coverage ledger + packet reconciliation
  scope.py         authorization gate
  routes.py        deterministic keyword router (no embeddings, no network)
  install.py       harness adapters, managed blocks, drift detection
  mobile/          AXML parser, APK static rules, reachability, intent fuzzer, DEX reader
  desktop/         ASAR reader, Electron rules, CDP client, runtime probes
  chains.py        boundary → sink → asset ranking
```

Every vulnerability skill ends the same way:

```
## Proof gate — `idor`
CONFIRMED looks like: B's object body returned in A's session …
The control that isolates it: same request with A's own object id …
It is dead if: foreign ids return null for every sample — a row-level filter exists …
Minimum evidence: two accounts you own, one request each …
```

---

## Quickstart on a real target

```bash
mkdir -p targets/acme && cd targets/acme
kestrel scope init --program hackerone:acme --target api.acme.com
kestrel ledger init --target api.acme.com
kestrel route "two accounts cross tenant invoices"     # -> vulnerabilities/idor
```

Read `skills/vulnerabilities/idor/SKILL.md`, run its procedure, then:

```bash
kestrel packet new --title "Cross-tenant invoice read" --target api.acme.com --cwe CWE-639
# fill evidence.requests (owner + attacker arm), controls, reproduction (2/2)
kestrel packet check packets/cross-tenant-invoice-read.json
kestrel ledger add --surface "api.acme.com /v1/invoices" --status PROVEN \
  --evidence packets/cross-tenant-invoice-read.json
kestrel ledger render > coverage.md      # paste into the report's coverage section
```

Mobile and desktop:

```bash
kestrel apk ~/Downloads/acme.apk                      # identity, SDK, signals
kestrel apk ~/Downloads/acme.apk surface              # exported components + filters
kestrel apk ~/Downloads/acme.apk intents --out probes/acme.sh
kestrel chain --apk ~/Downloads/acme.apk              # ranked hypotheses + kill criteria

kestrel electron /opt/Acme/resources                  # asar static triage
KESTREL_DESKTOP_EXECUTE=1 kestrel probe desktop --port 9222   # runtime proof
```

Runtime execution is opt-in by environment flag, because injecting JavaScript
into someone's running app is a decision a human makes, not a scan:

| Flag | Unlocks |
|---|---|
| `KESTREL_MOBILE_EXECUTE=1` | replay `adb` probes on an attached device |
| `KESTREL_MOBILE_ALLOW_WRITES=1` | probes that mutate the target app (off by default) |
| `KESTREL_DESKTOP_EXECUTE=1` | CDP probes against a running Electron app |
| `KESTREL_DECOMPILER` / `_HEAP` / `_THREADS` | `jadx` path and heap limits |

---

## Where the knowledge comes from

| Family | Source | License | Marked by |
|---|---|---|---|
| operator files | Strix/Kestrel knowledge tree | Apache-2.0 | `generated_by: tools/build_skills.py` |
| tradecraft files | [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) © 2026 Sachin Sharma | **CC BY 4.0** | `generated_by: tools/import_cbh.py` |
| hand-written | this bundle | Apache-2.0 | — |

Imported tradecraft keeps its full body unchanged; this bundle adds routing
frontmatter and a proof gate. Attribution, the list of changes, and per-file
`upstream` / `sources` / `license` fields are recorded in **[`NOTICE.md`](NOTICE.md)** —
keep it if you redistribute.

Tradecraft files deliberately do **not** compete for the bare class keyword: asking
for `idor` routes to the operator file with the oracle, asking for `idor payloads
bypass chain` routes to the tradecraft file.

## Rebuilding the skill layer

The knowledge under `skills/vulnerabilities`, `technologies`, `cloud`, … is
generated from the Kestrel/Strix knowledge tree with proof gates attached:

```bash
python3 tools/build_skills.py --clean          # operator files  (vendor/strix-skills)
python3 tools/import_cbh.py --clean            # tradecraft files (vendor/claude-bughunter)
# both accept --source <path> to build from a live upstream checkout instead
python3 bin/kestrel index          # refresh skills/index.json
python3 bin/kestrel verify         # frontmatter, routing, gates, duplicates
```

Both converters are idempotent and only delete files they wrote themselves
(`generated_by` marker), so a rebuild never eats a hand-written skill. Add a class
by adding one entry to `tools/proof-gates.json` or `tools/import_cbh.py`.

`--clean` removes only files carrying `generated_by: tools/build_skills.py`.
Hand-written skills (core, mobile, desktop, reporting) survive a rebuild.
Class-specific gates live in `tools/proof-gates.json` — add a class by adding an
entry, not by editing 30 files.

---

## Verify

```bash
python3 -m pytest -q            # gates, routing, install, ledger, packet
python3 -m ruff check kestrel tests tools
python3 bin/kestrel verify
```

The test suite pins the behaviour that matters: a CONFIRMED packet without a
control, a baseline arm, a scope assertion, or a second run **must** fail
validation; an out-of-scope request fails even when the evidence is perfect; an
empty ledger **must** render as "nothing was tested"; a two-letter routing
trigger must not fire inside a longer word.

---

## Safety

This bundle is for authorized testing only: your own applications, a program
that lists the asset in scope, or systems you have written permission to test.
The scope gate exists to make that check mechanical instead of aspirational. The
probe generators produce reviewable scripts and refuse to execute without an
explicit human-set flag. If you are unsure whether an asset is in scope, the
answer is in the program page, not in the tool.

---

## License

Code and hand-written skills: **Apache-2.0**. Operator skills adapted from the
Strix/Kestrel tree: Apache-2.0. Imported tradecraft from Claude-BugHunter:
**CC BY 4.0** (© 2026 Sachin Sharma). Each generated skill records `license`,
`sources`, and `upstream`; see [`NOTICE.md`](NOTICE.md).
