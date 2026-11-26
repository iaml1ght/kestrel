---
name: chain-building
description: Turn disconnected observations into ranked, falsifiable attack paths. Covers the boundary to sink to asset model, scoring by (impact x likelihood) / cost, writing kill criteria before the probe, and chain templates for web, API, Android and Electron. Use when you have a pile of notes and no plan, when a scan produced many signals, when choosing between two candidate bugs, or when the user asks "what should I try next" or "how do I make this critical".
triggers:
  - what next
  - prioritize
  - attack chain
  - exploit chain
  - escalate
  - impact
  - triage findings
  - plan
platform: [web, api, android, desktop, cloud]
version: 0.1.0
license: Apache-2.0
---

# Chain building

A finding is a fact. A payout is a **path**. The difference: a path names what the
attacker starts with, what they end up holding, and how much of the middle the
target actually enforces. Facts are cheap; paths get read by a triager.

## The model

```
boundary  →  sink  →  asset
```

- **Boundary** — the attacker-controlled entry: an exported activity, a query
  parameter, a deep link, `postMessage`, an IPC channel, a webhook body, a
  filename, a JWT claim.
- **Sink** — what the target does with it: a SQL string, a shell argv, a
  filesystem path, a WebView load, an Intent re-dispatch, `shell.openExternal`,
  an authorization decision.
- **Asset** — what the attacker ends up holding: session token, another tenant's
  records, signing secret, wallet seed, payment action, code execution.

Each of the three takes a value. A chain is only worth probing when all three are
specific. "SSRF" is not a chain; "the `url` parameter of `/api/fetch` reaches the
metadata endpoint and returns IAM credentials" is.

```bash
kestrel chain --apk app.apk                  # Android surface ranking
kestrel chain --electron /opt/App/resources  # Electron surface ranking
kestrel chain --apk app.apk --electron ./app # both, one board
```

Ordered by `(impact × likelihood) / cost`. The order **is** the deliverable:
three ranked chains beat twelve unordered ones.

## Score honestly

| Factor | Question | Low | High |
|---|---|---|---|
| Impact | What does the asset grant? | config value | code execution, signing key, other tenant's PII |
| Likelihood | How much does the target enforce? | validated, typed, authorized | raw passthrough, no check, trusted header |
| Cost | Minutes to a discriminating probe | hours, needs an account you lack | one `curl`, one `adb shell` |

Two adjustments worth making explicitly:

- **Down-weight anything needing the victim to install, click, or share a
  network.** Real, but price it.
- **Up-weight chains where the target already ships the dangerous half.** A
  `WebView` with `addJavascriptInterface` plus a deep link that sets its URL is
  two facts and one bug.

## Kill criteria first

Write the falsifier **before** the probe, into the packet's `kill_criteria`:

- "If B's object id returns `null` rather than B's data, the authorization check
  exists and this is dead."
- "If `dumpsys` shows the activity behind the app's own login gate, the boundary
  is authenticated and this is dead."
- "If `require` is `undefined` in the renderer, the preload bridge is unreachable."
- "If the internal URL returns the same SPA shell as the external one, the SSRF
  is not reaching the network."

A hypothesis that cannot fail is a hope, and hopes become N/A reports.

## Templates that keep paying

### Web/API — the three-step escalation

1. **Read** what you should not see (IDOR on a read path, verbose error, GraphQL
   introspection) — cheap, boring, usually accepted.
2. **Write** what you should not change (mass assignment, missing tenant check on
   update, role field in the profile payload) — turns read into impact.
3. **Pivot** with what you read or wrote (token in the leaked object, invite
   link, org switch) — turns impact into a narrative.

Stop at the step that proves impact. Escalating past it burns accounts and adds
risk without adding payout.

### Android — boundary to asset

| Boundary | Sink | Typical asset |
|---|---|---|
| Exported activity + extra | WebView load from that extra | OAuth code / session cookie |
| Exported activity + deep link | Intent re-dispatch (`startActivity`) | privileged screens |
| Exported provider | raw SQL / file path from `selection` | app-private DB (tokens) |
| Exported service | action string → privileged operation | config change, sync trigger |
| Browsable deep link | `loadUrl` with caller params | token leak to attacker host |

`kestrel apk <file> intents` generates the left column; the middle comes from
reachability (needs `jadx`); the right column is what the report claims. Only the
left column = a precondition, not a bug.

### Electron — boundary to asset

| Boundary | Sink | Typical asset |
|---|---|---|
| Renderer content (remote URL, markdown, PDF) | `nodeIntegration: true` | code execution as the user |
| `contextBridge` exposing `ipcRenderer` | `ipcMain.handle` without sender check | arbitrary privileged op |
| `openExternal` / `openPath` with a variable | OS handler | command execution, NTLM leak |
| Window `loadURL` with a deep-link param | missing navigation allow-list | token harvest, MITM over `http://` |
| Preload bridge method | `child_process`, `fs`, keychain | persistence, secrets |

Each row has a one-line runtime witness; `core/proof-discipline` requires it.
Config facts are hints; a `require('os').platform()` answer is proof.

### The precondition that kills most chains

Write it down. "Attacker must make the victim open
`evil://x?url=https://evil`" is a real requirement — phishing, a link in a shared
doc, a QR code. If you cannot name a delivery path, the chain is
`NEEDS_MORE_EVIDENCE` even when the code is obviously wrong.

## Anti-patterns

- **Signal stacking.** Five mediums do not add up to a critical. Chains add when
  one finding *enables* the next, not when they share a host.
- **Chain by vibes.** "Combined with an XSS this would be RCE" is a wish. Either
  you have the XSS or you do not.
- **Cost blindness.** The cheapest probe that kills the chain always runs before
  the expensive one that might confirm it.
- **Re-ranking by confidence.** Likelihood is about the target's enforcement, not
  your feelings about your own skill.

## Handoff

Pick the top chain → cheapest probe → record the outcome:

```bash
kestrel ledger add --surface "<chain boundary>" --status KILLED --reason "<which kill criterion fired>"
```

If it held, build the packet from the probe you just ran (`core/proof-discipline`).
