---
name: chain-construction
description: Compose several medium-severity primitives into one high-severity path — mobile and desktop chain patterns, the composition rules, and the ranking that decides which chain to build first
---

# Chain Construction

Most payouts above medium are two or three mediums composed. A chain is valid only
if **each step keeps its precondition satisfied by the previous step's output**.

```text
step N output  →  step N+1 input        (types must match)
step N precondition ⊄ attacker's starting preconditions  →  invalid chain
```

## Composition rules

1. **Precondition handoff.** If step 2 needs a login and step 1 gives you a token,
   the chain works. If step 1 gives you a file path and step 2 needs a token, it
   does not.
2. **Same principal.** Two bugs in two different apps are not a chain unless the
   attacker can be present in both.
3. **Cheapest ordering.** Prove the step whose failure kills the most chains first.
4. **One chain, one report.** Do not merge chains that stand alone; note them as
   "may combine" in the report body only.

## Android chain patterns that pay

| Pattern | Steps | Typical severity |
|---|---|---|
| Intent redirection → private component | exported activity takes a Parcelable `Intent` → re-dispatches → non-exported provider/activity | High–Critical |
| Deep link → token in URI → account takeover | unverified `https://` filter → activity reads `token` param → API accepts it | High |
| Exported provider → keystore/prefs | `content query` → `shared_prefs/*.xml` → decryption material beside it | High–Critical |
| Exported receiver → silent state change | broadcast with action → app writes config/token → attacker reads result | High |
| WebView bridge → file read → RCE | exported activity loads attacker URL → `JavascriptInterface` method → `Runtime.exec` | Critical |
| Backup/debuggable → data at rest | `allowBackup`/`debuggable` → `adb backup`/`run-as` → token/DB | Medium–High |
| Weak crypto → offline seed recovery | `AES/ECB` or static key in code → encrypted blob from provider/backup → decrypt | High |

## Desktop (Electron) chain patterns that pay

| Pattern | Steps | Typical severity |
|---|---|---|
| Renderer injection → IPC → RCE | XSS in a renderer → exposed `contextBridge` method → `child_process` | Critical |
| `shell.openExternal` unvalidated | attacker URL (or `file://`, `smb://`) → OS handler → credential leak or RCE | High–Critical |
| Protocol handler → argv injection | `app://x" --flag` → argv parsed by a shell/updater → command execution | High |
| Updater without signature check | MITM or local proxy → malicious update → code execution as the user | Critical |
| `nodeIntegration: true` + navigation | page navigates to attacker origin → renderer has Node → RCE | Critical |
| Local HTTP server → CSRF bridge | renderer talks to `127.0.0.1:port` → any local origin can drive it | High |

## What does NOT compose

- Crash + information disclosure without a state change.
- Exported component + a sink that requires a different uid/permission to reach.
- Two primitives that both need the victim to be rooted.
- "Can read own data" + "can send data to attacker" when the same app already may.

## Ranking before you build

```text
priority = (asset value × sink power × attacker control) / minutes to prove
```

Build in that order, and stop building when the top chain's kill criteria fires.
`strix/chains/builder.py` computes this from manifest and reachability facts; the
`advisor_plan` tool returns it as a board with probes and kill criteria attached.
Trust the ordering, not the count.

## When a chain is worth one report

Write the report as the chain, not as the parts:

```text
Title: Any installed app can read <asset> via <boundary> → <sink>
Impact: <attacker> obtains <asset> and can <action>, requiring only <precondition>
Steps: 1) <probe 1 + output> 2) <probe 2 + output> 3) <result>
```

If a step in the middle is only "supported" and not "proven", say so in the report.
A half-proven chain reported honestly is still paid; an over-claimed one is lost
with your reputation attached.
