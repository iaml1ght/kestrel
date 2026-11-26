---
name: electron-runtime-proof
description: Turn an Electron configuration finding into a reportable desktop bug — DevTools and protocol probes, the observation that counts as reproduction, and the wording desktop triagers accept
---

# Electron Runtime Proof

A desktop report fails on one sentence: "this requires the user to load attacker
content". This skill produces the observation that removes that sentence, or kills
the chain.

## Probe per finding class

| Finding | Cheapest discriminating probe | Observation that settles it |
|---|---|---|
| Node integration / bridge | Open DevTools in the packaged build, `typeof require`, `require('child_process').execSync('id').toString()` | command output in the app's own window |
| IPC without sender check | From the renderer console (or a loaded test page), invoke the channel with attacker-shaped args | the privileged action happens (file written, process started) |
| `openExternal` | Push `file:///etc/passwd`, `smb://attacker/share`, `appname://x" --flag` through the same path | OS handler opens, or an SMB auth attempt arrives |
| Loopback server | From a page on a different origin, `fetch('http://127.0.0.1:<port>/action', {method:'POST',mode:'no-cors'})` | the app performs the action without a token |
| Updater | Point the feed at a local server, serve an unsigned payload with a bumped version | the app installs it / offers to |
| Protocol handler | `xdg-open`/`start` with a crafted URI containing flags or paths | argv reaches a privileged sink |

Keep each probe's result verbatim. "DevTools printed `uid=1000(...)`" is evidence;
"nodeIntegration is enabled" is not.

## Loading attacker content without claiming you modified the app

The weakest point of most desktop reports is how the attacker gets code into the
renderer. Rank the options you actually demonstrated:

1. **A real XSS in the app's own remote content** (best — the app loads it for you).
2. **A link the app opens in a privileged window** (deep link, OAuth return URL,
   help/about page) that you can point at your server.
3. **A local file the attacker can influence** (downloaded document previewed in a
   privileged viewer).
4. **A custom protocol handler** that navigates the existing window.

Say which one you used and why it needs no local modification. If none of them
works, the chain is `killed` — record it, do not report "if the user is tricked into
loading a page".

## What counts as CONFIRMED

- The privilege is exercised **inside the installed build**, not a rebuilt copy.
- The input enters through a path an attacker controls, quoted end to end:
  `attacker page → window.loadURL → preload bridge → ipcMain → execFile`.
- The observation is repeatable: same build, same steps, twice.
- Version, installer source (store or official), OS and arch are recorded.

## Report wording that survives triage

```text
Title:  Electron renderer with Node integration in <window> allows remote code
        execution from <attacker-controlled source>

Impact: An attacker who can get <content type> loaded in <window> runs native
        commands with the privileges of the desktop user, gaining <files/keys>.

Steps:
1. Install <app> <version> from <official source>.
2. <exact way attacker content reaches the window>.
3. Observed: <verbatim output / screenshot>. Expected: no Node access.

Affected: <version>, <OS/arch>. Fixed in: <unknown or vendor statement>.
```

## Common rejection reasons

| Rejection | Fix |
|---|---|
| "Requires loading attacker content" | Prove the content path exists in the shipped app; otherwise kill it |
| "DevTools is a developer feature" | Reproduce without DevTools: the same call must come from page content |
| "Not the store build" | Re-run with the build the scope names |
| "Local server needs the user to visit a page" | Show the action completes with no prompt and no token |
| "Updater requires MITM" | State the network position as a precondition, or drop it if the scope excludes it |

Feed the outcome into `advisor_record` with `verdict=proven|killed` so the same
hypothesis is not re-run on the next scan.
