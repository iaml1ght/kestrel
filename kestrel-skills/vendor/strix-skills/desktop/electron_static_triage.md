---
name: electron-static-triage
description: Triage a packaged Electron app for reportable desktop bugs — renderer trust boundaries, IPC without sender checks, preload bridge exposure, openExternal, unverified updaters — and separate configuration facts from bugs
---

# Electron Static Triage

Use this when the target is a desktop app (Windows Store, macOS, or an
`Executable` scope) and it ships Electron. The goal is the same as Android
triage: decide where dynamic effort goes, not to declare a bug from a bundle.

## Order of work

```text
desktop_locate      -> find app.asar (resources/, .app/Contents/Resources/)
desktop_analyze     -> trust boundaries + findings with file:line + the probe
desktop_plan_chains -> the same ranked board used for mobile chains
advisor_plan        -> merge desktop_app_path with an APK on one board
```

## Why role classification decides everything

`strix/desktop/electron_app.py` labels each file **main**, **preload**, or
**renderer** before matching anything. `shell.openExternal(` inside
`dist/client/assets/*.js` is a string handed across a preload bridge — it is not a
privileged call. Scanning renderers as if they were main produced 44 meaningless
"high" findings on a real bundled app; after classification the same app yielded 3
findings on the actual main process.

If a finding has `requires_runtime_proof=true`, the static pass has only named a
capability. It is not a bug until the probe reproduces attacker input reaching it.

## Rules and what each one really means

| Rule | Meaning | Needs runtime proof |
|---|---|---|
| `electron_node_integration_enabled` | Renderer has `require`/`process` | yes — only if the window loads attacker content |
| `electron_context_isolation_disabled` | Preload and page share a world | yes — matters only when the preload exposes something |
| `electron_web_security_disabled` | No SOP in that window | yes |
| `electron_bridge_exposes_ipc_renderer` | `exposeInMainWorld('x', ipcRenderer)` | **no** — page can call every channel |
| `electron_ipc_no_sender_check` | `ipcMain.handle` with no `senderFrame` check | yes — needs a hostile renderer |
| `electron_open_external` | URL reaches the OS handler | yes — is the URL attacker-controlled? |
| `electron_process_spawn` | Main process spawns a command | yes — trace the argument source |
| `electron_autoupdater` | In-process updater trusts a feed | yes — signature check or not |
| `electron_custom_protocol` | OS sends attacker argv into the app | yes |
| `electron_local_server` | Loopback HTTP server | yes — CORS/token behaviour |
| `electron_renderer_no_csp` | No CSP in renderer HTML | informational on its own |

## The four chains that pay

1. **Renderer → native.** Attacker content in a renderer that has Node, or a bridge
   that forwards raw `ipcRenderer`, reaches `child_process`/`fs`. This is the only
   desktop class that reliably pays.
2. **Loopback CSRF → native.** Any local server without a token can be driven from
   a normal web page; check whether an action happens.
3. **Updater substitution.** Feed over HTTP, or a feed the app trusts without
   verifying a publisher name, installs an attacker payload.
4. **Protocol/argv injection.** `appname://` arguments reaching a shell or a file
   write.

Everything else (unpacked source maps, devtools in production, disabled sandbox on
a local-only window) is usually N/A and should be recorded as a negative result.

## Desktop scopes are stricter than mobile

Most programs that pay for desktop require the build from the official store or a
specific signed installer, and many exclude "requires the user to run a modified
build". Before probing, confirm from the program's scope: platform, architecture,
and whether the host must be the store build.

Pair with `electron-runtime-proof` for the probe format and `chain-construction`
for impact wording.
