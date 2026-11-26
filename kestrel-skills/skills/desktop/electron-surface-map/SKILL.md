---
name: electron-surface-map
description: Audit an Electron desktop app's renderer-to-native trust boundary. Extracts app.asar without the Electron runtime, maps nodeIntegration/contextIsolation/sandbox, preload bridges, IPC handlers without sender checks, openExternal and navigation sinks, then proves reachability with a CDP probe inside the running app. Use when the target ships a desktop app, when a HackerOne/Bugcrowd program includes a desktop client, when an updater or deep link is in scope, or when the user asks to "look at the Electron app".
triggers:
  - electron
  - desktop app
  - asar
  - preload
  - contextBridge
  - ipc
  - nodeIntegration
  - desktop client
platform: [desktop]
version: 0.1.0
license: Apache-2.0
---

# Electron surface map

Electron apps are a browser with the operating system attached. The bug is
almost never "the app uses Electron"; it is **which content reaches a renderer
that still has Node, or which page can call an IPC channel that trusts it**.

Three passes, cheapest first:

1. **Unpack the bundle** — no runtime needed.
2. **Read the trust configuration and the bridge** — this is where the bug is
   declared.
3. **Prove it in the running app** with CDP — `typeof require` is a hint,
   `require('os').platform()` returning a kernel name is proof.

## 1. Unpack

```bash
# from an installed app, a .dmg, an AppImage, or a resources/ dir
kestrel electron /opt/App/resources      # finds app.asar itself
kestrel electron ./App.app --json > report.json
```

`kestrel` reads `app.asar` directly (stdlib, no `npx asar`), then the JS inside
it. `source_kind` tells you whether it looked at packaged or unpacked sources;
`files_scanned` tells you whether the read was real.

## 2. The four settings that decide everything

| Setting | Dangerous value | What it means |
|---|---|---|
| `nodeIntegration` | `true` | renderer JS gets `require`, `process`, `fs` — content in that window is code execution |
| `contextIsolation` | `false` | preload and page share a JS context; prototype pollution becomes a bridge bypass |
| `sandbox` | `false` | renderer loses the OS sandbox, widening every other bug |
| `webSecurity` | `false` | same-origin policy off in that window |

A single `true` on `nodeIntegration` is only a vulnerability **if attacker
content can reach that window**. That is the second half of the chain, and it is
the half people skip. Look for: a `BrowserWindow` that loads a URL built from a
deep link, a markdown/HTML preview, a PDF viewer, an ad/iframe, a custom
protocol handler, or a URL that a remote server controls.

## 3. The bridge is the real API surface

```js
// preload.js — what the page can call
contextBridge.exposeInMainWorld('api', { invoke: (ch, ...a) => ipcRenderer.invoke(ch, ...a) })
```

That single line is "the page can call every IPC channel". Grade the bridge:

| Pattern | Verdict |
|---|---|
| `exposeInMainWorld` with a fixed, named method set | Fine, if each method validates |
| `exposeInMainWorld` passing `ipcRenderer.invoke` through | The whole main-process API is attacker-reachable |
| `window.require = require` / `nodeIntegration: true` | No bridge needed; Node is the API |
| `ipcMain.handle('x')` with no `event.senderFrame` check | Any renderer, including an iframe with remote content, can call it |

Enumerate the handlers and, for each, answer: **what does it do with the
arguments, and does it verify who asked?** `shell.openExternal(arg)`,
`fs.writeFile(arg)`, `child_process.exec(arg)` are the high-value ones.

## 4. Sinks that turn a UI bug into a system bug

- `shell.openExternal(url)` with a variable → `file://`, `smb://`, or a custom
  handler → code execution / credential leak (NTLM).
- `shell.openPath(path)` with a variable → opens an arbitrary local file.
- `webContents.loadURL(variable)` → navigation to `http://` (no TLS) or to an
  attacker page that inherits the preload bridge.
- `new BrowserWindow({ webPreferences: { preload } })` on a window that loads
  remote content → the preload now runs on attacker origin.
- Custom protocol handler (`app.setAsDefaultProtocolClient`) parsing a URL →
  check what the parsed values reach.
- Auto-updater with a URL or feed from config → unsigned update is RCE; check
  signature verification explicitly.

## 5. Prove it at runtime

You must be able to launch the app and open a debug port. Two ways:

```bash
# the app's own flag, if it passes argv through
/path/to/App --remote-debugging-port=9222

# or the environment variable Electron honours
ELECTRON_ENABLE_LOGGING=1 /path/to/App --remote-debugging-port=9222
```

Then:

```bash
export KESTREL_DESKTOP_EXECUTE=1     # running the target is opt-in
kestrel probe desktop --port 9222
```

The probe evaluates two side-effect-free expressions and decides:

| Probe | CONFIRMED means |
|---|---|
| `desktop_renderer_node` | `require` is a function **and** `require('os').platform()` answers with a real platform string |
| `desktop_preload_bridge` | `window` exposes objects with `invoke`/`send` — the bridge is reachable from page JS |

`typeof require === 'function'` alone is not enough: page bundles shim it. The
platform string cannot be shimmed by accident.

If the app refuses the debug port, that is `UNAVAILABLE` with the blocker named.
Do **not** fall back to "the config says nodeIntegration is true, therefore RCE" —
that is the exact false positive this bundle exists to prevent.

## 6. The proof gate

A CONFIRMED Electron finding needs:

- the config fact (`webPreferences` block, quoted, with file and line);
- the reachability fact (which content the window loads, and who controls it);
- the runtime observation from CDP, quoted, twice;
- the control (the same expression in a window that loads local content only);
- the asset: what the attacker's code can now do (`fs` write to a startup path,
  keychain read, arbitrary IPC call).

Without the reachability fact, the finding is "hardening advice" — say that,
file it in the ledger as `KILLED` with the reason, and move on. Hardening
suggestions are welcome in a report's appendix; they are not findings.

```bash
kestrel packet new --title "<window> renders <content> with Node reachable" \
  --target <app> --cwe CWE-829
kestrel packet check packets/<id>.json    # PASS or it is not a finding
```

## Pitfalls

- **`app.asar.unpacked`** holds native modules and sometimes the real config.
  Check both.
- **Bundled/minified main.js** — search for `nodeIntegration`, `contextIsolation`,
  `openExternal`, `setAsDefaultProtocolClient`, `loadURL` as strings; the
  minifier keeps them.
- **Multiple windows** — a hardened main window plus one debug window with
  `nodeIntegration: true` is a real pattern. Enumerate every `new BrowserWindow`.
- **The dev build is not the shipped build.** Report the version you tested and
  the version you downloaded.
- **Electron version** — an old Chromium is a patch-gap finding for the vendor,
  not for you, unless you have a working exploit for that Chromium.
