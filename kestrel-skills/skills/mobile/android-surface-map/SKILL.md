---
name: android-surface-map
description: Map what another app can touch in an Android APK, without a device. Parses the binary AndroidManifest, enumerates exported activities/services/receivers/providers with their intent filters and guards, flags WebView and secret signals from DEX, attributes them to the component that owns the code, and generates reviewable adb probes. Use when the target ships an APK, when a Play Store listing is in scope, when testing deep links or intent redirection, or when the user asks to "look at the Android app".
triggers:
  - apk
  - android
  - exported activity
  - deep link
  - intent
  - content provider
  - webview
  - mobile app
platform: [android]
version: 0.1.0
license: Apache-2.0
---

# Android surface map

The question is never "does this app have exported components". Most do. The
question is **which exported boundary lets attacker input reach a sink that holds
an asset** — and that question has three answers, in increasing cost:

1. **Manifest facts** (seconds, no device) — what is exported, what guards it.
2. **Reachability** (minutes, needs `jadx`) — does the component's own code pass
   the attacker's value to a sink.
3. **Runtime** (minutes, needs a device) — does the boundary actually open, and
   what does it do.

This skill produces 1 and 2 and hands 3 to `mobile/android-runtime-proof`.

## 1. Static pass

```bash
kestrel apk app.apk                 # identity, SDK levels, ranked signals
kestrel apk app.apk surface         # exported components, filters, guards
kestrel apk app.apk --json > report.json
```

Read the signals as **claims about the manifest and the binary**, never as
findings. `kestrel` labels every code-flow claim `needs_reachability` for this
reason. Three things to look at first:

- **`exported=true` with no `permission`** — the boundary is open to any app on
  the device. That is a precondition. Keep reading.
- **Intent filters with `BROWSABLE` and no `scheme`/`host` constraint** — any
  web page can reach it. Also a precondition, and a much more deliverable one:
  a link is easier to deliver than a malicious app.
- **Providers with `grantUriPermissions` and path wildcards** — the classic
  file/DB read boundary.

## 2. Know what the manifest lies about

- **Class names in the manifest are not package names in the APK.** A component
  can be declared as `.activities.login.WopiOAuthActivity` while the class lives
  in another package. Resolve by the `name` attribute, then search the DEX.
- **`exported` is implied.** With `targetSdk < 31`, a component with an intent
  filter is exported even if the attribute is absent. The parser applies the
  rule; do not re-derive it by hand.
- **`android:permission` on the component is not the only guard.** A `signature`
  permission makes it effectively closed; a `normal` permission is granted at
  install and is worth nothing. Read the protection level.
- **`taskAffinity` + `launchMode`** change what "opened it" means. A
  `singleTask` activity may ignore the extra entirely.
- **Split APKs.** `base.apk` alone may not have the manifest fragment. If the
  package has splits, analyse the base and note the gap.

## 3. Grade the boundary

| Signal | Means | Next step |
|---|---|---|
| `exported=true`, no permission, no filters | Any installed app can launch it | Check what it does with extras |
| `exported=true` + `BROWSABLE` + scheme only | Any web page can launch it | Deep-link parameter handling |
| `exported=true` + `signature` permission | Only same-signer apps | Effectively closed; kill it |
| `exported=false` + provider | Only the app itself | Check `grantUriPermissions` and exported URIs |
| `android:exported` absent, filters present, targetSdk ≥ 31 | Closed by default | The parser already applied this; do not "fix" it |

## 4. Reachability: does the boundary reach a sink?

```bash
# needs jadx on PATH (or KESTREL_DECOMPILER=/path/to/jadx)
kestrel apk app.apk intents --all --source /tmp/<pkg>-src
```

`--all` includes cases the static pass gated behind reachability. To decompile
one class quickly — useful when you only need the component that matters:

```bash
python3 - <<'PY'
from pathlib import Path
from kestrel.mobile.dex import decompile_class
src, how = decompile_class(Path("app.apk"), "com.example.app.activities", "RelayActivity")
print(how); print(src[:4000])
PY
```

For each component that passed the grade table, answer four questions in
writing. The answers are the packet's `claims`:

1. **What extra or URI parameter does it read?** (`getStringExtra`,
   `getQueryParameter`, `getData()`)
2. **Where does that value go?** (`loadUrl`, `startActivity`, `openFileInput`,
   `rawQuery`, `Runtime.exec`, a template string into a WebView)
3. **What check sits between them?** (`isValidStateString`, a scheme+authority
   comparison, a signature check, nothing)
4. **Is that check reachable at all?** A check on a type the object never
   actually is — a `WebView` that is a `MAMWebView`, a `state` that is always
   null — is worse than no check, because it looks like one.

Question 4 is where real bugs live. Write it down even when the answer is
"the check runs and holds": that is a `KILLED` ledger row with a reason.

## 5. Things that look like bugs and are not

- **Exported launcher activity** — that is the app's icon. Not a finding.
- **Exported activity behind the app's own login** — `am start` works, and the
  activity immediately shows a login screen. Record the observation, kill it.
- **WebView with JavaScript enabled** — almost every app. Only matters with
  `addJavascriptInterface`, file access from file URLs, or attacker-controlled
  `loadUrl`.
- **A secret-shaped string in DEX** — a Firebase URL or a public client key is
  frequently meant to be public. A *server* key, a signing key, or a token with
  write scope is not. Check what it grants before it goes in a report.
- **A browsable scheme with a wildcard host** — if the intent filter has no
  `host`, every host matches. That is a real finding only when the handler parses
  the URI into something privileged.

## 6. Generate probes, review them, then hand off

```bash
kestrel apk app.apk intents --out probes/app.sh
# nothing has been executed: read the script, pick the cases that matter
bash probes/app.sh          # only after reading, and only with a device attached
```

The generated cases carry `why` and `expect` lines. A case whose `expect` you
cannot observe is a wasted probe; delete it rather than accepting an ambiguous
result.

## Proof gate

A CONFIRMED Android finding needs, at minimum:

- the manifest fact (`exported`, filter, guard) quoted from `kestrel apk <file> --json`;
- the source fact (the sink line, with class and method) or the runtime fact;
- the runtime observation from `adb`, run twice, with the exact command;
- a negative control (the same probe against a non-exported twin, or with the
  extra removed);
- the asset the attacker ends up holding, named.

Anything less is `NEEDS_MORE_EVIDENCE` with the missing arm stated.

```bash
kestrel packet new --title "<component> accepts <input> and reaches <sink>" \
  --target <package> --cwe CWE-926
kestrel packet check packets/<id>.json    # PASS or it is not a finding
```

See `core/proof-discipline` for the packet fields, and
`mobile/android-runtime-proof` for the device half.
