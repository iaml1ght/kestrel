---
name: android-runtime-proof
description: Prove an Android boundary on a real device instead of arguing from the manifest. Covers device governance and what is forbidden, launching exported components with adb, capturing the observation from dumpsys/logcat/screencap, proxying app traffic through the host, running the probe twice from a clean state, and recording a verdict. Use when a static Android finding needs runtime confirmation, when setting up a test device, when deciding whether logcat or dumpsys answers the question, or when the user asks "can we actually prove it".
triggers:
  - adb
  - real device
  - logcat
  - dumpsys
  - runtime proof
  - frida
  - proxy android
  - test device
platform: [android]
version: 0.1.0
license: Apache-2.0
---

# Android runtime proof

Static analysis says "another app can do X". Runtime says "another app did X, here
is the output". The gap between those two sentences is where Android reports are
won and lost.

## 0. Governance, before touching the device

These are not suggestions; they are the difference between a security test and
an incident.

| Allowed on an account you own | Forbidden |
|---|---|
| `am start`, `am broadcast`, `am force-stop` | `pm clear`, uninstall, `content insert/update/delete` |
| `dumpsys`, `logcat`, `screencap`, `pidof` | wiping app data or caches |
| `content query` (read) | writing to the target's providers |
| proxy traffic you generate | intercepting a third party's traffic |

Set the execution flag in the shell that runs probes, not in a config file the
agent can edit:

```bash
export KESTREL_MOBILE_EXECUTE=1      # generators may execute
export KESTREL_MOBILE_ALLOW_WRITES=0 # default; leave it
```

If the device is not rooted, say so in the packet. It changes what you can prove
(you cannot read `/data/data/<pkg>`) and therefore what you can claim.

## 1. Confirm the device is the one you think it is

```bash
adb devices -l
adb shell getprop ro.product.model
adb shell getprop ro.build.version.sdk
adb shell getprop ro.boot.verifiedbootstate
```

A running emulator answers differently from a physical phone, and some bugs are
emulator-only. Record `model`, SDK, and whether the app is the production build.

## 2. The probe must be reversible

Before `am start`, know how to get back:

```bash
adb shell am force-stop <pkg>        # clean slate
adb shell monkey -p <pkg> -c android.intent.category.LAUNCHER 1   # normal start
```

A probe that leaves the app in a strange state invalidates the second run. That
is exactly how "2/2" becomes "1/2" and how a real bug becomes `NEEDS_MORE_EVIDENCE`.

## 3. Launch the boundary

```bash
# explicit component, no extras — is the boundary even unauthenticated?
adb shell am start -W -n <pkg>/<component>

# with the attacker's value
adb shell am start -W -a android.intent.action.VIEW \
  -d "scheme://host/path?param=https://attacker.example/x" -n <pkg>/<component>

# extras
adb shell am start -W -n <pkg>/<component> \
  --es AuthorizeUrlQueryParams "client_id=EVIL&redirect_uri=https://attacker.example/cb"

# provider read
adb shell content query --uri content://<authority>/<path>
```

`am start -W` prints `Status: ok`, `LaunchState`, and `TotalTime`. Capture that
line — it is the cheapest proof the boundary opened, and its absence is the
cheapest proof it did not.

## 4. Choose the observation channel deliberately

| Question | Channel | Gotcha |
|---|---|---|
| Did the component open? | `am start -W` output | `Status: ok` means the intent was delivered, not that the activity is on screen |
| Is it actually resumed? | `dumpsys activity activities` | Lists task history too; do not substring-match the whole dump |
| Did it crash? | `logcat -b crash`, `logcat *:E` | Clear the buffer first, or you inherit someone else's crash |
| Did it read a file / query a DB? | `content query` output | `No result found` is a *successful* read of an empty table; `Unknown URI` is a failure |
| Did it hit the network? | proxy capture | Needs the app to trust your CA, or the traffic is invisible |
| What did the user see? | `screencap -p` | Weaker than a request; pair it |

Clear the log before the probe so the observation is attributable:

```bash
adb logcat -c
adb shell am start -W -n <pkg>/<component> --es <key> <value>
sleep 2
adb logcat -d -v time | tail -100
```

## 5. Watch the traffic

The app must route through your proxy. Two ways, in order of reliability:

```bash
# 1) reverse proxy: device -> host, works without Wi-Fi changes
adb reverse tcp:8899 tcp:8899
# then set the device proxy to 127.0.0.1:8899 (or use a VPN-based capture app)

# 2) same network, host IP
adb shell settings put global http_proxy <host-lan-ip>:8080
```

Pinned certificates will refuse the MITM. That is a finding only if it is
*absent* where it matters, never a bug in itself. Do not unpin a production app
to "get the traffic" unless the program explicitly allows instrumentation of the
app you are testing.

## 6. Run it twice, from clean

```bash
for i in 1 2; do
  adb shell am force-stop <pkg>
  adb logcat -c
  adb shell am start -W -n <pkg>/<component> --es <key> <value>
  sleep 2
  echo "--- run $i"; adb logcat -d -v time | grep -i "<pkg>\|activity" | tail -20
done
```

Identical observation twice = `CONFIRMED` (with a control). Different = say
which run differed. No observation = `REFUTED`, and the ledger gets a `KILLED`
row with the command you ran.

## 7. The control

Every runtime claim needs one:

- Run the same `am start` against a **non-exported** component of the same app →
  `SecurityException: Permission Denial` proves the check exists and that your
  target lacks it.
- Run the component **without** the extra → proves the extra is what caused the
  observation.
- Run it with a **benign** value (`https://example.com`) instead of the attacker
  host → proves the target is not simply echoing anything.

## 8. Record it

```bash
kestrel packet new --title "<component> accepts <input>" --target <pkg>
# fill evidence.runtime[] with: command, observed, at, device
kestrel packet check packets/<id>.json
```

The packet's `runtime` entry needs `command` and `observed` verbatim — the exact
`adb` line and the exact output line. `"it worked"` fails validation, and it
should.

## Pitfalls that cost hours

- **`dumpsys` history.** Use `dumpsys activity activities | grep -A3 "ResumedActivity"`,
  not a substring search over the whole dump.
- **Wrong class, right name.** The manifest name is a path, not a package. Search
  the DEX for the short class name.
- **Split APKs.** The behaviour may come from a split. Note it.
- **`am start` succeeds on a closed component** when you are the shell user on
  some OEM builds. The control is what distinguishes shell-privileged success
  from a real exported boundary — that is why the control is mandatory.
- **Emulator-only SELinux.** An `avc: denied` on an emulator may not reproduce on
  a device. Do not report the denial; report the capability.
- **Cached responses.** A second run that hits a cache is not a second run.
  Clear the cache through the app's own logout/clear flow, never by wiping data.
