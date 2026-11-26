---
name: mobile-exported-component-poc
description: Build the replayable proof for an exported Android component — adb cases, a third-party PoC app, the observation that counts as CONFIRMED, and the report wording programs accept
---

# Exported Component PoC

An exported component report succeeds or fails on the proof, not the theory. This
skill is the proof format.

## The three proof levels

| Level | Artifact | When it is enough |
|---|---|---|
| 1. Shell reach | `adb shell am start -n pkg/.Comp` | Component has no auth and the UI shows protected content |
| 2. Payload reach | adb with `--es`/`-d` carrying attacker input | Input reaches a sink (WebView, file, SQL, exec) |
| 3. Foreign app | Generated PoC APK performing the same intent | The bug is "another app can do this", or the program doubts shell access |

Level 3 exists because some triagers argue `adb` implies elevated trust. A PoC app
installed like any other app removes that argument. `mobile_plan_probes` with
`include_poc_apps=true` writes one project per case plus `poc.sh`.

## What counts as CONFIRMED

`mobile_run_probes` looks for the case's `expected_signals` in every replay:

- `activity_resumed` — the component appears in `dumpsys activity activities`
  after the command and was absent from the baseline
- `logcat_fatal` — a `FATAL EXCEPTION` naming the target package (proves the input
  reached code that mishandles it)
- `content_rows` — `content query` returned rows (prove they are *not* the
  caller's own data before reporting)
- `logcat_component_start` / `logcat_receiver` — the service or receiver actually ran
- `http_request` — the app contacted the probe URL

A single hit in one replay is `NEEDS_MORE_EVIDENCE`. Absence in all replays is
`REFUTED`: record it in coverage as a negative result, never as a bug.

## Report wording that survives triage

```text
Title:  Unauthenticated access to <privileged screen/action> via exported
        <activity|service|receiver|provider> <component>

Impact: Any application installed on the device can <read X / perform Y>
        without holding <permission or authentication>.

Steps:
1. Install the target app (version/build) and the attached PoC APK.
2. Launch the PoC app. It sends: <exact intent / adb command>.
3. Observed: <dumpsys or logcat line>. Expected without the bug: <error /
   permission denial / login screen>.

Evidence: poc.sh output for case <case_id>, repeated twice with identical result.
```

## Preconditions worth stating explicitly

- API level and the `android:exported` default rule for that target SDK
- whether a permission is declared but `normal`/`dangerous` (grantable) rather than
  `signature`
- whether the privileged action needed a real account, and which test account was used
- the app version where the behaviour was reproduced

## Common rejection reasons and the fix

| Rejection | Fix |
|---|---|
| "Exported but no impact" | Only report when the observation shows protected data or an action |
| "Needs root" | Use the foreign-app proof; root is not required |
| "adb is privileged" | Ship the PoC APK, repeat with it |
| "Crash only" | Chain the crash to a state change or data leak, or drop it |
| "Duplicate" | Check `hacktivity` for the component name before writing the report |

## What a real device taught the verdict engine

Replaying this pipeline against one handset (Android 16, non-rooted) found five
verdict bugs that no amount of code reading had exposed. They are the reason the
rules below are strict:

| Symptom | The truth | The rule now |
|---|---|---|
| `REFUTED` on an activity that clearly launched | `dumpsys activity activities` lists every record in task history; a substring match called a background record "resumed" | read only the **resumed** record (`topResumedActivity` / `ResumedActivity` / `mResumedActivity`) |
| `CONFIRMED` on a provider that returned nothing | `content query` answered `IllegalArgumentException: Unknown URI` — an exception counted as rows | `content_rows` requires an actual `Row:` line |
| `REFUTED` on an empty exported provider | `No result found` means the read was **allowed** against an empty table | `empty` is `NEEDS_MORE_EVIDENCE`, a denial is `REFUTED` |
| `CONFIRMED` then `REFUTED` on the same component across runs | the app was already in the target state, so the probe tested nothing | `am force-stop` before each case; if the state cannot be reset, `NEEDS_MORE_EVIDENCE` |
| `REFUTED` on `ViewStatement` | it launched and the app redirected to `PostLogin` | a redirect is `NEEDS_MORE_EVIDENCE`: export proven, impact not |

Two habits follow from that:

- **Derive, do not guess.** Provider URIs come from the provider's own
  `UriMatcher` (`addURI(auth, "trackerusers", 1)`), seed columns from its
  `CREATE TABLE`. A guessed URI produces a rejection you could easily read as
  "safe".
- **Read `am`'s answer.** `Status: ok`, `Activity: <pkg>/.Cls` and
  `Error: Activity not started, Permission Denial` are the system's own verdict on
  the export. That is stronger evidence than watching for side effects.

Seeding a row is a **write to the target app**. It is off unless
`STRYX_MOBILE_ALLOW_WRITES=1`; when on, the probed row is named `stryx_probe_*` so
it can be found and removed. Empty table plus a successful write plus a successful
read is a complete finding; empty table alone is not.

Pair with `android-static-triage` for the signal list and `evidence` rules in
`strix/mobile/evidence.py` for the verdict semantics.
