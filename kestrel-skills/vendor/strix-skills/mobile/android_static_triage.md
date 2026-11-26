---
name: android-static-triage
description: Triage an Android APK for reportable bugs — exported components, providers, deep links, WebView configuration, and embedded secrets — and decide which signal is worth a report instead of an N/A
---

# Android Static Triage

Use this skill once an APK is the target or is in scope on a program. Static
triage decides *where to spend dynamic effort*; it is not evidence by itself.

## Order of work

```text
mobile_analyze_apk        -> manifest truth: components, providers, flags, signals
mobile_reachability       -> decompile (jadx) and match source-to-sink per component
mobile_plan_probes        -> adb cases + optional PoC app tree
mobile_run_probes         -> CONFIRMED / REFUTED / NEEDS_MORE_EVIDENCE per case
mobile_device_status      -> serial, API level, root state, pin strategy
```

Never skip from `mobile_analyze_apk` straight to a report. A manifest declaration
is a precondition, not an impact.

## What each signal actually means

| Rule id | Real meaning | Reportable when |
|---|---|---|
| `android_exported_activity` | Any app can launch the activity | It opens privileged UI or consumes attacker data |
| `android_exported_service` | Any app can start/bind the service | It performs an action without caller checks |
| `android_exported_receiver` | Any app can send it broadcasts | The action mutates state (reset, sync, config) |
| `android_exported_provider` | Any app can query the provider | Rows or files outside the app's sandbox are returned |
| `android_provider_uri_grant` | Provider grants URI permissions | A granted URI reaches another app's directory |
| `android_task_hijacking` | Activity is task-hijackable | A malicious app can overlay or intercept the flow |
| `android_deeplink_unverified` | Host ownership is unverified | The link carries a token or triggers privileged action |
| `android_debuggable` | Debug build shipped | `run-as` reaches data that is otherwise protected |
| `android_allow_backup` | Backup permitted | The backup contains credentials or session data |
| `android_cleartext_traffic` / `android_nsc_cleartext` | HTTP allowed | Auth or PII actually travels over HTTP |
| `android_nsc_user_ca` | User CAs trusted | Interception yields an authentication impact |
| `android_webview_js_bridge` | A bridge exists | An exported component loads an attacker origin into that WebView |
| `android_webview_ssl_errors_ignored` | TLS errors bypassed | A real credential or update path is affected |
| `android_secret_in_binary` | Credential-shaped string | The key is live and grants access |

## Turning a signal into a finding

1. Name the boundary: which component, which caller, which input.
2. Name the sink from `mobile_reachability`: `webview_load_from_external_input`,
   `intent_redirection`, `file_path_from_external_input`,
   `command_execution_from_external_input`, `raw_sql_from_external_input`.
3. Prove it with `mobile_run_probes`. Only `CONFIRMED` outcomes (same observation
   in every replay) may become a report.
4. In the report, quote the exact adb command and the observed output. A report
   that says "exported activity exists" is rejected; a report that says
   "`am start -n pkg/.AdminPanel` rendered the admin screen without login" is not.

## Do not report these alone

- missing certificate pinning, root detection, or emulator detection
- `android:debuggable` with no reachable sensitive data
- an exported component that only crashes
- client-side API keys (Maps, Analytics) unless you demonstrate abuse
- IDOR with an unguessable identifier (explicitly out of scope on many programs)
- version disclosure, absent obfuscation, missing `FLAG_SECURE`

## Split-APK and hardened targets

Split APKs (`config.*.apk`) must be merged before analysis or the manifest and
DEX of the base module hide the real components. Apps with RASP/Play Integrity
will fight Frida: record the resistance point in coverage and move on rather than
burning the budget on bypass. Pin strategy comes from `mobile_device_status`:
non-rooted device → `frida-gadget` repack, rooted device → `frida-server`.

## Pair with

`mobile-exported-component-poc` for the proof format, `authentication_jwt` when
the component hands out tokens, and `information_disclosure` for the data classes
worth proving.
