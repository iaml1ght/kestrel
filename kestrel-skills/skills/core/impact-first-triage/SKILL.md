---
name: impact-first-triage
description: Convert a raw signal or component list into an impact statement a triager accepts — name the attacker, the asset, the precondition, and the severity that follows, or decide the signal is not reportable Also covers: prioritize findings, impact first, triage queue. Ends with the four-step evidence gate (two arms, control, replay, packet).
triggers: [impact first triage, prioritize findings, impact first, triage queue, impact-first-triage]
platform: [android]
category: core
version: 0.1.0
license: Apache-2.0
sources: kestrel-kb, kestrel-kb
generated_by: tools/build_skills.py
upstream: strix/skills/advisory/impact_first_triage.md
---
# Impact-First Triage

Every triager asks the same four questions. Answer them in this order, before
touching a tool.

```text
WHO     an app on the device / a network attacker / a logged-in user / an insider
GETS    seed phrase, session token, PII of others, money movement, RCE, admin action
NEEDS   nothing / victim installs an app / victim clicks a link / an account
SO      severity follows from the four answers above, not from the bug class
```

## Severity is a function, not a label

```text
Critical  asset=wallet seed | signing key | payment | auth bypass to any account
          AND precondition ∈ {nothing, victim has the app installed}
High      asset=private user data | privileged action | RCE in a signed app
          OR precondition = one click from the victim
Medium    asset=own data | state change | crash with a security consequence
Low       information disclosure without a demonstrable consumer
N/A       missing pinning, missing obfuscation, root detection, client API key,
          exported component with no reachable asset, "adb can do it" without impact
```

Same primitive, different asset:

| Primitive | Behind it | Result |
|---|---|---|
| Exported activity, no permission | launcher icon-picker screen | N/A |
| Exported activity, no permission | admin panel without login | High |
| Exported activity, no permission | wallet export screen | Critical |
| Exported provider | image cache | Low |
| Exported provider | `shared_prefs/auth_token.xml` | High → Critical if the token is live |

## The three questions that kill most candidates

1. **Can I name the victim data concretely?** "User data" is not an answer;
   `shared_prefs/auth_token.xml` or "vault blob" is.
2. **What does the attacker still need?** Root, a victim click, an account, a
   specific Android version. Each one you cannot remove lowers the ceiling.
3. **What does the app already assume?** A backup feature that exports data by
   design, a debug build, a `ContentProvider` rooted at a public cache — these are
   documented behaviour, not bugs.

## Turning "proven" into "sellable"

A confirmed primitive is not yet a report. Add, in this order:

```text
1. the exact input (command / request / link)
2. the observed output (line from dumpsys, logcat, response body)
3. the negative control (the same action as a legitimate user, or before the change)
4. the sentence a triager repeats to their engineering team
```

If step 4 is hard to write, the impact is not real yet — go get more evidence
instead of more findings.

## Do not

- Escalate by adjective ("massive", "critical") instead of by asset.
- Bundle five mediums hoping the sum reads as high. Triagers split them.
- Report the same primitive twice under two component names; the second is a dupe.
- Present a `needs_reachability` signal as reachable. Say "pattern present,
  reachability unproven" and name the probe that would settle it.

## Proof gate

No class-specific oracle is encoded for `impact-first-triage`. Use the four-step gate, and
write each answer into the packet — not into the report body:

1. **Authorization** — `kestrel scope assert <target>`. Paste the reason line into
   `scope.in_scope_hosts` and `scope.asserted_at`.
2. **Two arms** — the request that should be forbidden (`role: attacker`) and the
   request that should be allowed (`role: owner`). Same endpoint, same shape.
3. **Control** — one probe that isolates the cause and could have failed. If you
   cannot name it, the verdict is `NEEDS_MORE_EVIDENCE`.
4. **Replay** — run it twice from a clean state; `reproduction.stability` must be
   `2/2`.

```bash
kestrel packet new --title "<what the attacker gains>" --target <target>
kestrel packet check packets/<id>.json    # must print PASS
```

A signal, a config line, or a tool finding is a *hypothesis*, never evidence. The
platform-specific oracles live in `vulnerabilities/*` and in
`core/proof-discipline`; read the nearest one before improvising.
