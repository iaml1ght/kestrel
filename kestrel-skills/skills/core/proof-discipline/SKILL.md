---
name: proof-discipline
description: The evidence contract for every finding, on every platform. Defines the four verdicts (CONFIRMED, REFUTED, NEEDS_MORE_EVIDENCE, UNAVAILABLE), the JSON packet that must carry a finding, what counts as evidence versus a hint, how to build a negative control, and how to keep a flaky exploit out of a report. Use before writing any finding, when a finding feels real but has no second request, when a tool output looks like proof, when a triager disputed a report, or when the user asks "is this actually exploitable?"
triggers:
  - is this a real bug
  - false positive
  - prove it
  - evidence
  - repro
  - validation
  - triager
  - confirmed
platform: [web, api, android, desktop, cloud]
version: 0.1.0
license: Apache-2.0
---

# Proof discipline

Four sentences carry every rule in this skill:

1. **A finding is a difference between two requests you made.** Not a payload
   that looks dangerous, not a line of code that looks wrong.
2. **If you cannot state what would have proven you wrong, you have not tested
   anything.** That statement is the kill criterion, and it is written before
   the probe.
3. **Absence is not safety.** A probe that did not run produces `UNAVAILABLE`,
   never "not vulnerable".
4. **One run is a demo.** Two runs from a clean state is a reproduction.

## The four verdicts

| Verdict | Means | Ships? |
|---|---|---|
| `CONFIRMED` | The capability was exercised; the bytes are quoted; a control isolates the cause; two clean runs. | Yes |
| `REFUTED` | A probe ran and the expected observation did not appear. Record it as a negative result. | No |
| `NEEDS_MORE_EVIDENCE` | Partial, flaky, or one arm missing. State the exact gap. | No |
| `UNAVAILABLE` | Nothing ran: no device, no account, no permission, no scope. State the blocker. | No |

There is no fifth verdict called "probably". An agent that reports one has moved
the triage cost onto a stranger.

## Evidence, hint, and noise

| Looks like evidence | Is actually | Why |
|---|---|---|
| `200 OK` from a modified request | A hint | You predicted 200. A WAF, a cache, or an SPA fallback also produce it. |
| The response *body* containing the value you expected | Evidence | The bytes were produced for that request. Quote them. |
| A diff between A's response and B's response | Strong evidence | It shows the boundary that should have held. |
| An error message with a stack frame | A hint | Error text is often generic or a lie. |
| A tool saying "vulnerable" | Noise | Tools report patterns. A pattern is not reachability. |
| Your own input echoed back | Noise | Reflection is not execution. |
| A screenshot of the UI changing | Weak | The UI can be driven client-side. Pair it with the request. |
| A `logcat` line | Evidence, if tied to your probe | Timestamp and component must match the command. |

## The packet

Every finding is a JSON object of kind `kestrel.finding/1`:

```bash
kestrel packet new --title "Cross-tenant invoice read" --target api.example.com
```

The fields that carry weight:

```jsonc
{
  "verdict": "CONFIRMED",
  "asset": {"target": "api.example.com", "component": "/v1/invoices/{id}", "surface": "REST"},
  "scope": {"program": "hackerone:example", "in_scope_hosts": ["api.example.com"],
            "asserted_at": "2026-01-01T00:00:00+00:00"},
  "preconditions": ["attacker holds any free account", "victim holds one invoice"],
  "claims": [
    {"claim": "A can read B's invoice body", "observed": "{\"owner\":\"b@example.com\"}", "ref": "requests[2]"}
  ],
  "evidence": {
    "requests": [
      {"role": "owner",    "method": "GET", "url": "https://api.example.com/v1/invoices/9001",
       "status": 200, "response_excerpt": "{\"owner\":\"b@example.com\",\"amount\":4200}",
       "response_sha256": "…"},
      {"role": "attacker", "method": "GET", "url": "https://api.example.com/v1/invoices/9001",
       "status": 200, "response_excerpt": "{\"owner\":\"b@example.com\",\"amount\":4200}",
       "response_sha256": "…"}
    ],
    "runtime": []
  },
  "controls": [
    {"kind": "negative", "what": "same URL with A's own id 4242",
     "result": "200 with A's data — the endpoint works; the defect is the missing owner check"}
  ],
  "reproduction": {"runs": 2, "stability": "2/2", "command": "curl -s -H 'authorization: Bearer $A' …", "steps": []},
  "impact": {"data": "other tenant billing records (PII)", "who": "any authenticated user",
             "scale": "sequential ids", "cwe": "CWE-639", "cvss": "6.5"},
  "kill_criteria": ["if B's invoice is public by design", "if the id is a per-user signed handle"]
}
```

Validate it — this is the gate, and it fails closed:

```bash
kestrel packet check packets/cross-tenant-invoice-read.json
# PASS  verdict=CONFIRMED  cross-tenant-invoice-read  …
# FAIL  verdict=CONFIRMED  …
#   [NO_BASELINE_ARM] no request is marked role=owner|control|baseline
#   fix: without a baseline you cannot tell a broken check from an open resource
```

Exit code `0` on PASS, `1` on FAIL, so it can gate a script, a commit, or an
agent's "done" claim.

## Negative controls: the part everyone skips

A control is a probe that **should not** show the defect, run the same way. Pick
the cheapest that isolates the cause:

| Class | Control that isolates it |
|---|---|
| IDOR / BOLA | Same request with the *attacker's own* object id → confirms the endpoint is not simply public |
| Auth bypass | Same request with a *valid but under-privileged* token → separates "no auth" from "wrong auth" |
| SSRF | Same URL with a public URL that works, plus an internal address that should be blocked |
| XSS | Same payload with HTML encoding applied (`&lt;`) → separates injection from reflection |
| Race | Same burst against an idempotent or serialized path → separates race from normal duplicate |
| Exported component | Same `am start` against the app's *non-exported* twin → separates "boundary open" from "app opens a screen" |
| Electron IPC | Same `send` on a channel registered *with* a sender check → separates "reachable" from "trusted" |

Without a control the packet is `NEEDS_MORE_EVIDENCE`, no matter how convincing
the pair looks.

## Flakiness policy

- Run from a clean state — fresh login, fresh app launch, fresh cart.
- `stability` is `n/total`; a CONFIRMED packet needs `2/2` or better.
- A race that wins 1 in 5 is a real bug and a bad report. Make it deterministic
  (bigger burst, wider window, reused idempotency key) or file
  `NEEDS_MORE_EVIDENCE` with the observed rate stated.
- Do not improve the number by running until it works. That is p-hacking with
  someone else's infrastructure.

## Counterevidence: the section that saves the report

Before sealing, write one paragraph starting "This would not be a bug if…".
Minimum set (full checklist: `core/counterevidence`):

- The data is already public, or authorized by design (shared links, profiles).
- The response is empty/null for foreign objects — a row-level filter, not a
  leak. Compare with the owner's view.
- The behaviour needs a precondition the attacker cannot meet (physical access,
  admin role, a signed build).
- The impact is bounded by something you did not check (retention, no PII in the
  field, rate limits that make enumeration impractical).
- Only the client enforced it, but the server never trusted the client — that is
  defence in depth, not a vulnerability.

If any survive your testing, the verdict is `REFUTED` and the ledger gets a
`KILLED` row with the reason. Killed hypotheses are a deliverable.

## Handoff

- Proven → `reporting/writing-the-report`.
- Tested but not reported → `kestrel ledger add --status KILLED|CLEAN`.
- Could not test → `BLOCKED`, with the missing thing named.
- Nothing left unstated. A silent gap becomes a reviewer's finding against you.
