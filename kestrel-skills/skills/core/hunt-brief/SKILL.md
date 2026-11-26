---
name: hunt-brief
description: Start here for any security engagement. Establish authorization, write the scope file, define what "done" means, and set stop conditions before a single probe runs. Use when starting a new target, resuming after a break, or when the user says hunt, pentest, test this, audit, or hands over a bug bounty program URL. Also use when scope exists only in prose, in a chat message, or nowhere at all.
triggers:
  - new target
  - start hunting
  - engagement
  - in scope
  - rules of engagement
  - authorization
  - pentest this
  - bug bounty program
platform: [web, api, android, desktop, cloud]
version: 0.1.0
license: Apache-2.0
---

# Hunt brief

A hunt that starts without a brief produces two kinds of waste: probes against
assets nobody authorized, and a report that cannot answer "how much did you
cover". Both are avoidable in ten minutes, before the first request.

The output is a **brief**: a scope file, a target list, an account inventory, and
an exit condition. Nothing else. Do not start testing inside this skill.

## 1. Authorization is a file, not a memory

Write `kestrel-scope.json` in the target directory. Every later command reads it:
probe generators refuse to emit against an unlisted host, and packet validation
refuses to seal a CONFIRMED finding without an assertion timestamp.

```bash
mkdir -p targets/<program> && cd targets/<program>
kestrel scope init --program hackerone:<program-slug> --target <first-host>
```

Then fill it in by hand. Two rules:

- **In-scope entries come from the program page, quoted.** Not from a subdomain
  you found. `*.example.com` is a claim about a wildcard, so only write it if the
  program wrote it.
- **Out-of-scope wins.** `status.example.com`, blogs, third-party SSO, sandbox
  tenants, anything marked "do not test" goes in `out_of_scope`. The matcher
  gives it priority on purpose.

```bash
kestrel scope assert            # every in_scope entry, with the matching reason
kestrel scope assert --target https://api.example.com/v1/orders
```

If `assert` says OUT OF SCOPE, stop. A payout that requires arguing about scope
is not a payout. If the user says "it's my app", ask whose it is in production,
and test staging.

## 2. What you are actually testing

Each answer changes the plan:

| Question | Why it matters |
|---|---|
| How many accounts do you control? | One account = no cross-tenant bugs. Two = the highest-value class is open. |
| Same role or different roles? | Different roles turn horizontal bugs into vertical ones. |
| A second tenant/org you own? | Tenant isolation needs two tenants, not two users. |
| Source available? | White-box turns guessing into reading. |
| Mobile app, desktop app, CLI? | Each is a different trust boundary with its own skill. |
| prod / staging / dev? | Mutation risk. Prefer the one whose data loss is recoverable. |
| Rate limit or WAF to respect? | Determines pacing and whether brute force is allowed at all. |

If you have one account and no source, say so out loud in the brief. It sets a
ceiling on what can be proven, and a report that respects its ceiling is worth
more than one that pretends.

## 3. Define "done" as coverage, not effort

> Done = every asset in the scope file appears in the ledger with one of
> PROVEN / KILLED / CLEAN / BLOCKED / NOT_TESTED, and every PROVEN row has a
> packet that passes `kestrel packet check`.

That definition makes "no findings" a real answer and makes a half-finished hunt
visibly half-finished.

```bash
kestrel ledger init --target <host> --program hackerone:<slug>
kestrel ledger add --surface "api.example.com /v1/orders" --status NOT_TESTED --reason "not started"
kestrel ledger add --surface "web login flow" --status NOT_TESTED --reason "not started"
```

Seed rows for surfaces you already know. It is easier to mark a row done than to
remember what you never thought of.

## 4. Budget the expensive things

- **Requests.** A number you will not exceed against any single endpoint.
- **Accounts.** Which two are the cross-account pair, and which is A vs B. Write
  it down: packet requests carry `role: attacker` vs `role: owner`, and mixing
  them up invalidates the packet.
- **Blast radius.** Forbidden actions (delete, transfer, invite, email, pay) go
  in the scope file's `note` so the next session inherits the decision.
- **Devices.** Physical device present? Rooted? Which serial? A missing device is
  a `BLOCKED` row, not a reason to guess runtime behaviour.

## 5. Pick the first skill

```bash
kestrel route "exported activity webview bridge"
kestrel route "graphql introspection authorization"
kestrel route "electron preload ipc"
```

Read the top hit in full. If routing returns nothing, the surface is genuinely
unusual — say so and use `core/proof-discipline` directly instead of inventing a
methodology from memory.

## Output

```
targets/<program>/
  kestrel-scope.json     # authorization, checked
  coverage.json          # surfaces, all NOT_TESTED
  notes.md               # accounts, roles, blast-radius rules, exit condition
  packets/               # findings will live here
```

Show it, state the exit condition in one sentence, then move to a hunting skill.
