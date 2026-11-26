---
name: writing-the-report
description: Turn passing packets and a coverage ledger into a submission a triager can accept without asking anything. Covers the report skeleton, quoting evidence so it is checkable, severity that survives a downgrade, out-of-scope rebuttals, redaction, and the coverage section that makes "no findings" honest. Use after a packet passes kestrel packet check, when writing a HackerOne/Bugcrowd/Intigriti submission, when a report was closed as informational or N/A, or when the user asks to "write it up".
triggers:
  - write report
  - submit
  - hackerone report
  - bugcrowd
  - cvss
  - severity
  - triage
  - disclosure
platform: [web, api, android, desktop, cloud]
version: 0.1.0
license: Apache-2.0
---

# Writing the report

A report is not a description of a bug. It is an **argument that can be checked by
someone who was not there**, using only what you gave them. Every section removes
one question from the triager's queue.

## 0. Precondition: a passing packet

```bash
kestrel packet check packets/<id>.json     # must print PASS
```

If it prints FAIL, you are not writing a report yet. The failures name the missing
arm — go get it. No report has ever been rejected for having too much evidence.

## 1. Skeleton

```markdown
## Summary
One paragraph: who can do what to whose asset, and what the target failed to check.

## Impact
The asset, how many people are affected, and what an attacker holds at the end.

## Steps to reproduce
Numbered. Every request verbatim, with role labels (attacker A / victim B).
One command per line, copy-pasteable, no ellipses.

## Evidence
The two-arm request/response pair, quoted. The control. The runtime output.

## Root cause
The line that should have checked and did not, or the design that assumed a
boundary it does not have. Cite the file/route/handler.

## Remediation
The specific check, at the specific place. One paragraph.

## Coverage
What else was tested and what was not. This is what makes you credible.
```

Platform templates (HackerOne, Bugcrowd VRT, Intigriti, Immunefi) differ in
wording, not in substance. Fill the substance first.

## 2. Reproduce section: the bar

The reader must run your steps and see your observation **without your
environment**. That means:

- **Identifiers, not descriptions.** `GET /api/v1/invoices/9001`, not "the
  invoice endpoint". Placeholders only where a value cannot be shared, and then
  say which property matters (`<victim_uuid>` — any UUID works).
- **Role labels on every request.** `role: attacker (free account)` /
  `role: victim (paid org)`. Two-arm evidence is unreadable without them.
- **Redacted, not altered.** Replace a session token with `<A_TOKEN>`, keep the
  header name and length. Do not clean the request so much that it stops
  reproducing.
- **State the precondition** in step 1: "victim has at least one invoice".
- **No automation required.** If a script is needed, inline it and keep it
  short enough to read.

## 3. Impact that survives a downgrade

Triagers downgrade when impact is *possible* rather than *shown*. Write only what
your evidence supports, then one sentence of bounded escalation:

> Confirmed: any authenticated user can read any other user's invoice, including
> billing name, address, and amount. The id space is sequential, so enumeration
> is trivial (200 responses for three consecutive ids belonging to another
> account). I did not attempt to modify or delete records.

That last sentence is why the rest is believed.

| Weak phrasing | Strong replacement |
|---|---|
| "could lead to account takeover" | "returns the victim's session token in the response body" |
| "may access sensitive data" | "returns name, address, and last-4 for any account id" |
| "potential RCE" | "executes `id` as the app user; output below" |
| "affects all users" | "ids are sequential; 3 of 3 sampled returned other tenants' data" |

State the CVSS vector you used and the one line of reasoning. If the program uses
VRT, map to the category and say why if it under-rates the impact.

## 4. Rebuttals, prepared in advance

A closure costs a week; write these before submitting.

**"Out of scope / by design."** Quote the program's own text and the asset in the
scope list, then name the difference between the design and the defect:
- by design "shared links are public" — defect "a private object's link is
  returned to any user who asks".
- by design "debug info is available" — defect "the debug endpoint returns other
  tenants' data, not the caller's".

**"Requires user interaction."** Name the interaction and its realistic delivery:
a link in a document, a shared file, a QR code, a support ticket. Then the cost to
the attacker versus the gain.

**"Low impact / informational."** Name the asset and who can reach it. Disclosure
of a secret that grants write access is not informational.

**"Duplicate."** You cannot argue this one; you can only be early. Search
disclosed reports on the asset before submitting.

**"Rate limiting makes it impractical."** Measure it. "200 req/s for 60 s, 12k
ids, all 200 OK" ends the argument.

## 5. Redaction and hygiene

- Remove other users' real PII; keep a shape-preserving sample and say it is
  redacted.
- Never paste a live credential. Show first/last 4 characters, state the scope it
  grants, rotate through the program's channel.
- Delete test data you created, if the app allows; otherwise say what remains.
- No other program's data, not even as an example.
- Keep your own account identifiers out of public attachments.

## 6. Coverage section: the honest part

Pull it from the ledger, not from memory:

```bash
kestrel ledger render > coverage.md
```

Include surfaces tested with no finding, hypotheses killed and why (this is what
separates a hunter from a scanner), surfaces not tested with the blocker, and
anything out of scope you deliberately did not touch.

If the report has no findings, this section **is** the report: "nothing was found
in these N surfaces; these M were not covered, because X". "No vulnerabilities
found" with no coverage is not a deliverable.

## 7. Final pass

Read it as the person who will close it. Per paragraph: *what would I need to
check this?* If the answer is "their word", rewrite it.

- [ ] `kestrel packet check` passes; packet id referenced in the report.
- [ ] Two-arm evidence visible, roles labelled, tokens redacted.
- [ ] Control present and explained.
- [ ] Root cause cites a concrete handler/file/line or a concrete design gap.
- [ ] Impact states what is held, not what could happen.
- [ ] Coverage section present, pulled from the ledger.
- [ ] No live secrets, no third-party PII beyond a redacted shape.
- [ ] Title says the bug: `<component> allows <actor> to <impact>`.
