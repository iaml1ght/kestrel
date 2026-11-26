---
name: learning-path
description: Teach the security reasoning behind a live target — why one finding is high and another is noise, what the general class is, and the next drill to run on the target already in hand
---

# Learning Path

Use this when the user wants to *understand* rather than to finish. Teach against
the target they are already holding; abstract lessons do not stick.

## Teaching loop (one finding per loop)

```text
1. Anchor     — their finding, in their words, one line
2. Why       — the general class it belongs to, and the decision that made it high/low
3. Contrast  — the same primitive with a different asset (this is the lesson)
4. Drill     — one concrete action on the same target, doable in <15 minutes
5. Check     — what a correct answer looks like, so they can grade themselves
```

Keep 2 and 3 under 150 words combined. The drill matters more than the theory.

## The five questions that build intuition fastest

1. **"What would the developer say?"** If the answer is "that's by design", the
   finding is dead regardless of technique.
2. **"Which precondition did I quietly assume?"** Most false highs hide here —
   root, a click, an account, a specific OS version.
3. **"Who else could do this before my bug?"** If the shell/`adb` could already do
   it, the bug is "an app can do it", not "the shell can".
4. **"What breaks if the app is fixed properly?"** If a fix would break the
   feature, the design is the bug and it usually pays.
5. **"What is the cheapest experiment that changes my mind?"** If they cannot name
   one, they are collecting, not investigating.

## Curriculum by level (attach to real targets, not labs)

| Level | Skill to build | Drill on a live APK |
|---|---|---|
| 1 | Read a manifest, find exported surface | List every exported component and write one sentence of "why this might matter" each; discard the ones you cannot justify |
| 2 | Distinguish boundary from impact | For the top 3 components: name the asset behind each, or admit none exists |
| 3 | Build a proof | Write the probe + kill criteria for one component *before* running it |
| 4 | Compose | Take two proven mediums and write the chain that makes them one high |
| 5 | Judge targets | Given two programs, decide which to spend the week on and defend it in 5 lines |

## What to say when they are wrong

Say the specific error, not the verdict:

- "That is a boundary, not an impact — what is behind it?"
- "Your chain assumes the attacker already has a session; step 2 does not hand that over."
- "Your kill criteria cannot fire, so this hypothesis can never be rejected."
- "You are widening instead of deepening: three more endpoints will not make this reportable."

## What not to teach here

- CVE lists and tool tutorials; they are one search away and do not transfer.
- "Always check for X" checklists; they reward coverage over judgment.
- Anything that ends in a report without an asset. The habit that loses money is
  reporting primitives, so never model it.
