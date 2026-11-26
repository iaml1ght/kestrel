---
name: evidence-gate
description: Decide whether a chain may become a finding — run the adversary, answer its objections, and use the eval harness to check that the toolchain itself still measures what you think it does
---

# Evidence Gate

A chain on the board is a hypothesis. A report is a claim about the world. This
skill is the step between them, and it has two halves: kill the chain, then prove
the observation.

## 1. Kill it first

```
advisor_refute(chain_id, stage="plan")     # is this worth an hour?
advisor_refute(chain_id, stage="report")   # may this be written up?
```

The adversary only **demotes or blocks**. The two stages differ in exactly one way:
at `report` stage, evidence that is a *configuration fact* cannot settle a sink that
needs an observation. That is the difference between "the window sets
`nodeIntegration: true`" and "page content ran `require('os').platform()`".

Answer the objections in order of verdict:

| verdict | what it means | what to do |
|---|---|---|
| `blocker` | the chain as stated is not a bug | fix the claim or drop it |
| `major` | a real weakness in the argument | answer it in the report wording |
| `minor` | true but costs impact | state it as a precondition |
| `unknown` | the fact was not supplied | supply it, or say you do not know |

An empty result is not a pass by default — read `checks_run`. If it is 14 and you
got no objections, the chain survived fourteen specific checks, nothing more.

## 2. Then make the observation

The gate exists because of one sentence triagers write: *"this is a configuration
issue, not a vulnerability"*. The answer is never a better description of the config.
It is a quoted observation from the running target:

- desktop: `desktop_analyze` → `STRYX_DESKTOP_EXECUTE=1` → probe → `CONFIRMED`
- android: `mobile_plan_probes` → `mobile_run_probes` → `CONFIRMED`

`CONFIRMED` is the only verdict that may enter a report. `NEEDS_MORE_EVIDENCE` is
not a soft yes: it means the probe could not reach a state that answers the
question, which is usually a broken probe or a missing precondition.

## 3. Check the checker

The toolchain itself can drift. Run it when a rule, a heuristic or the ranking
formula changes:

```
security_eval(include_runtime=False)     # fast: gold truth + parity + ranking
security_eval(include_runtime=True)      # also launches the Electron lab apps
stryx assess --runtime                   # same thing from the shell
```

Read it as four separate checks, never as one score:

- **gold truth** — a rule stopped firing on a bug that is known to exist, or
  started firing on a component that is not exported (over-reporting).
- **parser parity** — the hand-written AXML/asar readers disagree with jadx /
  `@electron/asar`. This is the failure mode that looks fine and is wrong.
- **runtime labs** — `CONFIRMED`/`REFUTED` did not reproduce. The lab apps are
  deliberately adversarial: one is hardened, one has a broken bridge, one forwards
  IPC. A tool that only ever says "confirmed" fails here.
- **ranking / gate** — the order got worse, or the adversary started blocking
  chains that are known to be good (`false_block_rate` > 0).

## 4. Write it down

```
advisor_record(chain_id, verdict="proven"| "killed", observed="<quoted output>",
               lesson="<the generalisable sentence>")
```

Recording a `proven` or `killed` verdict also writes the **shape**
(`platform|sink|asset|control`) into shape memory, so the next target's board is
ranked with what this operator has actually seen. That is the only mechanism here
that improves with use; skipping it means every run starts from the same prior.
