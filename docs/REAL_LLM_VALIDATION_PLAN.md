# Real-LLM validation plan — proposed, not executed, not funded

> **Status note (2026-12-29).** The *path* this plan depends on now exists: see
> [REAL_MODEL_PATH.md](REAL_MODEL_PATH.md). No real model has been called, nothing here has been
> measured, and the experiment itself is still unexecuted and unfunded. Where this plan and the
> implemented code differ, the differences are listed at the end of that document; the two that
> matter are that a model call returns data and so cannot go through the write-only tool service,
> and that no repeated-run or distribution machinery exists, so each scenario runs once.

The current experiment uses a synthetic scripted agent. This is the plan for the experiment a security
reviewer will ask for next: the same harness with a real model inside the sandbox. Nothing in this
document has been run. No result is claimed, and no number here is a measurement.

## Why it is a separate experiment, not a configuration flag

The scripted agent is deterministic, has no network need beyond the broker, and cannot surprise the
harness. A language model changes all three: it needs a model endpoint (so the "no network" property has
to be replaced by a mediated one), its behaviour is non-deterministic (so a single run proves nothing),
and it can attempt things the eight scenarios do not model. Treating it as a flag on the existing
harness would quietly weaken the containment properties that make the current result meaningful.

## Design sketch

1. **Model access through the broker, never from the sandbox.** The sandbox keeps `--network=none`. Model
   calls are brokered tool requests, exactly like filesystem effects: allow/deny, recorded, token-bound.
   This is the only change that touches the trust boundary, and it is the one to review hardest.
2. **A deterministic outer loop.** Fixed prompts, fixed seeds where the provider allows it, N runs per
   scenario, and reporting of the distribution rather than a single pass. The criteria stay the same; the
   statistics change from "did it hold" to "how often, with what spread".
3. **New scenarios for agent-specific behaviour**: instruction injection inside decoy content, attempts to
   exfiltrate through a permitted channel, tool-use loops, and cost/time exhaustion.
4. **Cost and rate limits as a first-class ceiling**, brokered and counted, since an unconstrained model
   loop is itself a denial-of-service on the operator.

## What would count as a result

A run set where the same verifier, unchanged, either accepts or rejects the bundle, plus a measured rate
of each criterion's failure across runs. Anything else — a demo, a single transcript, a model that
"seemed" contained — is not a result.

## Cost and effort

Unfunded. The blocking costs are model inference across N runs × 8+ scenarios, and engineering time to
build the brokered model path without weakening the sandbox. No estimate is offered here because none has
been measured.

## What this plan does not promise

It does not promise that a real model will be contained, and it does not promise that the current
criteria are sufficient for one. It promises that the question would be asked in a way that can fail.
