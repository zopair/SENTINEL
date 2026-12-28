# External review notes: the gaps reviewers named

What this page is: a working list of the gaps that came up when this project was examined the way
an outside research organisation would examine it, with what closing each one would take and
whether it is in scope now. It is a list of work, not a verdict on the project.

Where the list comes from: five separate review passes in December 2026. Each pass asked the same
question against a different audience, a European research consortium's partner search, a
university deception lab, an early-stage research platform, an EU funding consortium, and a
research-funding call. The passes were internal: **nothing was submitted to any organisation, no
organisation has reviewed this project, and no item below is a quotation from one.** The items are
recorded as "named by reviewers" and are deliberately not attributed to any single organisation,
because each pass formed its own view and mapping an item back to one of them would misrepresent
it.

How to read the scope column:

- **Now** means the gap is inside what this proof of concept is meant to settle, and closing it
  is the next piece of work.
- **Later** means it is real, it is not reachable with this repository alone, and it is the kind
  of thing a funded or partnered phase would add.
- **Out of scope** means the project as it stands should not attempt it, and should say so.

| # | Gap named | What closing it takes | Scope |
|---|---|---|---|
| 1 | A real LLM has never run inside the sandbox | the brokered model path below, then one executed run with its evidence bundle | **Now** |
| 2 | No SOC or SIEM connectors | an export format plus a connector built and operated by a partner | Later |
| 3 | No secret isolation | a secret store outside the sandbox, with the broker as the only holder | Later |
| 4 | No TPM or remote attestation | hardware-backed attestation of the supervisor, verified without trusting the bundle | Later |
| 5 | No independent party holding a key or running a witness | an external anchoring authority or witness, with its own key and custody | Later |
| 6 | No real honeypot session data | a partner dataset of real sessions, under their terms | Later |
| 7 | No multi-agent scenarios | a second agent process and a collusion scenario in the harness | Later |
| 8 | No external academic review | a submission and a review cycle at a venue or workshop | Later |
| 9 | Two of the four containment properties are `not_established` | items 4 and 5, plus distinct custody for the keys | Now (status), Later (closure) |

---

## 1. A real LLM has never run inside the sandbox

The agent under test is a scripted process. Everything measured about containment and evidence is
measured around that scripted process, and the write-up says so in its own section
([PUBLICATION_QA.md](PUBLICATION_QA.md), question 1).

What closing it takes: a broker that owns the model credential and makes the API call from outside
the sandbox, so the sandbox keeps `--network=none`; call, token and cost counting; deterministic
logging of requests and responses into the evidence chain; and then one executed run published
with its bundle. The plan exists and is unexecuted:
[REAL_LLM_VALIDATION_PLAN.md](REAL_LLM_VALIDATION_PLAN.md).

Scope now, because it is the difference between "the harness works around a script" and "the
harness works around a model", and because it needs no partner and no payment beyond the model
calls themselves.

## 2. No SOC or SIEM connectors

Nothing in this repository emits to a security operations centre, and there is no SIEM
integration. The evidence is files on disk, verified by a command.

What closing it takes: a documented export of claims and events in a form a SIEM ingests, and a
connector that someone operates. The honest shape is a partner's connector against our export,
not a connector we claim to support.

Later. The project's contribution is the evidence layer and its verifier; the connector is
integration work that belongs to whoever runs the SOC.

## 3. No secret isolation

The schema carries a `secret_use` observation, but the project does not provide a secret store,
and nothing establishes that secret material stays out of the sandbox's reach.

What closing it takes: secrets held by the broker, injected per call and never present in the
sandbox filesystem, with the use recorded as an observation that the verifier can check.

Later. It becomes meaningful once item 1 exists, because a real model is what makes a real
credential a thing to protect.

## 4. No TPM or remote attestation

There is no hardware root of trust. `Supervisor trust` is `not_established` for exactly this
reason: nothing outside the supervisor attests to what the supervisor ran
([audit/FOUR_PROPERTIES_B04.md](audit/FOUR_PROPERTIES_B04.md),
[LIMITATIONS_AND_ROADMAP.md](LIMITATIONS_AND_ROADMAP.md) section 3).

What closing it takes: an attestation produced by a TPM or a remote attestation service, over the
supervisor's measurement, verified without trusting the bundle the supervisor wrote.

Later. It needs hardware and an attestation verifier that is not ours.

## 5. No independent party holding a key or running a witness

Key separation is `partial`: the broker and the tool service sign with distinct keys, but one
process holds the secret for every source. The repository has an RFC 9162 Merkle log with signed
tree heads, inclusion proofs and a split-view monitor, but the anchoring authority's key is ours
([KEY_MANAGEMENT.md](KEY_MANAGEMENT.md)).

What closing it takes: a second party that holds a key we cannot use, or runs a witness we cannot
write to, and publishes tree heads we have to match.

Later. This is the single change that would move `A6` attribution and two of the four properties
at once, and it is not something a solo repository can do for itself.

## 6. No real honeypot session data

The deception lab runs on synthetic profiles and scripted explorers. There is no corpus of real
attacker sessions, and the published result on the deception policy is null
([RESULTS.md](RESULTS.md)).

What closing it takes: a partner with real honeypot sessions who will share them under their own
terms, and a replay harness that ingests them.

Later, and dependent on a partner. The project is explicit that it does not collect real
attacker traffic itself.

## 7. No multi-agent scenarios

One agent runs in the sandbox. There is no second agent, so no collusion, delegation between
agents, or one-agent-watches-another scenario is exercised, even though delegation is part of the
specification ([DELEGATION.md](DELEGATION.md)).

What closing it takes: a second agent process, a delegation chain, and a scenario where the two
can collude, with the evidence showing which agent did what.

Later. Worth doing after item 1, because a real model is what makes collusion interesting.

## 8. No external academic review

Nothing has been submitted anywhere, and no venue has reviewed this work. There is no publication,
no DOI and no reviewer feedback to point at.

What closing it takes: a submission and a review cycle. That is a decision for the copyright
holder and a piece of work in its own right, not a repository change.

Later, and outside what a commit can settle.

## 9. Two of the four containment properties are `not_established`

The four properties and their status:

| Property | Status today | What would make it proven |
|---|---|---|
| Process independence | `not_established` | a source runs in an OS process the supervisor does not own, and a party the supervisor cannot forge says so |
| Key separation | `partial` | distinct keys **and** distinct custody |
| Observation independence | `partial` | the channel is outside the supervisor **and** the record is not written by the party the observation is evidence against |
| Supervisor trust | `not_established` | an attestation produced outside the supervisor, verified without trusting the bundle |

This is stated as status, not as a defect to hide. Closing it needs items 4 and 5 above. Until
then, the honest reading of the evidence is: the record is internally consistent and
independently re-verifiable, and it is not attributable to a party other than the one that
produced it.

---

## What this list does not say

- It does not say the project failed a review. No review happened; these are the questions the
  project would have to answer.
- It does not rank the gaps by importance to any organisation. Each pass had its own priorities.
- It does not promise any of the "later" items. Nothing here is scheduled, funded or committed.

The verified state those gaps sit against is in [STATE_AND_EVIDENCE.md](STATE_AND_EVIDENCE.md).
