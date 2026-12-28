# Claims, and the report generated from them

A verdict is one word. A reader needs to know which statements that word covers, what each of
them rests on, and where the evidence stops. This page describes the claims model and the
three-level report, both of which are generated rather than written.

## The claim

A claim is a structured record, not a sentence someone typed:

| Field | Meaning |
|---|---|
| `id` | stable name, such as `read-10` or `agent-claim-46` |
| `statement` | generated from the claim's own fields |
| `state` | one of `proven`, `not_proven`, `unverified`, `unanchored`, `not_tested` |
| `evidence` | the events that support it, as `{event_type, sequence, source}` |
| `evidence_generation` | `2.0` or `2.1`: which rules the evidence was recorded under |
| `schema_version` | the schema the bundle declares |
| `verifier` | the implementation that reached this state |
| `coverage_gaps` | what the sensor could not see about this claim |

The vocabulary is closed and ordered, worst first: `unverified` > `not_proven` > `unanchored`
> `not_tested` > `proven`. A claim that rests on the agent's own account is `not_proven` by
construction; a claim about a read that falls outside its coverage scope or inside a recorded
gap is `not_proven` by construction. Neither can be talked up by the surrounding evidence.

## The report

Three levels, in this order:

1. **Summary** — the count of claims in each state, the bundle's verdict, and the worst claim.
   The last two are deliberately separate: every bundle carries at least one claim that is
   `not_proven` because it rests on the agent's own account, and folding that into the bundle
   verdict would make every bundle read as unproven.
2. **Claims** — one line per claim, with its state, its statement, how many events support it,
   its generation, schema, verifier and the number of gaps.
3. **Evidence** — one row per evidence reference, so every claim can be traced to the exact
   events it rests on.

`scripts/claims_report.py` writes the report and, with `--json-out`, the claims themselves.
Nothing in either is hand-written: change a claim and the report changes with it, which is
also how the tests check it — rendering the same claims twice must produce the same bytes.

## What the report cannot do

The report cannot say more than its claims. If a claim is `not_proven`, the prose cannot make
it proven, because there is no prose: there is a rendering of the claims. That is the point.
The limits that remain are the ones the evidence itself has: a secret handed to the agent
cannot be shown to be un-leaked, a read outside the observation path is invisible, and an
anchor proves a fingerprint and an ordering, never the truth of the content.
