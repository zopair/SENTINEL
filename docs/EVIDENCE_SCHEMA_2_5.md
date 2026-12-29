# Evidence schema 2.5: the effect names the decision that authorized it

**Status:** implemented and tested on this branch; the committed bundles and the default runs stay
on 2.4 until the reference bundles are regenerated on purpose. This document states exactly what
2.5 adds, what it changes for existing bundles, and what it does not prove.

## The gap 2.5 closes

A bundle records two separate things about a mediated action: the broker's decision
(`authorization_decision`, which carries a `request_id`) and the tool service's effect
(`mediated_effect`, which carried only the action, the resource, the outcome and the artifact
hash). A reader could only join them by action and resource. Two requests for the same action on
the same resource are therefore indistinguishable: a bundle cannot say which decision an effect
belongs to, and an effect that ran after a refusal can only be spotted by reading the sequence and
hoping the pairing is unique.

2.5 makes the join exact. The broker mints the `request_id` into the capability token it issues,
the tool service reads it back out of the verified capability, and the effect records it.

## What changes

| Where | 2.4 | 2.5 |
|---|---|---|
| Capability token payload | run id, action, resource, nonce, expiry | the same, plus `request_id` |
| `mediated_effect.details` | action, resource, executed, reason, sha256 | the same, plus `request_id` (nullable) |
| Envelope | `recorded_by`, `emitter_pid` | unchanged |
| Event types | the 2.4 set | unchanged: 2.5 adds a detail field, not a type |

`request_id` is nullable for one case only: an effect the tool service refused before it could read
the capability has no id to name, and a null says that. The schema checks the shape; the verifier
is what refuses a null on an executed effect.

## What the verifier checks

In a 2.5 bundle, for every `mediated_effect`:

- an executed effect must name a `request_id`;
- that `request_id` must match an `authorization_decision` in the same bundle;
- the decision must be for the same action and resource the effect records;
- an executed effect may not sit behind a decision other than `ALLOW`.

A missing id, an id with no decision, an id for a different action or resource, and an execution
behind a refusal are each a failure of the named check `execution_bound_to_decision`, in both
verifiers. `tests/test_request_id_binding.py` builds correctly signed and chained bundles for each
of those cases, so the rule is exercised on intact bytes rather than on a tampered log.

## What does not change

- **Reference bundles.** `specs/reference_bundles.json` pins bundles at schemas 2.0 to 2.4, and
  their bytes are untouched. A 2.4 bundle is still judged by the 2.4 rules; the new field is not
  read there and is not allowed to appear there.
- **Generation 1 and Generation 2 compatibility.** No event type was added or retired, no envelope
  field changed, and no existing detail field changed meaning. A 2.4 bundle verifies exactly as it
  did before.
- **The committed artifacts.** They stay at their own versions. Switching the default emitter is a
  separate decision, because it would rewrite every committed bundle.

## How to produce a 2.5 bundle

The brokered model path is the first emitter:

```bash
python -m sentinel.cli model-path \
  --gen2-output-dir artifacts/gen2-observations/model-path-2.5 \
  --gen2-schema-version 2.5 \
  --force
```

Then verify it the same way as any other bundle:

```bash
python scripts/verify_gen2_bundle_v2.py \
  --bundle-dir artifacts/gen2-observations/model-path-2.5/model_broker \
  --allow-unanchored
```

The containment harness accepts the same choice through `run_all(..., gen2_schema_version="2.5")`.

## What 2.5 does not prove

It proves that the effect names a decision in the same bundle, and that the decision authorized that
action on that resource. It does not prove that the broker is honest, that the decision was the right
one, or that the tool service could not have written an effect under a decision it never received:
the broker and the tool service are threads inside the supervisor's process, and the recorder holds
the keys. Those limits are stated once, in the README section "Limits and the four properties", and
2.5 does not move any of them.
