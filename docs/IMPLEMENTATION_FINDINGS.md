# Implementation findings, evidence generation 2

Things found while building Phase A, recorded where they belong instead of
being smoothed over. Each one names its slice and what it means for the claims.

## A1 — schema and activation

1. **The schema is not frozen yet.** Version 2.0 exists and is validated
   strictly, but the roadmap freezes it at the end of Phase A. One correction
   has been made under that rule: `source_checkpoint` carries the checkpointing
   source in its envelope, because the roadmap says each source signs its own
   checkpoint. Recorded here so the change is not silent.
2. **Reserved types are rejected at the schema layer as well as at activation.**
   A verifier cannot be talked into accepting `read_effect` or `secret_use`
   before their phase by editing a manifest alone.

## A2 — identity, ordering, completeness

3. **The supervisor is the trust anchor.** Registration binds a key to a
   process fingerprint, and the fingerprint check compares what the supervisor
   observed with what it registered. If the supervisor is compromised, both
   sides of that comparison are the attacker's. This is the declared boundary,
   not a gap that a later check closes.
4. **Per-source chains, not one global chain.** Each source chains its own
   events; the supervisor's receive order is the global order. A conflict
   between the two is rejected. This deliberately does not claim distributed
   ordering across hosts.
5. **A rotated key stays attributable.** Key state is resolved per event
   sequence, so events signed before a rotation keep their attribution and
   events after it must carry the successor.

## A3 — signed policy

6. **Development keys only.** No production root key exists in this branch, and
   none was requested. The offline root is described in `keys.py` and exercised
   only through development material.
7. **The decision function is the policy's, not the broker's.** The verifier
   recomputes every recorded decision from the policy document. A decision whose
   reason differs from the policy's own reason is a failure even when the
   allow/deny matches, because a reason the policy did not produce is a claim
   the evidence cannot support.

## A4 — verifier split and bundles

8. **The published docker bundle stays a failure.** `agent-process-containment-docker`
   was published with `verified: false` (7 of 8 criteria, no user-namespace
   remapping). The frozen legacy verifier reproduces that verdict. Nothing here
   converts it into a pass.
9. **Generation-2 bundles are not produced yet.** The harness still writes
   generation-1 evidence. Wiring the recorder into the harness, so a real run
   signs its events as they happen, is the next step. It is not done, and no
   synthetic bundle is standing in for it.
10. **Static analysis and the documentation contract are part of the gate.**
    Two CI failures were caught and fixed at the cause: a document missing from
    the index, and a local variable named `requests` that static analysis read
    as the HTTP library.
