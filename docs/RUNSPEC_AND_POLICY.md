# RunSpec and the signed policy

## RunSpec

The RunSpec is what a run promises before it starts: the expected-source list, the
policy it will enforce, and the activation manifest it will use.

```json
{
  "sources": ["supervisor", "broker", "tool_service"],
  "policy_ref": "policy:dev-1",
  "activation_ref": "activation:1",
  "policy_fingerprint": "<sha256>",
  "fingerprint": "<sha256 of everything above>"
}
```

The fingerprint is the sha256 of the canonical RunSpec without the fingerprint field.
It is written into the `run_manifest` event, which the supervisor signs, and into
`run_manifest.json`. The verifier recomputes it and refuses the bundle when the two
disagree — that is what stops the expected-source list being edited after the run
started.

The expected-source list is the completeness contract. Every source in it must register
and must be finalized. A source that is expected and never appears is not a gap in the
data, it is a failed claim, and the verdict says `completeness: not_proven`.

## Policy

The policy is data and it is signed:

```json
{
  "policy_schema_version": "1",
  "policy_ref": "policy:dev-1",
  "version": "1",
  "body": {"version": "1", "containment": {...}, "authorization": {"default": "deny", "rules": [...]}},
  "fingerprint": "<sha256 of body>",
  "key_id": "ed25519:...",
  "signature": "<hex>"
}
```

`sentinel/containment/policy_engine.py` owns the one decision function. It is
deterministic and deny-by-default: the first matching rule wins, and no rule means the
policy's default, which is deny.

## Binding, and rebuilding the decision

Every bundle carries `policy_ref` and the policy fingerprint in its RunSpec, and a
`policy_loaded` event naming the same reference, fingerprint and version. The verifier
checks all three agree, then **rebuilds every recorded decision from the policy** and
compares it with what the evidence says.

A recorded decision that the policy does not produce is a failure even when the
allow/deny matches: a reason the policy did not generate is a claim the evidence cannot
support. The verifier never reads a final report to decide this; it reads the policy and
the events.
