# Phase B report: the published specification and the second verifier

## 1. Git state

* Branch `feature/evidence-v2`, draft pull request
  [#14](https://github.com/zopair/SENTINEL/pull/14). Phase B starts from the Phase A
  acceptance SHA `805b700`.
* End: `8e3f2fc` — the commit that restores the four reference bundles. The commit that
  adds this report comes after it and changes documentation only.
* No merge, no tag, no release. `main`, AEGIS and every other repository untouched.

## 2. Architecture

New:

| Component | Role |
|---|---|
| `specs/EVIDENCE_SPEC_v1.0.md` | the frozen specification, pinned by sha256 |
| `specs/EVIDENCE_SPEC_v1.1.md` | the current version: 1.0 plus two clarifications found while implementing |
| `specs/frozen.json` | the pin: both versions' hashes, and the JSON Schema the details rules come from |
| `verifier_v2/ed25519.py` | Ed25519 written for this verifier, checked against RFC 8032 |
| `verifier_v2/canonical.py` | its own canonical encoder |
| `verifier_v2/verify.py` | the verifier: schema, activation, keys, chains, completeness, policy, verdict |
| `scripts/differential.py` | differential corpus and the mutation harness |

Nothing is shared. `verifier_v2` imports nothing from `sentinel`; it has its own crypto,
its own encoder and its own rule implementations. A test parses every file under
`verifier_v2/` and fails on any `sentinel` import; a second test fails if the two
verifiers ever share a module name.

## 3. Security: what a second verifier actually proves

It proves the verdict is not an artefact of one implementation. If the first verifier
quietly accepts a bad hash, a truncated log or an absent source, the second one refuses
the same bundle — that is demonstrated, not asserted, by the mutation harness.

What it does not prove: both verifiers were written by the same author from the same
understanding. Independence here is structural and behavioural, not social. Agreement
between them is evidence that the specification is implementable and the checks are real;
it is not proof that the checks are complete. The specification, not the agreement, is
what a third party should implement.

## 4. Tests

| Group | Count | Result |
|---|---|---|
| Verifier v2: RFC vectors, independence, reference bundles, rejections | 7 | pass |
| Differential and mutation harness | 1 | pass |
| **New in Phase B** | **8** | **all pass** |

Whole local suite after Phase B: 267 passed, 0 failed (one module, `tests/test_adapters.py`,
cannot be collected locally because `hypothesis` is not installed here; CI installs it).

The differential harness itself is the substantive check: 4 reference bundles, 8 tampered
bundles, 5 injected faults — see section 7.

## 5. Evidence

The four generation-2 bundles are the fixed reference, published by run
[52101687414](https://github.com/zopair/SENTINEL/actions/runs/52101687414) on head
`805b700` and committed by `34eed02`:

| Backend | Bundle | Both verifiers |
|---|---|---|
| bubblewrap | `artifacts/gen2/agent-process-containment/` | proven |
| rootless Podman | `artifacts/gen2/agent-process-containment-podman/` | proven |
| Docker with userns-remap | `artifacts/gen2/agent-process-containment-docker-userns-remap/` | proven |
| Docker without userns-remap | `artifacts/gen2/agent-process-containment-docker/` | proven (the run's own criteria failure stands) |

One thing had to be corrected to keep that promise. The CI commit job was replacing a
published bundle on every push, because each run regenerates its bundle with fresh keys.
The job now writes only when the bundle is absent (`--if-absent`), and the four bundles
were restored to the published ones. A published bundle is not a file that the next run
may overwrite.

## 6. CI

* Phase A acceptance run:
  [52101687414](https://github.com/zopair/SENTINEL/actions/runs/52101687414), all eight
  jobs success.
* Phase B runs: the newest head's run is recorded in the handover message. One earlier run
  (#331) sat waiting for a GitHub approval because its push touched the workflow file;
  that approval belongs to the repository owner and was never bypassed. It was treated as
  a non-blocking check throughout.

## 7. Threat review: differential and mutation

`scripts/differential.py`, run from a fresh clone of the branch:

| Case | First verifier | Second verifier |
|---|---|---|
| the four reference bundles | proven | proven |
| truncated tail | not_proven | not_proven |
| mid-chain deletion | not_proven | not_proven |
| absent source (recorded, not deleted) | not_proven | not_proven |
| one bad signature | unverified | unverified |
| non-canonical timestamp | unverified | unverified |
| changed policy | not_proven | not_proven |
| changed activation manifest | not_proven | not_proven |
| missing finalization | not_proven | not_proven |

Zero divergence on the reference bundles; no tampered bundle accepted by either.

| Fault injected into the first verifier | Mutated first verifier | Second verifier |
|---|---|---|
| flipped criterion | proven | not_proven |
| skipped event | proven | unverified |
| accepted bad hash | proven | unverified |
| accepted truncated log | proven | not_proven |
| accepted absent source | proven | not_proven |

Every injected fault is caught by the second verifier. That is the property the phase
exists to demonstrate.

## 8. Documentation

[`specs/EVIDENCE_SPEC_v1.1.md`](../specs/EVIDENCE_SPEC_v1.1.md) (normative),
[`specs/frozen.json`](../specs/frozen.json) (the pin),
[EVIDENCE_GENERATIONS.md](EVIDENCE_GENERATIONS.md) now points at both verifiers and the
specification, and [EVIDENCE_SCHEMA_SPEC.md](EVIDENCE_SCHEMA_SPEC.md) remains the
implementation-side description of the schema.

## 9. Limitations

1. **Partial independence.** One author wrote both verifiers. Structural independence is
   real and tested; agreement between them is not proof of completeness.
2. **The specification needed two clarifications.** Implementing it exposed two
   underspecified points: whether a fractional value is allowed anywhere (it is allowed in
   the policy body only) and exactly which fields the activation signature covers (all but
   `key_id` and `signature`). Both are now stated, in version 1.1. Version 1.0 is kept
   unchanged rather than edited.
3. **Secret at emission remains open.** A source that writes a secret into an event before
   signing produces a valid bundle, and the verifier accepts it. The secret scan is the
   only control, and nothing in this phase or its signatures prevents that leak. No
   document claims otherwise.
4. **No anchoring.** The evidence is not anchored outside the repository; that is Phase D.
5. **Read and secret coverage.** `read_effect` and `secret_use` remain reserved and
   inactive.

## 10. Scope confirmation

Phases C through F are not implemented: no read or secret monitoring, no external
anchoring, no reporting framework, no delegation chains, no dashboard, no eBPF, no
multi-host, no SIEM or OTel integration. AEGIS and every other repository are untouched.
No historical evidence was modified: the four published bundles were restored to exactly
the bytes that run 52101687414 produced, and the generation-1 bundles keep their hashes.

## 11. Verdict

**PHASE B ACCEPTED**

The specification is frozen, versioned and pinned to a commit; the second verifier imports
nothing from the first and shares no module with it; the two agree on every reference
bundle and refuse every tampered one; all five injected faults are caught by the second
verifier; the reference bundles are unchanged; CI runs the whole thing; and the limits
above are stated rather than papered over.
