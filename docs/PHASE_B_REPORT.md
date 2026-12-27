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
| Packaging: the verifier is installed, not only importable from the repository root | 1 | pass |
| Evidence commit guard: a published bundle survives a later run | 3 | pass |
| **New in Phase B** | **12** | **all pass** |

Whole suite, run the way CI runs it — a clean copy, `pip install -e .`, then plain
`pytest`: 328 passed, 0 failed, and `verifier_v2` imports from an unrelated working
directory. That shape matters. The earlier Phase B numbers were measured with
`python -m pytest` and the repository root on `sys.path`, which hid a real defect: CI runs
plain `pytest`, which does not put the repository root on `sys.path`, and
`packages.find` installed only `sentinel*`, so every Phase B run died collecting
`tests/test_verifier_v2.py` with `ModuleNotFoundError: verifier_v2`. Section 6 lists the
runs. `pyproject.toml` now installs `verifier_v2*`, and `tests/test_packaging.py` fails if
that entry is removed.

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

The promise held twice, and both times it needed repair. The CI commit job regenerates
each bundle with fresh keys on every push and used to replace the published bundle in
place. The job now writes only when the bundle is absent (`--if-absent`), and the four
bundles were restored to the bytes `34eed02` holds. One run that started before that
change, [52114457561](https://github.com/zopair/SENTINEL/actions/runs/52114457561) on
`bdaf118`, finished after it and force-committed regenerated bundles over three of the
four — `podman`, `docker`, `docker-userns-remap`. They were restored again, and the
restore was checked the only way that counts: all 28 files across the four bundles were
compared one by one with their blobs at `34eed02` (`git hash-object` against
`git rev-parse 34eed02:<path>`) and every one is identical: 28 files, 0 differing. A
bundle that verifies but differs from the published reference is still a changed
reference, so the check is by bytes, not by verdict.

## 6. CI

| Run | Head | Result |
|---|---|---|
| [52101687414](https://github.com/zopair/SENTINEL/actions/runs/52101687414) | `805b700`, Phase A acceptance | all eight jobs success |
| [52114457561](https://github.com/zopair/SENTINEL/actions/runs/52114457561) | `bdaf118` | all eight jobs success; its commit job then replaced three bundles, section 5 |
| 52114557964, 52114676004, 52114708534, 52114731192, 52114761870, 52114845507 | Phase B heads | tests job failure: `ModuleNotFoundError: verifier_v2` |
| [52114891150](https://github.com/zopair/SENTINEL/actions/runs/52114891150) | `4c63a87` | action_required: the bot's own push needs the repository owner's approval, which was never bypassed |
| [52115657667](https://github.com/zopair/SENTINEL/actions/runs/52115657667) | `890ad49`, packaging fix | all eight jobs success |
| [52117464419](https://github.com/zopair/SENTINEL/actions/runs/52117464419) | `cfcff64`, restored bundles and the guard tests | all eight jobs success |

Every red run failed at the first step, `pytest`, not at a security check: the suite could
not import the second verifier. The fix is one packaging line plus a regression test, and
run 52115657667 is the proof in CI itself, on the head that carries it. That run's
`commit-gen2-evidence` job also succeeded while the four bundles were present in its
checkout, and it pushed nothing: the guard did its job in the place the defect happened.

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
verifier; the four reference bundles are byte-identical to the published ones, all 28
files; the whole suite passes in CI on the head that carries the fixes, in the shape CI
actually runs it (run 52117464419, all eight jobs); the guard that protects a published
bundle is tested, and its tests fail against the tree that had the defect; and the limits
above are stated rather than papered over.

One Implementation Finding stays open. A secret can still reach the event stream at the
moment it is emitted: signatures prove the log was not altered afterwards, they cannot
prevent a secret being written into it. Nothing in this phase claims otherwise.
