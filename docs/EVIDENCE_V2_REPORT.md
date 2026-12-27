# Evidence v2: phases A to F, in one record

This is the full record of the evidence-v2 work on `feature/evidence-v2`: what each phase
delivers, every defect found and how it was closed, the commits, the CI runs, the test
counts, the independent verification, the pin that protects published evidence, and the
limits that remain. Everything here is taken from the repository and from the GitHub runs.
Where a number could not be established, it is not given.

Two shorter documents already cover the first two phases in their own words:
[PHASE_A_REPORT.md](PHASE_A_REPORT.md) and [PHASE_B_REPORT.md](PHASE_B_REPORT.md). This
document summarises them and carries phases C, D, E and F, which had no separate report.

## Summary

| Phase | What it delivers | Acceptance head | CI run |
|---|---|---|---|
| A | Frozen event schema 2.0, source identity and ordering, signed policy, verifier split, first generation-2 bundles from real runs | `805b700` | [52101687414](https://github.com/zopair/SENTINEL/actions/runs/52101687414), eight jobs success |
| B | The specification as a frozen document and an independent second verifier built from its text, with differential and mutation testing | `cfcff64` | [52117464419](https://github.com/zopair/SENTINEL/actions/runs/52117464419), eight jobs success |
| C | Schema 2.1: reads and secret uses become observations, each event carries its sensor, source, fidelity and coverage gaps; four real 2.1 bundles | `98053e7` | [52129144116](https://github.com/zopair/SENTINEL/actions/runs/52129144116), eight jobs success |
| D | Anchoring outside the bundle: an RFC 9162 log, signed tree heads, inclusion and consistency proofs, a split-view monitor, key rotation and compromise rules | `5543b4f` | [52134035054](https://github.com/zopair/SENTINEL/actions/runs/52134035054), eight jobs success |
| E | The claims model and the three-level report, generated from claims rather than written | `6711786` | [52136352234](https://github.com/zopair/SENTINEL/actions/runs/52136352234), eight jobs success |
| F | Delegation chains with attenuation: a widened scope, a gap, an unsigned link or an extended expiry is refused | `6711786` | [52136352234](https://github.com/zopair/SENTINEL/actions/runs/52136352234), eight jobs success |

The last batch, which carries the fix to the overwrite defect described in section 10, is
head `04e3282` and its CI state is recorded in section 11.

## How the work reached the branch

The work was authored as a commit series in a local worktree and uploaded file by file
through GitHub's web upload, because that is the route available on this machine. Two
consequences follow, and both matter when reading the history:

* The branch history shows upload commits (`Add files via upload`) and the CI evidence
  commits, not the authoring commits. The authoring series is listed per phase below so the
  reasoning is recoverable; the SHAs of that series are not on the branch.
* Each upload directory became its own commit, so the tree is briefly inconsistent between
  them. Several intermediate commits therefore have a red CI run. The commit that completes
  a batch is the coherent tree, and the green run on that commit is the one that counts. The
  CI ledger in section 11 says so run by run rather than hiding it.

## Phase A: the evidence generation 2 foundations

**Delivers.** A frozen event schema (version 2.0) with a strict validator and a signed
activation manifest; per-source identity, per-source signing, per-source chains and a
completeness rule tied to an expected-source list fixed by a RunSpec fingerprint; a signed
policy whose every decision the verifier recomputes; the verifier split, where the original
verifier is frozen as `sentinel/legacy/verifier_v1.py` and never reinterpreted; and the
first generation-2 bundles produced by real sandboxed runs rather than by synthetic
fixtures.

**Commits** (authoring series): `4284cdf` schema, validator and activation manifest;
`30aa0e2` source identity, ordering and completeness; `a75e2e1` signed policy engine and
decision rebuild; `fc51cf9` the frozen legacy verifier and the generations document;
`07e1080`, `1baa2d5`, `b763936`, `c981b25` generation-2 bundles from real runs and the
tamper corpus; `23a8a79`, `4f8f9fe` CI wiring; `9e538e4` the schema, activation, key
management, RunSpec and limitations documents; `213ec36` the adversarial review;
`94d2e3a` the Phase A report and the committed bundle; `805b700` the acceptance head.

**Evidence.** Run 52101687414 on `805b700` produced the four generation-2 bundles, committed
by `34eed02`. Those bytes are the fixed reference for everything that follows.

**Defects and findings.** The adversarial review ran twelve attempts against the verifier
and the activation path; the record is in [PHASE_A_REPORT.md](PHASE_A_REPORT.md) and the
findings are numbered 1 to 10 in [IMPLEMENTATION_FINDINGS.md](IMPLEMENTATION_FINDINGS.md).
Two CI failures were fixed at the cause rather than worked around: a document missing from
the documentation index, and a local variable named `requests` that static analysis read as
the HTTP library. One schema correction was made under the freeze rule and recorded as
finding 1 rather than made silently: `source_checkpoint` carries the checkpointing source in
its envelope.

**Tests.** Whole local suite at the end of the phase: 259 passed, 0 failed.

## Phase B: the specification, and a second verifier built from it

**Delivers.** The evidence specification as a normative document with a pin
([specs/EVIDENCE_SPEC_v1.1.md](../specs/EVIDENCE_SPEC_v1.1.md), later 1.2, and
[specs/frozen.json](../specs/frozen.json)); an independent verifier in `verifier_v2/` written
from the specification's text and importing nothing from the first; a differential harness
that runs both verifiers over the reference bundles and eight tampered copies; and a
mutation harness that injects five faults into the first verifier and requires the second to
catch every one.

**Defects and how they were closed.**

1. **The second verifier was not installed.** `pip install -e .` did not put `verifier_v2`
   on the path, so plain `pytest` in CI failed with `ModuleNotFoundError: verifier_v2` on
   six consecutive heads while the same suite passed locally, where the repository root was
   on the path. Fixed by adding `verifier_v2*` to the package list (`888c542`) and by
   `tests/test_packaging.py`, which fails if that entry is removed. Green proof in CI on the
   head that carries it: run 52115657667.
2. **The CI evidence job replaced published bundles.** The commit job regenerates each
   bundle with fresh keys on every push and used to overwrite the published one in place. Run
   52114457561 on `bdaf118` finished after the guard was added and force-committed
   regenerated bundles over three of the four. Fixed three ways: the job writes only when a
   bundle is absent (`--if-absent`), the commit script refuses to replace a bundle without
   `--force`, and `tests/test_reference_bundles.py` pins the bytes (`0270e95`). The bundles
   were restored and checked by bytes, not by verdict: 28 files across the four bundles,
   compared with their blobs at `34eed02`, all identical.
3. **A run needed the repository owner's approval.** Run 52114891150 came back
   `action_required` because a push made by the bot needs the owner's approval. It was
   approved on the owner's standing authority; the approval gate itself was never bypassed.
4. **The specification was underspecified in two places.** Whether a fractional value is
   allowed anywhere (it is allowed in the policy body only) and exactly which fields the
   activation signature covers (all but `key_id` and `signature`). Both are now stated in
   version 1.1; version 1.0 is kept unchanged rather than edited.
5. **Bandit failed on a name.** A hardcoded-password heuristic fired on the identifier of
   the broker's signing key. The identifier was renamed so it does not read as a credential,
   and the rule was not suppressed.

**Tests and evidence.** The differential harness shows zero divergence on the four reference
bundles and no tampered bundle accepted by either verifier; all five injected faults are
caught by the second verifier. The full tables are in
[PHASE_B_REPORT.md](PHASE_B_REPORT.md), sections 7 and 9.

## Phase C: reads and secret uses become observations

**Delivers.** Specification 1.2 and schema 2.1. `read_effect` and `secret_use` stop being
reserved types and become real observations, and every observation event carries
`sensor_id`, `sensor_version`, `observation_source`, `observation_fidelity`,
`coverage_scope` and `coverage_gaps`. A live sandboxed run emits them, and four real 2.1
bundles are published under `artifacts/gen2-observations/`. Coverage gaps block a verdict:
a claim whose coverage is incomplete cannot come out `proven`.

**Commits** (authoring series): `3be11c7` the 2.1 specification, its schema and the failing
tests first; `a7fc391` the schema 2.1 observations and the limits that follow; `df0adcc` both
verifiers judge 2.1 and the differential covers it; `b7e516f` a live run emits the new
events; `641903d` CI produces 2.1 bundles and coverage blocks the verdict; `6475169` the
tests job installs bubblewrap so the live observation tests actually run there; `cad5168`
the adversarial cases, a guard that refuses by default, and a clean bandit run; `7f473f5`
CI keeps the Docker no-remap expected-failure check and routes the 2.1 bundles to the commit
job.

**Defects and how they were closed.** The live observation tests were being skipped in CI
because bubblewrap was not installed in the `tests` job, which meant the tests that matter
for this phase proved nothing there; the job now installs it (`6475169`). The commit guard
was made fail-closed by default rather than opt-in (`cad5168`). Static analysis was cleared
at the cause, not suppressed.

**Evidence.** Run 52128707197 on `47a5e89` green; run 52129144116 on `98053e7` came back
`action_required`, was approved, and its second attempt succeeded with all eight jobs. The
2.1 bundles from that run were committed by the CI evidence job and verify under both
verifiers.

## Phase D: anchoring, outside the bundle

**Delivers.** Specification 1.3 and an RFC 9162 style Merkle log kept outside the bundle, so
the bundle format itself does not change: signed tree heads, inclusion proofs, consistency
proofs, a monitor that detects a split view by comparing two heads, and rotation and
compromise rules for the anchoring authority's key, with the reasoning recorded in
[adr/0007-merkle-anchoring-log.md](adr/0007-merkle-anchoring-log.md). Both verifiers check
the anchor independently and share no tree code. The statement the phase exists to make is
in the specification, the ADR and the docs: anchoring proves the fingerprint and the
ordering of what was recorded after anchoring, never the truth of the content before it.

**Commits** (authoring series): `695df0b` anchoring in a new specification version and both
verifiers; `f33e5c9` the Merkle arithmetic with its own tests; `6f53a89` the anchor moved
outside the bundle; `2a38162` the first verifier checks the anchor with its own tree code;
`595704c` the first verifier's tree module named `tree_math`; `145f99e` the log, the
monitor, rotation, the ADR and the pin; `4627230` the scripts package installed so the tests
can import it.

**Defects and how they were closed.**

1. **The first anchoring attempt put the anchor inside the bundle.** That would have changed
   the bundle format and made every earlier bundle a different kind of object. Reworked as an
   external log entry under specification 1.3 (`6f53a89`), with the bundle format untouched.
2. **Both verifiers ended up with a module called `merkle`.** The rule is that the two
   verifiers share no module name, so a reader cannot mistake one for the other; the first
   verifier's module became `tree_math.py` (`595704c`) and the rule is enforced by
   `tests/test_legacy_verifier.py`.
3. **`scripts` was not packaged.** The new scripts were importable from the repository root
   and not from an installed package, which is the same class of defect as the Phase B one.
   `scripts*` was added to the package list and `tests/test_packaging.py` covers it
   (`4627230`).

**Tests added.** `tests/test_merkle.py` (3), `tests/test_anchoring.py` (13),
`tests/test_anchor_log.py` (4), `tests/test_reference_bundles.py` (3, extended to 4 in the
fix below), plus the anchor checks inside `tests/test_legacy_verifier.py`.

**Evidence.** Run 52134035054 on `5543b4f`, all eight jobs success.

## Phase E: claims, and a report generated from them

**Delivers.** `verifier_v2/claims.py` and `scripts/claims_report.py`. The verdict vocabulary
is closed to five states: `proven`, `not_tested`, `unanchored`, `not_proven`, `unverified`,
with the precedence `unverified > not_proven > unanchored > not_tested > proven`, so the
worst state among a claim's evidence decides the claim. Every claim carries its evidence
references, its evidence generation, the schema and verifier versions, and its coverage
gaps. The three-level report is rendered from the claims; there is no hand-written prose in
it. Documented in [CLAIMS_AND_REPORT.md](CLAIMS_AND_REPORT.md).

**Commit** (authoring series): `cdcd3e5`.

**Tests added.** `tests/test_claims.py` (6): the vocabulary is closed, the precedence
decides correctly, a coverage gap blocks `proven`, every claim carries its versions and
references, and the rendered report contains no statement that is not a claim.

## Phase F: delegation that narrows

**Delivers.** `verifier_v2/delegation.py`. A chain is a list of signed grants, each naming
its delegator, its delegate, the scope it hands over, the hash of the grant before it and its
expiry. The verifier checks that the root grant is signed by the authority it was given, that
every later grant names the hash of its parent, that a child's scope is a subset of its
parent's by action and by resource prefix, that a child's expiry is not later than its
parent's, and that every signature verifies under a key it holds. Anything else is refused:
a chain that widens is not a delegation, it is a new authority. Documented in
[DELEGATION.md](DELEGATION.md).

**Commit** (authoring series): `2f12efa`.

**Tests added.** `tests/test_delegation.py` (7): a valid chain is accepted; a widened scope
is refused; a gap in the chain is refused; an unsigned link is refused; an extended expiry
is refused; a grant signed by a key the verifier does not hold is refused; a grant delegating
from a party its parent did not empower is refused.

## The defect ledger

Every defect found while building the six phases, with the evidence that it was real and the
control that stops it coming back.

| # | Defect | How it was caught | Fix | Control that stops a return |
|---|---|---|---|---|
| 1 | A document was not in the documentation index | CI documentation test | Document added and indexed | `tests/test_documentation.py` |
| 2 | A local variable named `requests` read as the HTTP library | Bandit in CI | Renamed | Bandit gate in CI |
| 3 | The schema envelope omitted the checkpointing source | Review under the freeze rule | `source_checkpoint` carries it, recorded as finding 1 | `tests/test_event_schema.py` |
| 4 | `verifier_v2` was not installed, so CI failed while local runs passed | CI `pytest` on six heads | Package list plus a packaging test | `tests/test_packaging.py` |
| 5 | The CI evidence job replaced published bundles | A green run's commit job overwrote three bundles | `--if-absent`, commit script refuses without `--force`, byte pin | `tests/test_reference_bundles.py`, `tests/test_evidence_commit_guard.py` |
| 6 | The specification left two points open | Implementing it | Both stated in version 1.1 | The pinned specification version |
| 7 | Bandit fired on the broker key's identifier | Bandit in CI | Identifier renamed, rule not suppressed | Bandit gate in CI |
| 8 | The live observation tests were skipped in CI | CI job output | The `tests` job installs bubblewrap | Those tests run in CI |
| 9 | The anchor was first written inside the bundle | Design review against the requirement | External log entry, specification 1.3 | Anchor tests require the anchor to be outside the bundle |
| 10 | Both verifiers had a module named `merkle` | Review against the no-shared-module rule | Renamed to `tree_math.py` | `tests/test_legacy_verifier.py` |
| 11 | `scripts` was not packaged | The new tests failed outside the repository root | Package list plus a packaging test | `tests/test_packaging.py` |
| 12 | A re-run overwrote the published generation-1 bundle | Comparing the branch against its own history while writing this record | Bytes restored, pin extended, writer refuses without `--force` | `tests/test_reference_bundles.py`, `tests/test_bundle_overwrite_guard.py` |

Defect 12 is the one worth reading in full, because it is the only one where a published
record changed. Running the containment proof with its default output directory regenerated
`artifacts/agent-process-containment` in place. The suite stayed green, and the reason is
instructive: the bundle's own manifest was rewritten with the new digests, so the manifest
proved internal consistency, never that the bytes were the ones published. The failing-first
evidence is in the work: the extended pin failed on the overwritten bundle before the
restore, naming all four changed files. It is closed by three changes, not one. The
published bytes were restored from history and verify again under the frozen verifier (74
event records, 8 scenarios, `verified: true`). Every published bundle in both generations is
now pinned file by file, and the pin test fails if any bundle is left unpinned. And a write
into a directory that already holds a bundle is refused unless the caller passes `--force`,
which the CI jobs that deliberately regenerate a path now state explicitly. That last part
is why the workflow file had to change in the same commit as the guard.

## CI ledger

| Run | Head | Result |
|---|---|---|
| [52101687414](https://github.com/zopair/SENTINEL/actions/runs/52101687414) | `805b700`, Phase A | eight jobs success |
| [52114457561](https://github.com/zopair/SENTINEL/actions/runs/52114457561) | `bdaf118` | eight jobs success; its commit job then replaced three bundles (defect 5) |
| 52114557964, 52114676004, 52114708534, 52114731192, 52114761870, 52114845507 | Phase B heads | `tests` failure: `ModuleNotFoundError: verifier_v2` (defect 4) |
| [52114891150](https://github.com/zopair/SENTINEL/actions/runs/52114891150) | `4c63a87` | `action_required`: the bot's push needs the owner's approval; approved, never bypassed |
| [52115657667](https://github.com/zopair/SENTINEL/actions/runs/52115657667) | `890ad49`, packaging fix | eight jobs success |
| [52117464419](https://github.com/zopair/SENTINEL/actions/runs/52117464419) | `cfcff64`, Phase B acceptance | eight jobs success |
| [52128707197](https://github.com/zopair/SENTINEL/actions/runs/52128707197) | `47a5e89`, Phase C | eight jobs success |
| [52129144116](https://github.com/zopair/SENTINEL/actions/runs/52129144116) | `98053e7`, Phase C evidence | `action_required`, approved, attempt 2: eight jobs success |
| 52133937710, 52133957163, 52133979805 | Phase D upload batch | `tests` failure: the tree was mid-upload (see below) |
| [52134035054](https://github.com/zopair/SENTINEL/actions/runs/52134035054) | `5543b4f`, Phase D acceptance | eight jobs success |
| [52136352234](https://github.com/zopair/SENTINEL/actions/runs/52136352234) | `6711786`, Phases E and F with the README and changelog | eight jobs success |
| 52138295455, 52138317873, 52138345342, 52138380270, 52138404332, 52138431317 | `4a4d611` … `1a660e9`, fix upload batch | `tests` failure: the tree was mid-upload |
| 52138454805 | `04e3282`, fix batch complete | `tests` failure: the new pin-coverage test found three CI-produced bundles the pin did not cover; being fixed, section 11 |

About the mid-upload failures: the branch receives one commit per uploaded directory, so the
tree between the first and last upload of a batch is not a coherent tree. On the Phase D
batch the guard tests were present before the pin they check. On the fix batch the new
writer guard was present before the workflow that passes `--force`, so the containment jobs
that regenerate a published path were refused. Neither is a defect in the product; both are
a property of the upload route, and the honest reading is that only the last commit of a
batch carries a coherent tree.

## Clean-clone verification

Every claim above about files on the branch was checked from a fresh clone rather than from
the authoring worktree:

* the files of each upload were compared by git blob hash against the branch head: 14 of 14
  identical for the final batch, and the same check was applied to every earlier batch;
* the reference bundles were compared by bytes with the blobs at `34eed02`: 28 of 28 files
  identical;
* the reproducibility check on the clone reports `OK: 11777 records identical`;
* the suite was run in the shape CI runs it (`pip install -e .`, then plain `pytest`) rather
  than with the repository root on the path, which is how defect 4 was caught.

## The pin on published evidence

`specs/reference_bundles.json` pins 13 bundles and 79 files: the five generation-1 bundles
(the deviation proof and the four containment configurations) and the eight generation-2
bundles (four under `artifacts/gen2/`, four under `artifacts/gen2-observations/`).
`tests/test_reference_bundles.py` fails if any pinned file changes, and fails if any bundle
with a manifest in `artifacts/` is missing from the pin. That second half is what turns the
pin from a list into a rule: a bundle added later cannot quietly escape it.

## Tests

Whole suite at this head: 390 passed, 0 failed, run as CI runs it. Phase A ended at 259
passed. The tests that carry the later phases:

| File | Tests | What it holds |
|---|---|---|
| `tests/test_anchoring.py` | 13 | Anchor outside the bundle, inclusion and consistency proofs, split view, rotation |
| `tests/test_merkle.py` | 3 | The tree arithmetic against known answers |
| `tests/test_anchor_log.py` | 4 | The log, the monitor and the pinned heads |
| `tests/test_claims.py` | 6 | Closed vocabulary, precedence, coverage gaps, versions, generated text |
| `tests/test_delegation.py` | 7 | Attenuation and each refusal |
| `tests/test_reference_bundles.py` | 4 | The pin, and that it covers every published bundle |
| `tests/test_bundle_overwrite_guard.py` | 4 | Refusal by default, deliberate regeneration, the CLI flag |
| `tests/test_observation_limits.py` | 9 | What the sensors cannot see, stated as tests |
| `tests/test_observation_adversarial.py` | 6 | Adversarial cases against the 2.1 events |
| `tests/test_live_observations.py` | 5 | A live sandboxed run emits the 2.1 observations |

## Remaining limits

1. **The secret-at-emission limit stays open.** A source that writes a secret into an event
   before signing produces a valid bundle and the verifier accepts it. Signatures prove the
   log was not altered afterwards; nothing here prevents the leak at the moment of emission.
2. **What the sensors do not see, no proof recovers.** Reads outside the broker path are
   invisible to the evidence. Coverage gaps are recorded rather than closed, and a claim with
   a gap cannot come out `proven`.
3. **Anchoring proves fingerprint and ordering after anchoring, never the truth of the
   content before it.**
4. **Delegation proves authority, not compliance.** A valid chain says who may act; it does
   not say that the act was right.
5. **The supervisor is the trust anchor in both generations.** The evidence shows what the
   supervisor recorded and that the record is whole and attributable. It does not prove the
   supervisor was honest.
6. **Partial independence of the verifiers.** One author wrote both. Structural independence
   is real and tested; agreement between them is not proof of completeness.

## Not done

* No merge to main, no tag, no release. The branch and the draft pull request are the whole
  surface.
* `docs/ROADMAP.md` was not extended for phases D to F: its checkboxes track the research
  milestones, not the evidence-v2 phases.
* AEGIS, NEXVITA and every other repository are untouched.

## Final CI result

Run [52139414549](https://github.com/zopair/SENTINEL/actions/runs/52139414549) on head
`fbea9c94e999bd9eb0c4d910c31d54535d888f01` completed with conclusion **success**, and all
eight jobs succeeded:

| Job | Result |
|---|---|
| `tests` | success (1m 54s) |
| `linux-isolation-and-agent-sim` | success |
| `agent-process-containment` | success |
| `agent-process-containment-podman` | success |
| `agent-process-containment-docker` | success |
| `agent-process-containment-docker-userns-remap` | success |
| `reproducible-benchmark` | success |
| `commit-gen2-evidence` | success |

The earlier red runs stay in the ledger above with their causes. None is removed, and none is
counted as a pass.

## Verification of the pin

`specs/reference_bundles.json` holds 13 bundles and 79 files, and the pin was checked at this
head in three ways, not just by reading the file:

| Check | Result |
|---|---|
| The pin's own contents | 13 bundles, 79 files |
| One byte appended to a pinned file | `AssertionError: ['artifacts/gen2/agent-process-containment/events.jsonl changed']` |
| An unpinned bundle with a manifest added | `AssertionError: ['artifacts/gen2-observations/not-pinned']` |
| Both reverted | three tests pass again |

The second check is the one that matters beyond the list: the coverage test derives the
bundles from the repository rather than from the pin, so a bundle added later cannot escape
it. Both negative checks were run in a separate worktree at the same head, so the
demonstration did not touch the branch.

## The reference bundles, by bytes

Re-checked at this head: the four generation-2 bundles published by run 52101687414 are **28
of 28 files byte-identical** to their blobs at `34eed02`, 0 differing. A bundle that verifies
but differs from the published reference is still a changed reference, so the check is by
bytes, not by verdict.

## Where the test numbers come from

Two different numbers describe two different things, and neither stands in for the other:

* **Local, in CI's shape: 390 passed, 0 failed.** This is the suite run in a clean clone as
  `pip install -e .` followed by plain `pytest`, which is what the CI `tests` job runs. The
  repository root is deliberately not on the path, because that is how a packaging defect
  hid for six runs in Phase B. Phase A ended at 259 passed.
* **CI: the `tests` job's own verdict.** For run 52139414549 that verdict is success, and
  the job took 1m 54s. Its own count lives in the job log, which needs the repository
  owner's session to read; this document does not restate that count as its own figure.

A document cannot contain the result of the run that validates the document. The clean-clone
check and the CI run on the commit that carries this edit are reported with the closure note
to the reviewer, with the SHA, so the two are not confused with the run above.
