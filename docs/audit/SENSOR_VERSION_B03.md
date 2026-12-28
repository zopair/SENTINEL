# B-03 report: the sensor version, and what "unknown" was hiding

Finding: B-03 of [BASELINE_AUDIT.md](https://github.com/zopair/SENTINEL/blob/audit/baseline-phase-0/docs/audit/BASELINE_AUDIT.md)
(PR #17, `63d199b1`). Phase: P2 and P3. Branch: `p3/sensor-version`, cut from the B-02 head
`ab42f80`. No merge, no tag, no release, `main` untouched.

Every number below comes from a command whose output is quoted next to it.

## 1. What was examined

`sentinel/containment/harness.py::_sensor_version`, the four published bundles under
`artifacts/gen2-observations/`, their `provenance.json`, the recorder's observation validation, and
the second verifier's handling of the observation block.

## 2. What was a problem

1. **A placeholder was stored as a version.** `_sensor_version()` returned the string `"unknown"`
   when the package metadata was not importable, which is the case in the CI jobs that run the
   containment proofs from source. The value was written into the observation block as if it were
   data, so nothing downstream could tell "version 1.0.0-rc.1" from "I could not tell".
2. **The repository declared two versions.** `sentinel/__init__.py` said `0.1.0` while
   `pyproject.toml` and `CITATION.cff` said `1.0.0-rc.1`. A sensor that reports its own version
   cannot disagree with the package that ships it.
3. **Nothing refused the placeholder.** The recorder validated the observation block's shape and
   its presence, not the resolvability of the version, so a new bundle could be published with the
   same defect.
4. **The verifier passed it through.** A bundle whose events say `"unknown"` verified with no
   mention of the gap, so a reader had no way to see that the code identity was missing.

## 3. What the four published bundles actually say

    $ python3 - <<'PY'   # sensor_version census over artifacts/gen2-observations
    ...PY
    agent-process-containment-bubblewrap            schema 2.1  head_sha -          {'1.0.0rc1': 29}
    agent-process-containment-docker                schema 2.1  head_sha 3c089842   {'unknown': 29}
    agent-process-containment-docker-userns-remap   schema 2.1  head_sha 3c089842   {'unknown': 29}
    agent-process-containment-podman                schema 2.1  head_sha 3c089842   {'unknown': 29}

So 87 of the 116 observation events name no version at all, and the three bundles that do that all
name the same commit.

## 4. The real version, from a verifiable source

The three bundles with `"unknown"` carry `head_sha` `3c089842beb0d6da1298347435c6b44043ef3803` and
`ci_run_id` `52128682077` in their provenance. That commit is in this repository, and it declares
its version:

    $ git show 3c089842beb0d6da1298347435c6b44043ef3803:pyproject.toml | grep -m1 '^version'
    version = "1.0.0-rc.1"

So the code that produced those three bundles is `1.0.0-rc.1`. That is a derivation from a
verifiable source, not a guess, and it is recorded as a derivation in
`specs/sensor_version_resolution.json`, next to the `"unknown"` the bundle itself carries. The
bundle bytes are not edited: what the bundle says stays what the bundle says.

The bubblewrap bundle is the different case, and the difference matters. It records `1.0.0rc1`
itself, which is the normalised form of the same release, but its provenance names no commit, so
nothing in that bundle ties it to a revision. That value is therefore **recorded, not resolved**:
the bundle says a version, and no source in the bundle corroborates it. `specs/sensor_version_resolution.json`
labels it `recorded` rather than `derived`, and a test refuses to label a bundle `recorded` if it
carries `"unknown"`. Recorded is what the bundle asserts; derived is what a source establishes.
Only the three bundles that name their commit reach the second.

| Bundle | Recorded in the bundle | How it was answered | Version | Source |
|---|---|---|---|---|
| agent-process-containment-bubblewrap | `1.0.0rc1` | **recorded, not resolved** | 1.0.0-rc.1 | the bundle's own events; no commit named, so nothing corroborates it |
| agent-process-containment-docker | `unknown` | derived | 1.0.0-rc.1 | `head_sha 3c089842`, `pyproject.toml` at that commit |
| agent-process-containment-docker-userns-remap | `unknown` | derived | 1.0.0-rc.1 | same commit |
| agent-process-containment-podman | `unknown` | derived | 1.0.0-rc.1 | same commit |

### The published states, pinned before and after this change

The version question is answered beside the evidence, not inside it, so the published states must
be exactly what they were. These are the values at `ab42f80` (before this branch) and at this
branch, and a test asserts all three for all four bundles against the record in
`specs/sensor_version_resolution.json`:

| Bundle | Verdict | Integrity | Completeness |
|---|---|---|---|
| agent-process-containment-bubblewrap | not_proven | not_proven | proven |
| agent-process-containment-docker | not_proven | not_proven | proven |
| agent-process-containment-docker-userns-remap | not_proven | not_proven | proven |
| agent-process-containment-podman | not_proven | not_proven | proven |

All four share the same three states, and all four are `not_proven` for the reason B-01 recorded: a
broker decision on a read that no sensor observed executing. The sensor version is a separate
question, reported separately, and it changes none of these values.

**After B-04 (2026-12-28).** The owner separated the fields, so the `integrity` column above is the
state as it stood when this report was written. In report version 2 the same four bundles read
`integrity=proven`, `claim_sufficiency=not_proven`, `completeness=proven`, `verdict=not_proven`:
the bytes were always intact, and what was missing was the observation that would carry the claim.
The verdict did not change. See `docs/audit/SOURCE_INDEPENDENCE_B04.md`.

### What the three fields mean, because one of them is misleading

`integrity` reading `not_proven` does not mean the bytes failed. The second verifier's output for
the bubblewrap bundle, rule by rule:

    verdict not_proven | integrity not_proven | completeness proven

    PASS  bundle_readable          PASS  file_hashes          PASS  schema
    PASS  canonical_time           FAIL  observation_limits   PASS  activation
    PASS  run_manifest             PASS  run_spec_fingerprint PASS  expected_sources
    PASS  key_rotations            PASS  registrations       PASS  signatures
    PASS  keys                    PASS  hash_chain           PASS  counters
    PASS  global_order             PASS  checkpoints          PASS  process_fingerprint
    PASS  policy                   PASS  policy_decisions     PASS  finalization
    PASS  finalized_sources        PASS  finalization_matches_log
    PASS  expected_sources_registered

Every rule that tests the bytes passes. The one failing rule is `observation_limits`, and it fails
on the unobserved read B-01 recorded. The verifier writes that finding through `out.broken()`,
which appends to the list the `integrity` field is computed from:

    def broken(self, kind, detail):
        self.integrity.append(f"{kind}: {detail}")

    integrity = "proven" if not self.integrity else "not_proven"

So in this verifier `integrity` means "no finding of any kind was recorded", not "the bytes
verify". The first verifier, on the same bytes, reports `proven` for all three fields and no failing
rule. Both statements are true of what they describe; the field name is what makes them read as a
contradiction. This is documented rather than changed, and the choice to separate the two meanings
is a proposed finding below.

## 5. The fix

- **One declared version.** `sentinel/__init__.py` now declares `1.0.0-rc.1`, the same release as
  `pyproject.toml` and `CITATION.cff`, and a test pins that the three agree.
- **No placeholder.** `_sensor_version()` reads the installed package version and falls back to the
  module's own declaration, never to a string that looks like a version. A new run therefore always
  records a resolvable version.
- **The recorder refuses an undocumented version.** An observation block whose `sensor_version` is
  empty, missing or `"unknown"` raises `SchemaError` at record time, so a new bundle cannot be
  written with the defect. This is the publication guard: it applies to new bundles only and does
  not touch published bytes.
- **The verifier states the gap.** `verify_bundle` now returns `sensor_version_gaps`: one line per
  event whose version is unresolvable, naming the event and the value. On the docker bundle that is
  29 lines. The gap is reported beside the verdict, not folded into it: the claim an event supports
  does not rest on the version, and a published verdict is not re-graded by a later documentation
  finding. The three states (verdict, integrity, completeness) of all four bundles are pinned at
  their pre-change values in `specs/sensor_version_resolution.json` and asserted by a test.
- **The resolution is machine-checked.** `specs/sensor_version_resolution.json` records, per
  bundle, what it says, how the version was resolved, the version, and the source. A test asserts
  the manifest covers every published bundle, that the recorded values match the bundles' own
  events, that every derived entry names a 40-character commit and a declared version that matches
  the resolved one, and that no bundle claiming `"unknown"` is labelled `recorded`.

## 6. The tests, written first

`tests/test_sensor_version.py`, ten tests. On the code as it stood, nine fail and one passes (the
`None` case already raised, because the schema type check rejects it):

    $ pytest tests/test_sensor_version.py -o addopts="" -q      # code at ab42f80
    FAILED test_the_package_declares_one_version
    FAILED test_the_sensor_version_never_falls_back_to_a_placeholder
    FAILED test_an_observation_carries_the_declared_version
    FAILED test_the_recorder_refuses_an_undocumented_sensor_version[unknown]
    FAILED test_the_recorder_refuses_an_undocumented_sensor_version[]
    FAILED test_every_published_bundle_has_a_resolution_record
    FAILED test_each_resolution_matches_the_bundle_and_names_its_source
    FAILED test_an_undocumented_version_is_reported_as_a_gap_not_a_value
    FAILED test_the_gap_does_not_change_a_published_verdict
    9 failed, 1 passed in 1.86s

## 7. The tests, after

    $ pytest tests/test_sensor_version.py -o addopts="" -q
    10 passed in 2.55s

    $ pytest -o addopts="" -q
    429 passed in 95.12s (0:01:35)

419 before this change set, ten new. Numbers are locally measured; CI runs the same suite.

## 8. What this does not do

- It does not rewrite the published bundles, and it does not put a derived version into them. The
  three bundles still say `"unknown"`; the resolution lives beside them, where a reader can check it.
- It does not claim the derivation is stronger than it is: it is a commit named by the bundle's own
  provenance and the version that commit declares. If a bundle names no commit, nothing ties it to a
  revision, and the manifest says `recorded` rather than inventing an answer.
- It does not re-grade any published verdict. The version gap is reported, and the three states of
  each bundle are pinned at their pre-change values.

## 9. Findings

- **Closed:** B-03 (placeholder stored as a version; nothing refused it; the verifier passed it
  through). The repository's two declared versions are closed with it.
- **Open, stated:** a bundle whose provenance names no commit cannot be tied to a code revision;
  the bubblewrap bundle is in that position.
- **Proposed for the owner's decision: the `integrity` field is overloaded.** It reads
  `not_proven` whenever any finding is recorded, including a finding about what the evidence can
  claim rather than about the bytes. Two options, with their consequences:
  1. **Keep the field and document it.** What this branch does: the field means "no finding of any
     kind was recorded", stated in this report, in `docs/audit/VERDICT_CHANGE_B01.md` and in the
     limitations page. Nothing in any published output changes, and a reader must learn the field's
     meaning rather than infer it from its name.
  2. **Separate the two meanings.** `integrity` would mean "the bytes verify" and a new field would
     carry claim-level findings. On all four published bundles `integrity` would read `proven` and
     the verdict would still read `not_proven`. The cost is that an existing field in a published
     verifier's output changes meaning, so every reader and every stored report has to be re-read
     under the new definition.
  This branch takes option 1 and does not change the verifier; the decision is the owner's.

## 10. Links

- Branch: `p3/sensor-version`, cut from `ab42f80`.
- Resolution record: `specs/sensor_version_resolution.json`.
- Tests: `tests/test_sensor_version.py`.
- Baseline: PR #17, `63d199b1`.
