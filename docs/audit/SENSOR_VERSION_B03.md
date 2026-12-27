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

## 10. Links

- Branch: `p3/sensor-version`, cut from `ab42f80`.
- Resolution record: `specs/sensor_version_resolution.json`.
- Tests: `tests/test_sensor_version.py`.
- Baseline: PR #17, `63d199b1`.
