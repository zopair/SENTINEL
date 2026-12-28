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
9. **Generation-2 bundles are not produced yet.** *Closed in phase C:* the
   recorder is wired into the harness and four real 2.1 bundles are published
   under `artifacts/gen2-observations/`. The finding is kept here because the
   first generation-1 bundles it describes are still the generation-1 record.
10. **Static analysis and the documentation contract are part of the gate.**
    Two CI failures were caught and fixed at the cause: a document missing from
    the index, and a local variable named `requests` that static analysis read
    as the HTTP library.

11. **A re-run overwrote a published bundle.** *Closed.* Running the containment
    proof with its default output directory regenerated
    `artifacts/agent-process-containment` in place during phase D. The suite did
    not notice, because the bundle's own manifest was rewritten with the new
    digests: the manifest proved internal consistency, not that the bytes were
    the ones published. Two changes close it. Every published bundle, both
    generations, is now pinned file by file in `specs/reference_bundles.json`
    (13 bundles, 79 files), and the pin covers any future bundle automatically,
    so an overwrite fails the suite. Writing into a directory that already holds
    a `manifest.sha256` is now refused unless the caller passes `--force`, which
    the CI jobs that deliberately regenerate a path state explicitly. The
    published bytes were restored from git history and verify again under the
    frozen verifier (74 event records, 8 scenarios, `verified: true`).

12. **Output was buffered without limit, and only a timeout cleaned up.** *Closed.* The launch
    path collected both streams with `communicate()` and cut them to 64 KiB afterwards, so a
    flooding agent grew the supervisor's memory by the size of its output: 806,232,064 bytes
    measured for a 256 MiB flood. The cut also kept the head of stderr, so the diagnostic tail a
    failure report quotes was the tail of the first 64 KiB, not of the run. And because the
    group was killed only on timeout, a child left holding the pipe turned a successful run into
    `timed_out`. Both streams are now read under a cap enforced during the read, the head of
    stdout and the true tail of stderr are kept, the run's own process group is killed on every
    exit path, and a cleanup error is recorded rather than raised. Tests:
    `tests/test_sandbox_limits.py`; report: `docs/audit/SANDBOX_LIMITS_B02.md`.

13. **A placeholder was stored as a sensor version.** *Closed.* `_sensor_version()` returned the
    string `"unknown"` when the package metadata was not importable, which is the case in the CI
    jobs that produce the containment proofs from source, and the recorder accepted it as data: 87
    of the 116 observation events in the four published bundles named no version. The repository
    also declared two versions at once, `0.1.0` in `sentinel/__init__.py` and `1.0.0-rc.1` in
    `pyproject.toml`. The version is now declared once and read from the module when metadata is
    absent, the recorder refuses an unresolvable `sensor_version` in a new bundle, and the verifier
    reports the gap in the published ones (`sensor_version_gaps`, 29 lines on the docker bundle)
    without re-grading their verdicts. The three bundles that say `"unknown"` name commit
    `3c089842`, whose `pyproject.toml` declares `1.0.0-rc.1`; that derivation is recorded in
    `specs/sensor_version_resolution.json`, and the bundles are not edited. Report:
    `docs/audit/SENSOR_VERSION_B03.md`.

14. **Source independence was presented as a property of the keys.** *Closed as a reporting
    finding; the operational gap stays open.* Every source key is generated in the supervisor's
    process and handed to its recorder, the broker and tool service are threads in that process
    (`broker.py:268`), and every registration carries the supervisor's own pid. The evidence could
    not show independence, and nothing said so. The verifier now returns `source_independence` as
    `not_proven` with the reasons, the claim `source-independence` states it in words, and the
    `secret_use` gap that called the broker's key "never visible to the supervisor" now says that
    isolation is unproven. Operational independence needs process separation, keys the supervisor
    never holds, and an attestation it cannot forge; that is recorded as future work, not claimed.
    Report: `docs/audit/SOURCE_INDEPENDENCE_B04.md`.
