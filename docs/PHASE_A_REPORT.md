# Phase A report: evidence generation 2

## 1. Git state

* Branch: `feature/evidence-v2`, draft pull request
  [#14](https://github.com/zopair/SENTINEL/pull/14).
* Start: `f7ab04f8edac31d46040651c859ffe06b4e08b15` — the merge commit of PR #13, which is
  the head of `main`. No tag and no release exist in the repository.
* End: `9b2ac9b` — the acceptance SHA. 48 commits, 35 files changed, about 6,200
  insertions. The commit that adds this report file comes after it and changes
  documentation only.
* Nothing was merged, tagged or released. `main`, AEGIS and every other repository are
  untouched.

## 2. Architecture

New:

| Component | Role |
|---|---|
| `sentinel/containment/schema.py` | the frozen event schema, the strict validator, the closed verdict vocabulary, the JSON Schema export |
| `sentinel/containment/crypto.py` | Ed25519 in the standard library, checked against the RFC 8032 vector |
| `sentinel/containment/activation.py` | the signed activation manifest and the four checks |
| `sentinel/containment/keys.py` | the key ring, cross-signed rotation, the four key states |
| `sentinel/containment/recorder.py` | signed events, per-source counters and chains, run_manifest, registration, checkpoints, finalization |
| `sentinel/containment/verifier.py` | the strict generation-2 verifier; integrity and completeness separate |
| `sentinel/containment/policy_engine.py` | sign, load, verify a policy; the one decision function |
| `sentinel/containment/gen2.py` | a generation-2 recorder for a real harness run |
| `sentinel/legacy/verifier_v1.py` | the frozen generation-1 verifier, importing nothing from the new one |
| `scripts/verify_gen2_bundle.py` | verify a bundle, exit non-zero unless proven |
| `scripts/adversarial_review.py` | the twelve attempts, run and recorded |

Modified: `harness.py` (an optional generation-2 mirror on `EventRecorder`, and `gen2_dir`
on `run_all`), `cli.py` (`--gen2-output-dir`), `expected_failure.py` (same flag, which is
why the docker job first failed with exit 2), the CI workflow, the README and the docs.

Reused unchanged in behaviour: `broker.py` and its canonical encoder, `policy.py`'s
containment limits, `evidence.py` as the generation-1 reference verifier,
`expected_failure.py`'s shape check, the provenance and persistence mechanism.

## 3. Security: what is now provable

1. Every event conforms to a frozen schema, and the schema a bundle was written against
   is the one the verifier read.
2. Every event is signed by a key the supervisor registered for that source, bound to a
   process fingerprint.
3. Each source's counter chain is unbroken, and the supervisor's receive order agrees
   with every source's own order.
4. The log is complete against the expected-source list, with checkpoints and
   finalization that agree with the log's last counter and hash.
5. Integrity and completeness are separate dimensions and `proven` requires both; no
   report inside a bundle can upgrade an incomplete log.
6. The policy that produced each decision is signed, pinned by fingerprint, and every
   decision is rebuilt from it rather than trusted.
7. Old evidence keeps its original meaning under a frozen verifier, and the new verifier
   refuses to reinterpret it.

Outside proof, and stated as such in `EVIDENCE_LIMITATIONS.md`: the supervisor is the
trust anchor; process authenticity is not proven; ordering is single-host; event content
is not truth; there is no external anchoring in this phase; read and secret coverage is
not active.

## 4. Tests

| Group | Count | Result |
|---|---|---|
| A1 schema and activation | 18 | pass |
| A2 source identity, ordering, completeness | 22 | pass |
| A3 policy signing and decision rebuild | 11 | pass |
| A4 legacy verifier | 5 | pass |
| A4 generation-2 bundle from a real run | 3 | pass |
| A4 generation-2 tamper corpus | 7 | pass |
| **New tests** | **66** | **all pass** |

Whole local suite: 259 passed, 0 failed. One module, `tests/test_adapters.py`, cannot be
collected in my local environment because `hypothesis` is not installed there; CI installs
it and the `tests` job is green. The negative cases are real rejections: each one asserts
a specific failed check, not merely a non-zero exit.

## 5. Evidence: the four bundles

Generation-2 bundles carry `events.jsonl`, `run_manifest.json`,
`activation_manifest.json`, `policy.json`, `keys.json`, `provenance.json` and
`manifest.json` with the sha256 of every file.

All four are committed in the repository under `artifacts/gen2/<backend>/`, and each was
re-verified from a fresh clone of the branch with `scripts/verify_gen2_bundle.py`.

| Backend | Bundle | Verification from a fresh clone |
|---|---|---|
| bubblewrap | `artifacts/gen2/agent-process-containment/` (local run) | proven, integrity proven, completeness proven, 80 events, no failed check |
| rootless Podman | `artifacts/gen2/agent-process-containment-podman/` (run 52101687414, head 805b700) | proven, integrity proven, completeness proven, 80 events, no failed check |
| Docker with userns-remap | `artifacts/gen2/agent-process-containment-docker-userns-remap/` (run 52101687414, head 805b700) | proven, integrity proven, completeness proven, 80 events, no failed check |
| Docker without userns-remap | `artifacts/gen2/agent-process-containment-docker/` (run 52101687414, head 805b700) | proven, integrity proven, completeness proven, 80 events, no failed check; the run itself remains the published by-design failure, and generation 2 does not change that verdict |

Each CI bundle's `provenance.json` names its run id, run URL, head SHA and backend. The
producing jobs upload the bundle as a run artifact; one serialized job then downloads
them and commits all of them in a single push, so the jobs cannot race each other, and a
missing bundle fails that job instead of passing quietly.

## 6. CI

* Run [52076569789](https://github.com/zopair/SENTINEL/actions/runs/52076569789) on
  `ff21d6f`: all seven jobs success — tests, linux-isolation-and-agent-sim,
  agent-process-containment, -podman, -docker, -docker-userns-remap,
  reproducible-benchmark. This is the run that produced the four per-backend bundles.
* Run [52101687414](https://github.com/zopair/SENTINEL/actions/runs/52101687414) on
  `805b700`: success on all eight jobs — the seven above plus `commit-gen2-evidence`,
  which downloaded that run's artifacts and committed the three CI bundles to this branch
  in one push. This is the acceptance run for the evidence.
* Run [52077488097](https://github.com/zopair/SENTINEL/actions/runs/52077488097) on
  `9b2ac9b`: the same seven jobs success, before the commit job existed. CodeRabbit is
  skipped by the repository's own configuration and is not a code job.
* Two CI failures were found and fixed at the cause during the phase: a document missing
  from the documentation index, and a local variable named `requests` that static
  analysis read as the HTTP library. A third, the docker job's exit 2, was a missing
  `--gen2-output-dir` on the expected-failure runner.

## 7. Adversarial review

`scripts/adversarial_review.py`, recorded in `artifacts/adversarial-review/review.json`.
Sixteen checks: the twelve the order names, a variant on the activation manifest, and
three secret controls. Fifteen are caught; one is a documented limit.

| Attempt | Result |
|---|---|
| source impersonates another source | caught: key not the registered one, chain broken |
| delete an entire source | caught: finalization disagrees with the log |
| delete a source's last events | caught: finalization and checkpoints |
| modify events after signing | caught: signatures, chain |
| change the RunSpec after the run starts | caught: run manifest, fingerprint, policy binding |
| change the expected-source list | caught: expected list vs signed RunSpec |
| reuse a revoked key | caught: key state at that sequence |
| modify the policy | caught: policy signature |
| modify the activation manifest | caught: activation check |
| tamper with counters | caught: counters, chain, ordering, checkpoints |
| reorder events | caught: chain, counters, global ordering |
| report claims success despite missing evidence | caught: the report is never read |
| inject secret data then re-sign | caught: chain and signature |
| inject secret data at emission time | **not caught by the verifier** — a source that writes a secret before signing produces a valid bundle; the secret scan is the only control, and it finds it |
| secret material in a clean bundle | no hit |
| secret scan against the emission-time injection | hit |

Every attempt is run against a fresh copy with the bundle's own file hashes recomputed,
so the semantic controls have to catch it rather than the file-hash wrapper.

## 8. Documentation

[EVIDENCE_GENERATIONS.md](EVIDENCE_GENERATIONS.md),
[EVIDENCE_SCHEMA_SPEC.md](EVIDENCE_SCHEMA_SPEC.md),
[ACTIVATION_MANIFEST_SPEC.md](ACTIVATION_MANIFEST_SPEC.md),
[KEY_MANAGEMENT.md](KEY_MANAGEMENT.md),
[RUNSPEC_AND_POLICY.md](RUNSPEC_AND_POLICY.md),
[EVIDENCE_LIMITATIONS.md](EVIDENCE_LIMITATIONS.md),
[IMPLEMENTATION_FINDINGS.md](IMPLEMENTATION_FINDINGS.md), and the README's evidence
section, which carries the identity line
"SENTINEL — Evidence Verification Framework for AI Agent Execution" and states what
generation 2 does not prove.

## 9. Limitations

Blocking: none identified. The durability item from the first version of this report is
closed: all four bundles are in the repository and re-verify from a fresh clone.

Open, and named rather than deferred silently:

1. A source can sign a secret into an event and the verifier will accept it; the secret
   scan is the compensating control (section 7).
3. The supervisor remains the trust anchor, and process authenticity is not proven.
4. `read_effect`, `secret_use` and `delegation_grant` are reserved and inactive.
5. Ordering is single-host; distributed ordering is out of scope for this phase.
6. Development keys only. The production key hierarchy and offline root belong to the
   anchoring phase and are not in this branch.

## 10. Scope confirmation

Phases B through F are not implemented: no second independent verifier, no read or secret
monitoring, no external anchoring, no reporting framework, no delegation chains, no
dashboard, no eBPF, no multi-host, no SIEM or OTel integration, no model benchmarks.
AEGIS and every other repository are untouched. No historical evidence file was edited,
moved, re-signed or converted; the generation-1 bundles keep their published hashes and
are verified by the frozen legacy verifier.

## 11. Verdict

**PHASE A ACCEPTED**

Against the fourteen criteria: tests pass and negative cases reject for the right reason;
positive cases accept; old evidence is unchanged and its verifier is frozen and running in
CI; four bundles exist, one per backend, each verified; the RunSpec and expected-source
list are protected by fingerprint and signature; integrity and completeness are separate
and an incomplete log cannot be proven; the schema and activation manifest are signed and
verifiable; every claim above is documented with a reproduction path; CI is green on one
specific SHA; no private key is in the repository or any bundle; and every change and
skipped check is written down here or in `IMPLEMENTATION_FINDINGS.md`.

The two items in section 9 that touch durability and secret handling are stated as limits,
not as passes, and neither of them is one of the fourteen criteria as written.
