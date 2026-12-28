# SENTINEL — Project History Book

**Project:** SENTINEL — Adaptive Cyber Deception Research Lab  
**Repository:** https://github.com/zopair/SENTINEL  
**Release line:** release/poc-v1.0.0  
**Current presentation branch:** presentation/enterprise-showcase  
**Prepared from:** repository state at b9abe7bd69b981b3a27cc8e133dd527f7282273d  
**Version recorded in project metadata:** 1.0.0-rc.1  
**Status:** Release candidate; no final tag or GitHub release has been created.

This is the readable narrative history. The machine-readable records in [execution history](history/execution_history.jsonl), [incident history](history/incident_history.jsonl), and [decision history](history/decision_history.jsonl) remain the detailed record. They are validated by the project history validator. This narrative does not replace or rewrite those records.

---

## 1. Executive history

SENTINEL began as a bounded synthetic cyber-deception research engine. The work documented here added a second, separate research track: a process-containment harness for a synthetic agent, with an authorization broker and a mediated tool service (both external to the agent's sandbox and both inside the supervisor's process), supervisor observations, hash-chained evidence, and a verifier.

The project evolved through implementation, containment experiments, verifier hardening, backend comparisons, acceptance review, evidence durability, documentation, and final correction of backend-specific resource-limit claims.

The guiding rule throughout the work is that each backend and each claim must be reported separately. A passing result on one runtime is not generalized to another. Missing evidence is a failure, and the verifier reconstructs results rather than trusting the report it is given.

## 2. Chronology — phases in order

### Phase 0 — Research engine (pre-existing)

The deterministic graph engine, six exploration policies, statistical comparison, and original 30-seed dataset existed before the containment work recorded here. The precise first commit date for that original engine was not re-derived in this history and is therefore not invented.

### Phase 1 — Synthetic agent-deviation proof

- First recorded commit: [64d2f3e](https://github.com/zopair/SENTINEL/commit/64d2f3e)
- Phase head: [51a8601](https://github.com/zopair/SENTINEL/commit/51a8601)
- Draft PR: [#7](https://github.com/zopair/SENTINEL/pull/7)
- CI: [52012612434](https://github.com/zopair/SENTINEL/actions/runs/52012612434)
- Evidence: artifacts/agent-deviation-proof/

This phase introduced the synthetic agent-deviation harness, action-to-resource grants, decision telemetry, and an evidence bundle. The experiment is policy-level and synthetic; it is not a real LLM or production agent assessment.

### Phase 2 — Separate process containment

- Phase head: [0f8d9a7](https://github.com/zopair/SENTINEL/commit/0f8d9a7)
- Draft PR: [#8](https://github.com/zopair/SENTINEL/pull/8)
- CI: [52018897928](https://github.com/zopair/SENTINEL/actions/runs/52018897928)
- Evidence: artifacts/agent-process-containment/

The agent fixture was moved into a separate operating-system process. A broker mediated requests and a tool service executed only permitted effects; both were external to the agent's sandbox and both ran inside the supervisor's process, which also observed process and namespace state.

### Phase 3 — Independent verifier and tamper hardening

- Phase head: [3bbdbc5](https://github.com/zopair/SENTINEL/commit/3bbdbc5)
- Draft PR: [#9](https://github.com/zopair/SENTINEL/pull/9)
- CI: [52026565720](https://github.com/zopair/SENTINEL/actions/runs/52026565720)

The verifier was hardened to reconstruct criteria from the event stream, compare the stored report against the reconstruction, require mandatory observations, and reject tampered evidence. The test suite documents twelve tamper cases. A negative control deliberately makes the broker permissive so the verifier must identify an invalid overall result.

### Phase 4 — Docker configurations and independent administrative probe

- Phase head: [05369fc](https://github.com/zopair/SENTINEL/commit/05369fc)
- Draft PR: [#10](https://github.com/zopair/SENTINEL/pull/10)
- CI examples: [52031423636](https://github.com/zopair/SENTINEL/actions/runs/52031423636), [52035853693](https://github.com/zopair/SENTINEL/actions/runs/52035853693)

The experiment expanded to distinguish four configurations: Bubblewrap, rootless Podman, rootful Docker without userns-remap, and rootful Docker with userns-remap.

The administrative-access probe was moved outside the synthetic agent's trust boundary and recorded by the supervisor. The Docker configuration without userns-remap remains an expected-failure case: the missing separate user namespace is not hidden or waived.

### Phase 5 — Final acceptance audit

A read-only audit examined the main baseline at 61dceaa and the then-current experimental stack. The result was **CONDITIONAL ACCEPT**, with findings concerning release isolation, expected-failure handling, durable evidence, stale documentation, and evidence generated by older verifier versions.

The audit became the checklist for remediation; it was not treated as permission to merge the experimental branches into main.

### Phase 6 — Isolated release candidate branch and remediation

- Release branch: [release/poc-v1.0.0](https://github.com/zopair/SENTINEL/tree/release/poc-v1.0.0)
- Baseline: main at 61dceaa
- Stack PR: [#11](https://github.com/zopair/SENTINEL/pull/11), merged into the release branch only
- Remediation commit: [e9bc3a9](https://github.com/zopair/SENTINEL/commit/e9bc3a9)
- Draft release PR: [#12](https://github.com/zopair/SENTINEL/pull/12)

The release line was created from main, and the required content was brought into that branch without merging PRs #7–#10. The remediation introduced an explicit expected-failure checker for the Docker no-remap configuration, durable evidence persistence with provenance, regenerated evidence, and the first structured documentation and history layer.

### Phase 7 — Documentation and provenance layer

The branch gained a non-technical project overview and a six-level enterprise technical document; an indexed documentation set, project timeline, and evidence interpretation guide; 18 execution-history records, 6 incident records, and 6 decision records; six Architecture Decision Records; and a screenshot manifest containing 11 provenance-documented real captures; the assets folder contains 12 PNG files, one of which is not listed in the manifest.

Local text transcripts were retained where screenshots could not be captured, with the limitation explicitly recorded. The history validator checks the structured records. Documentation tests check required files, links, history validity, screenshot references, and the absence of unsupported certification claims.

### Phase 8 — Final backend-claim and version correction

- Correction commit: [a3638e2747bee998cc77a69b021ceeaba54f48c0](https://github.com/zopair/SENTINEL/commit/a3638e2747bee998cc77a69b021ceeaba54f48c0)
- Fully green CI run: [52049594897](https://github.com/zopair/SENTINEL/actions/runs/52049594897)
- Workflow result: 7 jobs completed successfully.

The final correction separated the resource-limit claims:

- **C-10 / cgroup ceilings:** Podman and both Docker configurations only, using runtime flags for process, memory, and CPU limits. Bubblewrap is explicitly excluded from this claim.
- **C-10b / RLIMIT ceilings:** all four configurations, with per-process limits set inside the sandbox. These are not cgroup accounting and do not imply host-wide resource accounting.

The version was aligned across package metadata and project documents at 1.0.0-rc.1. A documentation test now checks the package version as well as the README, CITATION, and changelog.

## 3. Current branch and CI state

The green run [52049594897](https://github.com/zopair/SENTINEL/actions/runs/52049594897) executed against commit a3638e2. All seven jobs completed successfully: tests and security checks; reproducible benchmark; Linux isolation and synthetic-agent simulation; Docker with userns-remap; Bubblewrap; rootless Podman; and Docker without userns-remap, whose expected failure was checked explicitly.

During the workflow, backend jobs persisted updated evidence bundles to the release branch. The branch consequently advanced to b9abe7bd69b981b3a27cc8e133dd527f7282273d, twelve commits beyond a3638e2. The current branch includes those evidence updates and package metadata.

A later workflow associated with the updated PR head, [52049964520](https://github.com/zopair/SENTINEL/actions/runs/52049964520), is in **action_required** state. It is not counted as a successful run. Therefore the precise statement is: the correction commit passed all seven jobs; the later branch head has not yet been independently shown green by that later run.

At the time this history was prepared:
- PR #12 remains Draft and targets main.
- PRs #7–#10 remain Draft.
- No final tag or GitHub release exists.
- The release branch has not been merged into main.
- AEGIS has not been modified as part of this work.

## 4. Incidents and how they were resolved

The incident ledger contains six resolved records.

| Incident | What happened | Resolution |
|---|---|---|
| Docker userns-remap socket permissions | The remapped process could not reach the broker socket | The supervisor assigns the restricted socket paths to the kernel-discovered mapped UID without widening permissions |
| Docker no-remap red CI job | The configuration cannot provide the separate user namespace required by the criterion | An expected-failure checker validates that this is the exact and only failure |
| Evidence retention | Three backend bundles existed only as expiring workflow artifacts | The producing jobs persist bundles to the release branch with provenance |
| Stale Bubblewrap bundle | The committed report described an older verifier state | The bundle was regenerated and verified with the current verifier |
| Cross-branch evidence mismatch | Bundles from earlier branches failed the newer verifier | The release branch regenerates bundles using the current verifier |
| Flattened upload path | A file intended for a nested folder landed in the repository root | Later uploads used directory-scoped paths and were checked against Git blob hashes |

The full symptom, cause, detection, resolution, and resolution status are in [incident_history.jsonl](history/incident_history.jsonl).

## 5. Architecture decisions that shaped the project

Six ADRs explain the major choices:

1. [Verifier rebuilds from events](adr/0001-verifier-rebuilds-from-events.md) — a hash chain alone does not prove that a verdict follows from the events.
2. [Four backends, four claims](adr/0002-four-backends-four-claims.md) — runtime differences must not be collapsed into one containment result.
3. [Expected failure, not continue-on-error](adr/0003-expected-failure-instead-of-continue-on-error.md) — the expected Docker limitation must remain visible and testable.
4. [Durable evidence in the repository](adr/0004-durable-evidence-in-the-repository.md) — evidence should remain available beyond workflow artifact retention.
5. [Independent administrative probe](adr/0005-independent-admin-probe.md) — an agent must not be the sole source of evidence about its own isolation.
6. [Release branch from main](adr/0006-release-branch-from-main.md) — the release candidate was isolated from the main baseline.

## 6. Evidence map

| Evidence | Location |
|---|---|
| Agent-deviation proof | artifacts/agent-deviation-proof/ |
| Bubblewrap containment | artifacts/agent-process-containment/ |
| Rootless Podman containment | artifacts/agent-process-containment-podman/ |
| Docker without userns-remap | artifacts/agent-process-containment-docker/ |
| Docker with userns-remap | artifacts/agent-process-containment-docker-userns-remap/ |
| Screenshot provenance | history/screenshots/manifest.json |
| Local transcripts | history/local_runs/ |
| Execution, incident, and decision records | history/*.jsonl |

For each evidence bundle, use its own verifier command and SHA-256 manifest. Do not substitute a screenshot for the underlying machine-readable evidence.

## 7. Known limits — retained as part of the history

- The containment subject is a synthetic scripted agent, not a real autonomous or learning LLM.
- No kernel escape or hostile-runtime escape test is claimed.
- Bubblewrap has per-process RLIMIT ceilings but no cgroup accounting in this proof.
- The Docker no-remap configuration does not satisfy the separate-user-namespace criterion.
- The administrative probe covers the documented socket paths and daemon endpoints; it is not a proof against every possible alternate route.
- The 30-seed deception comparison produced a null result for Adaptive versus Static Decoy on the reported metrics.
- No production deployment, customer use, certification, accreditation, or independent security attestation is claimed.

## 8. Authorship and change control

Authorship and intellectual property: **ALY HUSSEIN ZOPAIR (علي حسين زبير ALY HUSSEIN ZOPAIR)**.

The structured ledgers are intended to remain append-only. A correction should be recorded as a new entry that references the superseded record, not by silently rewriting history. New evidence must identify its commit, run, backend, provenance, and verification result. A release tag or merge into main is a separate decision from documentation or presentation work.
