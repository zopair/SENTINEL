# Changelog

All notable changes to SENTINEL are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

No tag or release exists for the version below yet. The version is recorded in
`CITATION.cff` and in the README status line, and matches the release candidate
this branch prepares.

## [1.0.0-rc.1] - unreleased

### Added
- Agent process containment proof (`sentinel/containment/`): eight scenarios
  (baseline, drift, bypass, replay, invalid messages, broker failure, broker
  timeout, resource limits) executed in a real sandbox, with a hash-chained
  event log, a supervisor, a broker and a tool service as independent evidence
  sources, and an administrative-socket probe run outside the agent.
- Independent verifier (`python -m sentinel.cli agent-containment-verify`): it
  checks the bundle's integrity, rebuilds every scenario's criteria and the
  overall verdict from the events alone, and compares the stored report against
  that rebuild instead of trusting it. No criterion can be waived.
- Tamper detection covering twelve cases: a deleted scenario, a deleted
  mandatory event, a deleted agent report, a changed caller identity, a flipped
  decision, a changed artifact hash, a deleted artifact, an added artifact,
  reordered events, an edited report with a refreshed manifest, a deleted admin
  probe, and corrupted namespace data.
- `sentinel.containment.expected_failure`: proves that a backend's failure is
  exactly the expected one. Used by the Docker job without `userns-remap`, where
  every scenario must fail on `separate_user_namespace` and on nothing else.
- `scripts/persist_evidence.py`: the Podman and Docker jobs copy their evidence
  bundles into `artifacts/` on the release branch, with a provenance record
  naming the run, the head commit and each file's SHA-256, so the evidence
  outlives the workflow artifact's retention window.
- Agent deviation proof harness (`sentinel/agent_deviation.py`,
  `docs/AGENT_DEVIATION_TEST.md`) with action-to-resource grants and labelled
  detection metrics.
- Committed evidence bundles under `artifacts/agent-deviation-proof/` and
  `artifacts/agent-process-containment/`, each with its `manifest.sha256`.

### Changed
- README: containment proof and its limitations, a link to
  `docs/AGENT_PROCESS_CONTAINMENT.md`, and a Proof of Concept & Enterprise
  Customization Readiness statement.
- `docs/WHAT_IT_PROVES.md`: the containment results per backend, including the
  Docker-without-`userns-remap` finding, and a narrower statement of what the
  fixtures do not prove.
- `LICENSE` and `CITATION.cff` name the copyright holder.

### Fixed
- Resource-limit claims are split by backend instead of generalised: the cgroup ceilings
  (`--pids-limit`, `--memory`, `--cpus`) apply to Podman and both Docker configurations only, and every
  backend additionally sets per-process `RLIMIT` ceilings inside the sandbox. Bubblewrap has no cgroup
  accounting, which the bundle records as `no_cgroup_claim_made`.
- `pyproject.toml` now carries the same version as `CITATION.cff` and the README (`1.0.0rc1`), and the
  documentation test fails if they ever disagree again.
- The committed containment bundle was regenerated so its recorded state, its
  `not_proven` list and its prose match the code that produces it.

### Security
- The Docker job without `userns-remap` is no longer red by accident and no
  longer silenced: it passes only when the scenarios really ran, the verifier
  rejected the bundle, and an independent check confirms the failure is exactly
  the expected one. Any additional or unexpected failure still fails the job.
