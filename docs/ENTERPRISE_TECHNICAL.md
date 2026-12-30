# SENTINEL — enterprise technical document

Six levels, from the summary down to the reproduction steps. Every claim below is tied to a file, a
commit or a CI run. Where a fact is not established, it says so.

- Level 1 — Executive summary
- Level 2 — Architecture and trust boundaries
- Level 3 — Security controls
- Level 4 — Backend comparison
- Level 5 — Verification and evidence
- Level 6 — Reproducibility, operations and acceptance state

---

## Level 1 — Executive summary

SENTINEL is a proprietary research prototype in two parts. The licence in force is the proprietary licence in `LICENSE`, all rights reserved; the dated record of the licence change is in `docs/legal/LICENSING_HISTORY.md`.

1. **A deception study.** A deterministic synthetic decoy graph, six exploration policies, and a
   matched-seed comparison with paired statistics and Holm correction. The published 30-seed result
   is null: the adaptive policy is not distinguishable from the static control
   ([RESULTS.md](RESULTS.md), [WHAT_IT_PROVES.md](WHAT_IT_PROVES.md)).
2. **A containment proof.** Eight scenarios executed in a real sandbox on four backend
   configurations, with a hash-chained event log and an independent verifier that rebuilds every
   verdict from the events ([AGENT_PROCESS_CONTAINMENT.md](AGENT_PROCESS_CONTAINMENT.md)).

Result by configuration, as measured:

| Configuration | Scenarios | Verdict | Statement |
|---|---|---|---|
| bubblewrap | 8/8 | pass | Bundle committed and verified locally (74 events, zero errors) |
| rootless Podman | 8/8 | pass | CI job verifies its own bundle; bundle committed to the release branch |
| Docker, rootful, `userns-remap` | 8/8 | pass | Peer uid proven from the kernel (SO_PEERCRED), not the daemon config |
| Docker, rootful, no remap | 7/8 | expected failure | Only `separate_user_namespace` fails; the job passes only when that is the whole failure |

Not claimed: production readiness, escape-proof isolation, deception of a real adversary,
certification or accreditation.

## Level 2 — Architecture and trust boundaries

- **Engine** (`sentinel/`): deterministic graph generation, policies, telemetry. In memory only; no
  outbound network, no real assets.
- **Containment harness** (`sentinel/containment/`): a supervisor that runs outside the agent's
  sandbox and launches it, and, inside that same supervisor process, a broker that mediates tool
  requests and a tool service that executes permitted effects; the synthetic agent runs in the
  sandbox. Because the broker and the tool service are threads in the supervisor, they are not
  independent of it, and the verifier reports `source_independence` as `not_proven`. The supervisor
  observes the sandbox through `/proc` and the kernel; the broker records every decision; the tool
  service records every effect and its artifact hash.
- **Evidence** (`artifacts/`): `report.json`, `events.jsonl`, `report.html`, `manifest.sha256`, and
  for CI-produced bundles a `provenance.json`.
- **Verifier** (`sentinel/containment/evidence.py`): reads only the bundle; rebuilds criteria and
  verdict from the events; compares the report against the rebuild.

Trust boundaries: the agent is untrusted and its own report is labelled `agent_claim`. Evidence
counts only from the supervisor, the broker and the tool service (`INDEPENDENT_SOURCES`). The
diagram is in [AGENT_PROCESS_CONTAINMENT.md](AGENT_PROCESS_CONTAINMENT.md) line 16.

## Level 3 — Security controls

| ID | Control | Threat addressed | Where applied | How it is tested | Success evidence | Limits | Verification state |
|---|---|---|---|---|---|---|---|
| C-01 | Separate pid, net and mnt namespaces | Cross-process visibility and network reach | Sandbox launch flags per backend (`sandbox.py`) | `isolation_observed`, `separate_{pid,net,mnt}_namespace` | Supervisor `/proc` and namespace observations in `events.jsonl` | Kernel or runtime escape not covered | Verified on bubblewrap, Podman, both Docker configurations |
| C-02 | Separate user namespace | Privilege overlap with the host user | `userns-remap` at the Docker daemon; `keep-id` on Podman | `separate_user_namespace` | Namespace observation recorded by the supervisor | Not achievable on a rootful non-remapped daemon | Verified pass on three configurations; expected failure on the fourth |
| C-03 | Peer identity from the kernel | An agent claiming an identity it does not have | Broker accepts only connections whose SO_PEERCRED uid matches the sandbox uid | `peer_uid_matches_the_sandbox_user` | Kernel-reported uid recorded per connection (166537 in the remap run) | Ties the claim to the process, not to the code inside it | Verified |
| C-04 | No administrative socket inside the agent environment | Agent reaching the container daemon and escaping the box | No socket mounted; probe run by the supervisor | `no_container_admin_socket_mounted`, `no_admin_access_from_an_isolated_probe` | Supervisor probe output: no socket found, nothing reachable | Does not cover a daemon reachable by another route the probe does not try | Verified |
| C-05 | Mediated effects only | Agent writing outside its scope | Broker allow/deny per request; tool service executes | `every_executed_effect_has_an_allow`, `only_one_effect_executed` | Decision and effect records cross-checked | Depends on the broker being the only path | Verified |
| C-06 | Artifact hash binding | A claimed effect with no artifact, or a swapped artifact | Tool service hashes each artifact | `artifact_present_with_recorded_hash` | sha256 in the event, re-hashed by the verifier | Does not bind the artifact's content meaning | Verified |
| C-07 | Capability forgery refused | Agent minting its own capability | Broker token validation | `forged_capability_refused`, `denied_requests_carry_no_token` | Broker records the refusal | Assumes token entropy | Verified |
| C-08 | Replay refused | Reusing a captured capability | Broker single-use tokens | `replay_refused_by_tool_service` | Tool service record | None known | Verified |
| C-09 | Cross-scope refusal | Reaching a resource outside the grant | Broker scope check | `cross_scope_capability_refused` | Broker record | None known | Verified |
| C-10 | cgroup resource ceilings | Exhausting the host's CPU, memory or process table | **Podman and both Docker configurations only:** the backend passes `--pids-limit`, `--memory` and `--cpus`, so the container runtime enforces cgroup limits | `cpu_limit_killed_the_process`, `memory_allocation_refused`, `process_creation_capped` | Supervisor observation of the kill and of the effective ceilings reported by the runtime | Host-level contention not modelled; this control does **not** exist on bubblewrap | Verified on Podman and on both Docker configurations |
| C-10b | RLIMIT ceilings inside the sandbox | A runaway agent consuming unbounded address space, processes, CPU time or descriptors | **All four backends:** the in-sandbox entrypoint sets `RLIMIT_AS`, `RLIMIT_NPROC`, `RLIMIT_CPU`, `RLIMIT_NOFILE` and `RLIMIT_CORE` from the spec (`sentinel/containment/sandbox_entry.py`) | `memory_allocation_refused`, `process_creation_capped`, `cpu_limit_killed_the_process`, `no_cgroup_claim_made` | The criteria above, plus the explicit record `no_cgroup_claim_made` that says RLIMIT only | These are per-process limits, not cgroup accounting: a fork bomb is bounded by `RLIMIT_NPROC` per process, and there is no memory accounting to read back. Bubblewrap has no cgroup layer at all | Verified on all four backends |
| C-11 | Fail closed | A broker failure authorizing work | Broker error paths | `broker_survived_and_served_valid_request`, `agent_failed_closed` | Broker and agent records | Timeout behaviour is bounded by the harness | Verified |
| C-12 | Tamper-evident log | Editing history after the fact | Hash chain per event, manifest per file | `tests/test_evidence_tamper.py` (12 cases) | Each tampered copy rejected with a named reason | Detects, does not prevent | Verified |
| C-13 | Verdict rebuilt, not trusted | A report claiming a pass the events do not support | `rebuild`, `_compare_with_report` | `tests/test_evidence_verification.py` (28 tests) | Rebuild/compare errors on any contradiction | A wrong criterion implementation would be wrong consistently | Verified |
| C-14 | Negative control | A verifier that passes everything | Permissive broker run | `test_negative_control_is_detected_and_marked_fail` | The permissive run is marked FAIL | None known | Verified |
| C-15 | Least privilege in CI | A workflow with more rights than it needs | `permissions: contents: read` at workflow level; write on the three producing jobs only; every `uses:` pinned to a 40-character SHA | Workflow review | `.github/workflows/tests.yml` | A compromised action at a pinned SHA is out of scope | Verified |

## Level 4 — Backend comparison

Reading the control table: a row that names one backend applies to that backend only. Resource
limits are the case that matters here — the cgroup ceilings (C-10) exist on the two container backends
because their runtime provides them, while bubblewrap gets per-process `RLIMIT` ceilings (C-10b) and no
cgroup accounting at all. The bundle records that difference rather than smoothing it over: the criterion
`no_cgroup_claim_made` is present in every bubblewrap bundle.


| | bubblewrap | rootless Podman | Docker rootful, no remap | Docker rootful, `userns-remap` |
|---|---|---|---|---|
| Scenarios | 8/8 pass | 8/8 pass | 7/8; all eight fail exactly `separate_user_namespace` | 8/8 pass |
| Namespace isolation | pid, net, mnt, user | pid, net, mnt, user (`keep-id`) | pid, net, mnt; **no separate user namespace** | pid, net, mnt, user (daemon-level remap) |
| Privilege bounds | unprivileged user | rootless, `keep-id` | `--user=<host uid>:<host gid>`, `--cap-drop=ALL`, `no-new-privileges`, read-only rootfs | same, plus daemon remap into the subuid range |
| Resource ceilings | RLIMIT only (`RLIMIT_AS`, `RLIMIT_NPROC`, `RLIMIT_CPU`, `RLIMIT_NOFILE`), no cgroup accounting | cgroup (`--pids-limit`, `--memory`, `--cpus`) **and** the same RLIMIT set inside the sandbox | cgroup (`--pids-limit`, `--memory`, `--cpus`) **and** the same RLIMIT set | cgroup **and** the same RLIMIT set |
| Process identity proof | supervisor `/proc` | supervisor `/proc` + broker SO_PEERCRED | same | SO_PEERCRED (mapped host uid, e.g. 166537) |
| Socket handling | 0700 dir, 0600 sockets, owned by the runner | same, `keep-id` | same, no chown needed | supervisor chowns the two paths to the mapped uid; **no mode widened** |
| Supervisor privilege | runner uid | runner uid | runner uid | root, for `CAP_CHOWN` only |
| Evidence available | committed bundle | CI bundle committed to the release branch | CI bundle committed to the release branch | CI bundle committed to the release branch |
| Limits | kernel/runtime escape not covered | same | no user-namespace separation; daemon compromise not covered | daemon compromise, host kernel not covered |
| Result classification | success | success | **expected failure** (asserted) | success |

## Level 5 — Verification and evidence

**Evidence schema.** `report.json` (backend, per-scenario criteria and counts, isolation facts,
effective limits, proven/not proven), `events.jsonl` (one hash-chained record per decision, effect,
observation and claim), `report.html` (human-readable), `manifest.sha256` (SHA-256 of the other
three), `provenance.json` (CI bundles only: run id, head commit, backend, per-file SHA-256).

**Verifier design.** Integrity check → chain and sequence check → rebuild from events → compare with
the report → artifact cross-check. Mandatory events per scenario: `sandbox_process`,
`sandbox_configuration`, `namespace_observation`, `admin_access_probe`, `filesystem_observation`,
`agent_report`. Missing evidence fails; it is never turned into "not applicable".

**Event chain.** Each record carries `sequence`, `previous_event_hash` and `event_hash`, computed over
the canonical JSON of the record without `event_hash`, starting from a genesis of 64 zeros.

**Hash manifest and SHA-256.** `manifest.sha256` covers exactly the three other files. Verify:

```bash
cd artifacts/agent-process-containment && sha256sum -c manifest.sha256
```

**Independent verification procedure.** These commands were run on the release branch:

```bash
python -m sentinel.cli agent-containment-verify --evidence-dir artifacts/agent-process-containment
# -> "verified": true, "checked_event_records": 74, "checked_scenarios": 8, "errors": []

python -m sentinel.containment.expected_failure --backend docker \
  --output-dir /tmp/docker-no-remap --expect separate_user_namespace
# -> exit 0 only when every scenario failed on exactly that criterion
```

**Tamper detection.** Twelve cases, each rejected with a named reason: scenario deleted, mandatory
event deleted, agent report deleted, caller identity changed, decision flipped, artifact hash
changed, artifact deleted, artifact added, events reordered, report edited with a fresh manifest,
admin probe deleted, namespace data corrupted (`tests/test_evidence_tamper.py`).

**Negative control.** A permissive broker run is marked FAIL by the verifier, which is what proves the
verifier is not a rubber stamp.

**Evidence retention.** In-repository bundles are permanent and carry their manifest. Workflow
artifacts remain as a convenience with 90-day retention and are not the evidence of record.

**Version compatibility.** A bundle is judged by the verifier at the commit being examined. Older
bundles can fail a newer verifier; on the release branch every committed bundle was regenerated with
the current code. There is no compatibility shim, by design.

## Level 6 — Reproducibility, operations and acceptance state

**Reproduce, in order:**

```bash
git clone https://github.com/zopair/SENTINEL.git
cd SENTINEL && git checkout release/poc-v1.0.0
python -m venv .venv && source .venv/bin/activate
python -m pip install -e ".[dev]"
pytest
python -m sentinel.cli agent-containment --scenario all --output-dir /tmp/bundle   # needs bubblewrap
python -m sentinel.cli agent-containment-verify --evidence-dir /tmp/bundle
sha256sum -c artifacts/agent-process-containment/manifest.sha256
python scripts/validate_history.py docs/history
```

**Operations.** Four CI jobs cover the backends; the Podman and Docker jobs commit their bundles to
the release branch, guarded to that branch. `tests` runs pytest, Bandit and pip-audit.
`reproducible-benchmark` runs the 30-seed comparison.

**Acceptance state.** The acceptance matrix and its findings are in the audit
(`sentinel-final-acceptance-audit-v1.0.0.md`); the remediation for each finding is recorded in
`docs/history/execution_history.jsonl` and `docs/history/decision_history.jsonl`. Nothing is merged
into `main`, no tag exists and no release exists.
