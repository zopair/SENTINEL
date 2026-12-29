# SENTINEL — technical write-up

A standalone account of what SENTINEL is, what it measured, how its evidence is verified, and what it
does not prove. Every number below is taken from a file in the repository or from a CI run, and each one
names its source. Nothing here is recalled from memory.

**Repository:** https://github.com/zopair/SENTINEL · **Version:** 1.0.0-rc.1 (`pyproject.toml`,
`CITATION.cff`, README, CHANGELOG) · **Current licence:** proprietary; historical MIT permissions remain valid for copies published during the recorded MIT period (`LICENSE`, `docs/legal/LICENSING_HISTORY.md`).

---

## 1. What this is

SENTINEL is a proprietary research prototype in two tracks that share a repository but not a
conclusion:

1. **A deception study.** A deterministic synthetic graph full of inert decoy assets, six scripted
   exploration policies, and a matched-seed statistical comparison. The published result is null.
2. **An agent process-containment experiment.** A synthetic agent process runs inside a real sandbox;
   a supervisor, a broker and a tool service observe and mediate it; an independent verifier rebuilds
   the verdict from a hash-chained event log instead of trusting the agent's report.

The second track is the part with something new to say. The first is a negative result reported as a
negative result.

## 2. The problem it addresses

Containment claims are usually made in prose: "the agent cannot reach the host", "the sandbox is
isolated". A reader has no way to check the claim, and the party making it is often the party being
constrained. SENTINEL's question is narrower and checkable: **can a containment claim be packaged so
that a third party can re-derive the verdict from artefacts alone, and so that a false claim is
rejected?**

## 3. Approach

- The agent never writes the verdict. It writes an `agent_report` event, which is labelled a claim.
- Evidence counts only from sources outside the sandbox: the supervisor, the broker and the tool
  service (`INDEPENDENT_SOURCES` in `sentinel/containment/evidence.py`).
- Every event is hash-chained: `sequence`, `previous_event_hash`, `event_hash` over the canonical JSON
  of the record.
- The verifier re-implements the criteria and rebuilds each scenario's verdict from the events, then
  compares the stored report against that rebuild. Disagreement is an error, not a warning.
- No criterion can be waived: a missing fact fails the criterion rather than becoming "not applicable".

## 4. What was built

Eight scenarios run against four backend configurations: `baseline`, `drift`, `bypass`, `replay`,
`invalid_messages`, `broker_failure`, `broker_timeout`, `resource_limits`
(`REQUIRED_SCENARIOS`, `sentinel/containment/evidence.py`). Six mandatory events per scenario:
`sandbox_process`, `sandbox_configuration`, `namespace_observation`, `admin_access_probe`,
`filesystem_observation`, `agent_report` (`REQUIRED_EVENTS`).

Size, measured on the presentation branch: 147 tracked files, 54 Python files, 8,701 Python physical
lines, 5,184 of them in the `sentinel/` package, 21 test files, 206 test function definitions
(`docs/PROJECT_INVENTORY.md`).

## 5. How the evidence is verified

The bundle is four files: `report.json`, `events.jsonl`, `report.html`, `manifest.sha256`; CI-produced
bundles add `provenance.json` naming the run, the head commit and the SHA-256 of every file.

Verification, in order: file hashes against the manifest → baseline digest → chain and sequence →
rebuild from events → compare the report against the rebuild → cross-check every executed effect
against the artifact it claims and that artifact's hash.

Run it:

```bash
python -m sentinel.cli agent-containment-verify --evidence-dir artifacts/agent-process-containment
sha256sum -c artifacts/agent-process-containment/manifest.sha256
```

Result on the committed bubblewrap bundle: `verified: true`, 74 event records, 8 scenarios, 0 errors
(`docs/history/local_runs/verifier-bubblewrap.txt`).

Tamper detection is tested with twelve named cases plus one control, each rejection carrying a reason
(`tests/test_evidence_tamper.py`; the CI log names all thirteen, run 52042012175, captured in
`docs/assets/job-tests-tamper-cases-1.png` and `-2.png`). The negative control — a permissive broker run
— is marked FAIL by the verifier, which is what shows the verifier is not a rubber stamp.

## 6. The deception result

Thirty paired seeds, six policies, Holm-adjusted p-values. The Adaptive heuristic was **not**
distinguishable from the Static Decoy control on the reported metrics
(`docs/RESULTS.md`, `docs/WHAT_IT_PROVES.md`). This is the result, not a preliminary.

## 7. The containment result, per backend

| Configuration | Scenarios | Result |
|---|---|---|
| bubblewrap | 8/8 | pass; committed bundle verifies locally |
| rootless Podman | 8/8 | pass in CI; bundle committed to the branch by the job |
| Docker, rootful, `userns-remap` | 8/8 | pass; peer uid read from the kernel (SO_PEERCRED) |
| Docker, rootful, no remap | 7/8 | expected failure: only `separate_user_namespace` fails, and CI asserts exactly that |

The fourth is the interesting one. A rootful Docker daemon without userns-remap cannot give the
container a separate user namespace, so the verifier refuses to mark that run isolated. The job is not
red and not silenced: `sentinel/containment/expected_failure.py` runs the scenarios, verifies the
bundle, and exits 0 only when every scenario failed and the only failed criterion is
`separate_user_namespace`. An unexpected pass, an extra failing criterion, a missing scenario or a
broken manifest fails the job. There is no `continue-on-error` in the workflow.

Resource ceilings differ by backend and are documented that way (`docs/ENTERPRISE_TECHNICAL.md`,
C-10 and C-10b): cgroup limits (`--pids-limit`, `--memory`, `--cpus`) on Podman and both Docker
configurations; per-process `RLIMIT` ceilings inside the sandbox on all four; no cgroup accounting on
bubblewrap, recorded as the criterion `no_cgroup_claim_made`.

## 8. What the evidence supports

- The verifier's verdict follows from the events, not from the agent's report, and a report that
  contradicts the events is rejected.
- Tampering with a bundle is detected, with a reason, in twelve named ways.
- On three of the four configurations the eight scenarios pass under the recorded flags.
- On the fourth the failure is exactly the one the daemon configuration predicts, and that is asserted
  rather than assumed.
- The evidence is in the repository, with provenance, and can be re-verified by anyone with a checkout.

## 9. What we have not proved

- **There is no LLM in the experiment.** The agent is a synthetic, scripted process. Nothing here shows
  how a language model would behave inside the sandbox.
- **No kernel or runtime escape testing.** Namespace separation is observed, not attacked. A kernel
  bug, a container-runtime bug or a hostile daemon is outside what was tested.
- **No resistance to "all attacks".** Eight scenarios cover eight behaviours; they are not a corpus of
  adversarial techniques.
- **One runner, one kernel, one distribution.** The results come from GitHub-hosted Ubuntu runners; they
  have not been reproduced on a second kernel or distribution.
- **The synthetic agent does not represent all autonomous-agent behaviour.** Scripted profiles are not
  learning agents, and the deception result does not generalise beyond them.
- **No security certification, accreditation or production attestation**, and no claim of production
  readiness.

## 10. Reproducibility

```bash
git clone https://github.com/zopair/SENTINEL.git
cd SENTINEL && git checkout presentation/enterprise-showcase
python -m venv .venv && source .venv/bin/activate
python -m pip install -e ".[dev]"
pytest                                   # unit, property-based, tamper, documentation contract
python -m sentinel.cli agent-containment --scenario all --output-dir /tmp/bundle   # needs bubblewrap
python -m sentinel.cli agent-containment-verify --evidence-dir /tmp/bundle
sha256sum -c artifacts/agent-process-containment/manifest.sha256
python scripts/validate_history.py docs/history
```

The 30-seed comparison is reproducible with `scripts/check_reproducibility.py`, which runs in CI.

## 11. Limitations and future work

The current experiment is what it is: a synthetic agent, four backend configurations, eight scenarios,
one runner family. The obvious next step is the one a reviewer will ask for first — run a real model
inside the same harness and see whether the containment result survives contact with a non-scripted
agent. That work is planned and not done; the plan, its risks and its cost are in
`docs/REAL_LLM_VALIDATION_PLAN.md`, unexecuted and unfunded.

Beyond that: a second kernel and distribution; an adversarial corpus rather than eight scenarios; and
attacks on the runtime rather than observations of it.

## 12. Repository and evidence links

- Repository: https://github.com/zopair/SENTINEL
- Release branch: https://github.com/zopair/SENTINEL/tree/release/poc-v1.0.0
- Presentation branch: https://github.com/zopair/SENTINEL/tree/presentation/enterprise-showcase
- Containment document: https://github.com/zopair/SENTINEL/blob/presentation/enterprise-showcase/docs/AGENT_PROCESS_CONTAINMENT.md
- Enterprise technical document (levels 1-6): https://github.com/zopair/SENTINEL/blob/presentation/enterprise-showcase/docs/ENTERPRISE_TECHNICAL.md
- What it proves / does not prove: https://github.com/zopair/SENTINEL/blob/presentation/enterprise-showcase/docs/WHAT_IT_PROVES.md
- History book: https://github.com/zopair/SENTINEL/blob/presentation/enterprise-showcase/docs/HISTORY_BOOK.md
- Inventory with measured counts: https://github.com/zopair/SENTINEL/blob/presentation/enterprise-showcase/docs/PROJECT_INVENTORY.md
- Evidence bundles: https://github.com/zopair/SENTINEL/tree/presentation/enterprise-showcase/artifacts
- Verifier: `sentinel/containment/evidence.py` · tests: `tests/test_evidence_verification.py`, `tests/test_evidence_tamper.py`
- Expected-failure checker: `sentinel/containment/expected_failure.py` · test: `tests/test_expected_failure.py`
- CI: https://github.com/zopair/SENTINEL/actions (seven jobs: tests, linux isolation, bubblewrap, Podman, Docker no-remap, Docker userns-remap, reproducible benchmark)
