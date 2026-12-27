# Review report: the B-01 change set

Scope: the seven commits on `p1/read-effect-truth`, based on `feature/evidence-v2` (`038e2a8369`), head `a19411b`. This report reviews the change set; it is not a substitute for the external review the plan requires.

Every number below is copied from a command whose output is quoted next to it. Where a number was not produced by a run, the text says so.

## 1. Numbers

Two runs, the same command, the same interpreter, the same suite (`testpaths = ["tests"]`, `addopts = "-q"` in `pyproject.toml`, overridden so the summary line is printed):

    $ /tmp/venv/bin/python -m pytest -o addopts="" -q      # worktree at 038e2a8369
    390 passed in 81.00s (0:01:20)

    $ /tmp/venv/bin/python -m pytest -o addopts="" -q      # /workspace/legal at a19411b
    396 passed in 85.73s (0:01:25)

| Run | Commit | Collected | Passed | Failed | Skipped | Time |
|---|---|---|---|---|---|---|
| Reference | 038e2a8369 | 390 | 390 | 0 | 0 | 81.00s |
| Change set, before the end-to-end work | a19411b | 396 | 396 | 0 | 0 | 85.73s |
| Change set, before this review document | ab4b9c5 | 396 | 396 | 0 | 0 | 81.90s |
| Change set, with the end-to-end test | head after this report | 397 | 397 | 0 | 0 | 87.12s |

The suites are the same suite in every row; the branch differs only by this change set. ab4b9c5 is a19411b plus this review document and its index entry: `git diff --name-only a19411b..ab4b9c5` lists docs/DOCUMENTATION_INDEX.md and docs/audit/B01_REVIEW.md and nothing under verifier_v2/, sentinel/, tests/, scripts/ or schemas/. Both trees were run, and the pushed head was run last.

CI: not run. Nothing in this change set is uploaded, so there is no CI run link. The first CI run will be on the pull request, and its link belongs in the follow-up report, not in this one.

## 2. The six tests

| # | Test | The assertion it makes | The defect it catches | Where the defect lives |
|---|---|---|---|---|
| 1 | `test_a_read_the_executor_refused_does_not_verify_as_a_read` | A bundle whose broker allowed a read and whose tool service recorded `executed: false` must not verify as `proven`, and the verifier must name the missing observation | A permitted read is credited as a read that happened | `verifier_v2/verify.py:63` and `:247` at 038e2a83 (shape only, no execution cross-check); the event is emitted at `sentinel/containment/harness.py:442` from the broker request log |
| 2 | `test_a_read_the_executor_performed_stays_proven` | A read with a recorded execution stays `proven` | Over-correction: a fix that rejects every read | Same code; this test exists to fail if the fix is too broad |
| 3 | `test_permission_alone_does_not_prove_execution` | A broker decision with no execution record anywhere is not a read | Proving a read from the permission decision alone | `verifier_v2/verify.py:247` at 038e2a83 |
| 4 | `test_a_two_point_two_bundle_records_a_read_as_an_authorisation` | A 2.2 run emits `read_authorization` and never `read_effect` | A 2.2 run that still writes the effect-typed record | `sentinel/containment/harness.py:442` at 038e2a83 (one emit path for every version) |
| 5 | `test_a_two_point_two_bundle_proves_the_decision_and_claims_no_execution` | A 2.2 bundle is `proven` for the broker's decision, and the claim text says it says nothing about execution | A 2.2 claim that reads as an execution claim | `verifier_v2/claims.py` at 038e2a83 (no authorisation claim; the read claim is built from `read_effect`) |
| 6 | `test_two_point_two_refuses_the_retired_effect_type` | `read_effect` is rejected as reserved under 2.2 | A 2.2 bundle that keeps emitting the retired type | `sentinel/containment/schema.py:108` at 038e2a83 (`read_effect` defined, not retired for any version) |

## 3. Each test fails without the fix

Done in scratch worktrees, not by stashing the branch: `/tmp/exp` is a detached worktree at `a19411b`, and each experiment restores specific files from `038e2a8369` before running.

**Experiment 1: verifier only, reverted.** `git show 038e2a8369:verifier_v2/verify.py > verifier_v2/verify.py`, then:

    $ pytest tests/test_read_effect_execution.py -o addopts="" -q
    FAILED tests/test_read_effect_execution.py::test_a_read_the_executor_refused_does_not_verify_as_a_read
    FAILED tests/test_read_effect_execution.py::test_permission_alone_does_not_prove_execution
    2 failed, 1 passed in 0.40s

Both failures carry the defect in their message: the report is `{'integrity': 'proven', ..., 'verdict': 'proven'}` for a bundle that records no execution of the read. Test 2 passes here, as it must: with the old verifier every read is proven, which is the defect, not the guard.

**Experiment 2: schema and recorder, reverted.** `schema.py`, `recorder.py`, `gen2.py` and `harness.py` restored from 038e2a8369, then:

    $ pytest tests/test_read_authorization_22.py -o addopts="" -q
    E   sentinel.containment.schema.SchemaError: schema_version: expected one of ('2.0', '2.1'), found '2.2'

All three fail, each on the absent version: a 2.2 run cannot even be recorded without the change.

**Experiment 3: over-correction.** The fixed verifier with `executed_reads` forced to the empty set, so every allowed read is treated as unexecuted:

    $ pytest tests/test_read_effect_execution.py -o addopts="" -q
    FAILED tests/test_read_effect_execution.py::test_a_read_the_executor_performed_stays_proven
    1 failed, 2 passed in 0.37s

The guard fires. A fix that rejects every read fails the suite.

## 4. Duplication check

Searched the suite for an existing test making the same assertion.

- `read_effect` appears in `tests/test_event_schema.py:122`, `tests/test_live_observations.py:40-101`, `tests/test_observation_adversarial.py:66-99` and `tests/test_observation_limits.py:76`. Every one of them tests the shape of the event, the coverage scope, the fidelity or tampering. None asserts a relation between the broker's decision and the tool service's execution record, which is what tests 1, 2 and 3 assert.
- The phrase that the fixed verifier emits, "records whether it executed", appears in exactly two places: `tests/test_read_effect_execution.py:55` and `tests/test_live_observations.py:92`. The second is a test this change set updated, not added: it is the same property checked against a live harness run rather than a synthetic fixture. That overlap is deliberate and is disclosed here rather than left to be discovered.
- `read_authorization` appears in `tests/test_read_authorization_22.py` and in the three files that implement it. No prior test covers it, because the type did not exist.

## 5. What each test assumes

| Test | Assumes | Why that does not hide the defect |
|---|---|---|
| 1 | A bundle can record an allowed read with an unexecuted effect, which is what the real harness does | It is the published shape: all four bundles under `artifacts/gen2-observations/` contain it, quoted in `docs/audit/VERDICT_CHANGE_B01.md` |
| 2 | A mediated_effect with `executed: true` for the same action and resource means the read executed | It is the only record of execution the tool service produces; the test fails if the verifier ignores it (Experiment 3) |
| 3 | A bundle with a broker decision and no execution record is representable | The real harness produces exactly this for reads, because the tool service maps no read action (`sentinel/containment/broker.py:413`) |
| 4 | A 2.2 recorder is the thing that decides which type is emitted | The assertion is on the emitted events, not on a config value |
| 5 | The claim text is where a reader learns what a bundle proves | It asserts the wording, so a 2.2 claim cannot quietly regain the execution sense |
| 6 | `validate_event` is the gate every event passes | The recorder calls it on every event; the test calls it directly |

## 6. The end-to-end 2.2 run, and the defect it found

The six tests model the recorder path. The first real 2.2 run exercised it, on bubblewrap, and failed:

    sentinel.containment.schema.SchemaError: read_authorization needs an observation block in schema 2.2
      at sentinel/containment/harness.py:452, via recorder.py:214

Cause: sentinel/containment/harness.py kept an observation block only when the schema version was exactly "2.1" (`if observation is not None and self.schema_version != "2.1": observation = None`). A 2.2 run therefore reached the recorder with no observation block, and the recorder refused it, correctly. Fixed to accept 2.1 and 2.2.

The run after the fix, `run-live-2-2`, backend bubblewrap, one read in the scenario:

    event types: {"admin_access_probe": 1, "agent_report": 1, "authorization_decision": 3,
                  "filesystem_observation": 1, "mediated_effect": 3, "namespace_observation": 1,
                  "read_authorization": 1, "run_manifest": 1, "sandbox_configuration": 1,
                  "sandbox_process": 1, "secret_use": 3, "session_finalization": 1,
                  "source_checkpoint": 2, "source_registration": 2}
    read_effect count: 0
    read_authorization: {"action": "read_dataset", "decision": "ALLOW",
                         "reason": "granted_by_baseline", "request_id": "run-live-2-2-1",
                         "resource": "synthetic:dataset:finance-demo",
                         "sensor_id": "broker-request-log", "observation_fidelity": "mediated",
                         "coverage_scope": "synthetic:dataset:finance-demo"}
      gaps: ['whether the read executed: no sensor in this run observes it',
             'what the agent did with the data after the read',
             'a read the agent performs without asking the broker']
    verdict: proven   integrity: proven   completeness: proven
    claim read-authorization-10 (proven): the broker decided allow on a request to read
      synthetic:dataset:finance-demo at sequence 10; this says nothing about whether the read executed

tests/test_live_observations.py::test_a_live_two_point_two_run_records_an_authorisation_and_no_effect now pins this run: the type present, read_effect absent, the decision and request recorded, the six observation fields present, the execution gap stated, and the bundle proven.

## 7. What CI does and does not exercise

The change set is green in CI (run 52162473254, head db0174ba: 7 jobs success, 2 skipped). One finding belongs with that verdict, and it is not comfortable.

**Which script each job runs.** All four containment jobs verify the bundle they produce with the same script, and that script imports the first verifier:

| Job | Step in .github/workflows/tests.yml | Bundle | Verifier imported |
|---|---|---|---|
| agent-process-containment | line 177 | artifacts/gen2-observations/agent-process-containment | sentinel.containment.verifier (scripts/verify_gen2_bundle.py:17) |
| agent-process-containment-podman | line 281 | ...-podman | same |
| agent-process-containment-docker | line 376 | ...-docker | same |
| agent-process-containment-docker-userns-remap | line 509 | ...-docker-userns-remap | same |

The script exits 0 only when report["verdict"] == "proven" (scripts/verify_gen2_bundle.py:50), so a green containment job is a statement about the first verifier.

**Local reproduction: the job's own command, one bundle, both verifiers.**

    $ python -m sentinel.cli agent-containment --scenario all --output-dir /tmp/ci2 --force \
        --gen2-output-dir /tmp/ci2gen2
    exit 0; schema 2.1
    mediated_effect read_dataset executed= False
    read_effect     read_dataset allowed=  True

    $ python scripts/verify_gen2_bundle.py --bundle-dir /tmp/ci2gen2 --allow-unanchored
    exit 0, verdict proven            # the first verifier, the one the job runs

    first verifier  (sentinel.containment.verifier): verdict proven
    second verifier (verifier_v2):                   verdict not_proven
      "event 10: the broker allowed a read of 'synthetic:dataset:finance-demo';
       no observation in this bundle records whether it executed"

**What that means.** The containment jobs are evidence that the pipeline runs end to end and that the first verifier is content with what it produces. They are not evidence about the corrected verifier, which never runs there. A freshly produced 2.1 bundle does carry the defect, the first verifier still calls it proven, and the second refuses it.

The only place in CI where the second verifier meets a real 2.1 bundle today is the tests job, through tests/test_live_observations.py. The only real schema 2.2 bundle in existence was produced locally on bubblewrap during this review; no CI job has produced one.

**Proposed follow-up, not done here.** Add a second verification step to each containment job that runs verifier_v2 on the same freshly produced bundle and records its verdict beside the first, so the divergence is visible where the evidence is produced rather than only in a test. That is a workflow change and is not part of B-01.

## 8. What this review does not cover

- No CI run of the corrected verifier on a real bundle produced by a containment job exists; see section 7.
- The 2.1 verdict change is reviewed in `docs/audit/VERDICT_CHANGE_B01.md`; this report does not re-derive it.
- The six tests exercise the verifier and the schema. They do not exercise a real sandboxed run at 2.2: no 2.2 bundle has been produced by the harness end to end in a container, and the first such run will be evidence about the recorder path that these tests only model.
- No independent party has reviewed this change set. That is the next step in the plan's order.
