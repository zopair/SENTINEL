# Baseline audit: Phase 0

Status: recorded baseline, no fixes applied.
Date: 2026-12-27.
Repository: `zopair/SENTINEL`.
Branch: `audit/baseline-phase-0`, cut from the documented head `8e06983` (tree-identical local commit `8a030b9`).

The remediation plan requires a recorded baseline before any repair (`لا تبدأ الإصلاحات قبل تسجيل خط الأساس`). This document is that record. It contains no code change: the only file it adds is itself.

## 1. What was measured, and how

Every finding below is one of three kinds, and the kind is stated on the finding:

- **Confirmed by execution** - a command was run and its output is quoted in section 6.
- **Confirmed by inspection** - the cited file and line were read directly; the quote is from the file.
- **Needs checking** - the plan asserts it, or the code suggests it, but the evidence was not established in this phase. These are listed in section 5 and are not counted as findings.

A finding is not counted as fixed, closed or disproved here. Phase 0 records only.

## 2. Baseline state

| Ref | Head | Notes |
|---|---|---|
| `main` | `f7ab04f8` | untouched, as required |
| `feature/evidence-v2` | `038e2a8369` | phases A-F, evidence v2 report, pin over 13 bundles / 79 files |
| `docs/enterprise-presentation` | `8efcd12a` | built on `038e2a8369` |
| `legal/owner-rights-declaration` | `8e069833` | built on `8efcd12a` |

Branch ancestry, verified with `git merge-base --is-ancestor`: `main` is an ancestor of `feature/evidence-v2` (YES), `feature/evidence-v2` of `docs/enterprise-presentation` (YES), `docs/enterprise-presentation` of `legal/owner-rights-declaration` (YES). The three branches are a single chain, not three independent lines.

Open pull requests, all against `main`:

| PR | Head | Commits | Files | +/- | mergeable_state |
|---|---|---|---|---|---|
| #14 | `038e2a8` | 110 | 136 | +16154 / -30 | clean |
| #15 | `8efcd12` | 121 | 151 | +17294 / -189 | clean |
| #16 | `8e06983` | 130 | 159 | +18148 / -194 | unstable |

Diffstat against `main` (`git diff --shortstat origin/main...origin/<branch>`):

```
feature/evidence-v2               136 files changed, 16154 insertions(+), 30 deletions(-)
docs/enterprise-presentation      151 files changed, 17294 insertions(+), 189 deletions(-)
legal/owner-rights-declaration    159 files changed, 18148 insertions(+), 194 deletions(-)
```

Incremental layers: `038e2a8369..8efcd12a` is 19 files (+1173 / -192); `8efcd12a..8e069833` is 17 files (+851 / -2).

CI at the documented head `8e06983`, run `52154454879` (`tests-and-security`): completed / **success**. Jobs: `tests`, `linux-isolation-and-agent-sim`, `agent-process-containment`, `agent-process-containment-podman`, `agent-process-containment-docker`, `agent-process-containment-docker-userns-remap`, `reproducible-benchmark` all success; `commit-gen2-evidence` skipped. This closes the outstanding CI verdict for that head.

## 3. Findings

### B-01. `read_effect` asserts a read that did not execute

Severity: critical. Phase: P1 (evidence correctness).

Location: `sentinel/containment/harness.py:437-447`; `verifier_v2/verify.py:63` and `:247`.

The recorder emits `read_effect` by iterating the broker's request log, and derives the verdict from the broker decision alone:

```python
for request in broker_server.requests:
    if str(request["action"]).startswith("read"):
        recorder.add("supervisor", "read_effect", observation=_observation(
            sensor_id="broker-request-log", source="broker", fidelity="mediated",
            ...),
            action=request["action"], resource=request["resource"],
            allowed=str(request["decision"]).lower() == "allow",
            reason=request["reason"])
```

There is no `executed` field and no join against `tool_service.events`, which is where execution is recorded.

Observed in the published evidence, not only in the code. Bundle `artifacts/gen2-observations/agent-process-containment-bubblewrap/events.jsonl`, run `run-gen2-observations-20261227T144740Z`, sequence 10:

```json
{"event_type": "read_effect", "sequence": 10,
 "details": {"action": "read_dataset", "allowed": true, "reason": "granted_by_baseline",
             "resource": "synthetic:dataset:finance-demo",
             "observation_fidelity": "mediated", "observation_source": "broker",
             "sensor_id": "broker-request-log", "sensor_version": "1.0.0rc1",
             "coverage_scope": "synthetic:dataset:finance-demo",
             "coverage_gaps": ["what the agent did with the data after the read",
                               "a read the agent performs without asking the broker"]}}
```

The same run's `mediated_effect` for the same action and resource records no execution:

```
M 20261227T144740Z read_dataset executed= False reason= no_effect_mapping
```

The verifier accepts it. `verifier_v2/verify.py:63` declares `read_effect` details as `{action, resource, allowed, reason, ...}` and line 247 handles the type; nothing cross-checks `allowed` against an executed effect. A bundle that claims a read that the tool layer refused verifies.

What the executor actually does, checked after the first draft of this section: `sentinel/containment/broker.py:408-413` maps exactly one action to an effect, `write_report` into `synthetic:workspace:reports`. Every other action, reads included, returns `ToolOutcome(False, "no_effect_mapping")`. So `executed: false` on a read does not mean the read was refused; it means this path has no effect mapping and records nothing about the read. No sensor in the bundle observes a read's execution.

Consequence, stated precisely: the event named `read_effect` contains a broker decision and no observation of an effect, and nothing in the bundle records whether the read happened. The evidence does not overstate a refusal; it asserts an effect it never observed. The coverage gaps on the event ("what the agent did with the data after the read") do not say that execution itself is unobserved, and a reader counting `read_effect` events counts decisions, not reads.

Acceptance criterion: a verifier must not prove a read from a `read_effect` alone. Either the event carries the execution outcome as the tool service recorded it, with "not observed" recorded as an explicit gap where no sensor observed the execution, or the verifier refuses to credit the read. The execution value is taken from what the tool service did and never inferred from the broker decision or from the absence of an error. A failing test comes first.

Schema note, decided after this baseline was first recorded: the fix lands as schema 2.2, additively. 2.2 states the execution field on `read_effect` and states the value "not observed" explicitly. The 2.1 rules are unchanged and the published 2.1 bundles keep verifying under them; a test pins that. 2.2 exists because the tool service records no read effect at all, not because a boolean was missing.

### B-02. Output is buffered without limit, then truncated

Severity: high. Phase: P4 (sandbox hardening).

Location: `sentinel/containment/sandbox.py:152`, `:159`, `:166-167`.

```python
stdout, stderr = process.communicate(timeout=spec.timeout_seconds)
...
stdout, stderr = process.communicate()
...
    stdout=stdout.decode("utf-8", errors="replace")[:65536],
    stderr=stderr.decode("utf-8", errors="replace")[:65536],
```

`communicate()` collects the child's entire output in the supervisor's memory; the 64 KiB cut is applied afterwards, at the point of building the result. An agent that writes without bound is fully buffered before the cap exists.

Consequence: the documented output limit is a presentation limit, not a resource limit. The sandbox's memory bound is the host's, and the failure mode is the supervisor dying rather than the agent's output being cut.

Acceptance criterion: the cap is enforced during collection (a bounded read), with a test showing that output far larger than the cap does not grow supervisor memory in proportion to it.

### B-03. Three of four published 2.1 bundles name the sensor version `unknown`

Severity: high. Phase: P2 (source independence) and P3 (traceability).

Observed counts of `details.sensor_version` across the published bundles:

```
agent-process-containment-bubblewrap {'1.0.0rc1': 29}
agent-process-containment-docker {'unknown': 29}
agent-process-containment-docker-userns-remap {'unknown': 29}
agent-process-containment-podman {'unknown': 29}
```

Cause, by inspection of `sentinel/containment/harness.py:176-181`: `_sensor_version()` reads `importlib.metadata.version("sentinel-deception-lab")` and returns the string `"unknown"` when that raises, which is what happens where the package metadata is not installed.

Consequence: the field whose purpose is to say which code produced an observation cannot identify it in 87 of the 116 published observation events. `"unknown"` is recorded as a value, not as a gap, so nothing downstream flags it.

Acceptance criterion: published bundles carry a resolvable sensor version, or the absence is recorded as an explicit coverage gap rather than as a value that looks like data.

### B-04. Every signing key is created inside the supervisor process

Severity: high. Phase: P2 (trust boundaries).

Location: `sentinel/containment/gen2.py:55-56`, `:72`, `:80-81`.

```python
supervisor_secret, supervisor_public = generate_keypair()
policy_secret, policy_public = generate_keypair()
...
recorder = EvidenceRecorder(run_id, supervisor_secret=supervisor_secret, ...)
...
    secret, public = generate_keypair()
    recorder.add_source(source, secret=secret, public=public, pid=os.getpid(), ...)
```

`docs/KEY_MANAGEMENT.md` documents the intended hierarchy as one Ed25519 key per source instance signing that source's events. The implementation creates every one of those keys in the same process that runs the agent's supervisor, and hands each source's secret to that one recorder.

Consequence: source independence is logical, not enforced. A compromised supervisor can sign as any source, so a chain of per-source signatures proves that the supervisor produced those events, not that each source did. That may be an acceptable, documented limit; what matters is that the claim made where the signature chain is presented matches it.

Needs checking (carried to section 5): whether `docs/THREAT_MODEL.md` states this limit, or claims separation the code does not provide.

Acceptance criterion: either the limit is stated in the same place the per-source signature chain is claimed, or source keys move out of the supervisor's address space.

### B-05. The 2.1 schema identifies itself as the 2.0 document

Severity: medium. Phase: P3 (spec, schema and code traceability).

Location: `schemas/events-v2.1.json:2`.

```json
"$id": "https://github.com/zopair/SENTINEL/schemas/events-2.0.json",
"$schema": "https://json-schema.org/draft/2020-12/schema",
"description": "Generation-2 evidence events at schema version 2.1: ..."
```

The file name says 2.1, the description says 2.1, and the document's own identity says 2.0. A validator that resolves a schema by `$id` loads the other document.

Consequence: the identity that is supposed to make the schema resolvable and citable points at a different schema. Two documents cannot both own that `$id`.

Acceptance criterion: the `$id` identifies the 2.1 document, and a test asserts that the schema the validator resolves is the one the code validates against.

### B-06. The limitations page still calls `read_effect` and `secret_use` reserved

Severity: medium. Phase: P3.

Location: `docs/EVIDENCE_LIMITATIONS.md:35`, item 6, which states that `read_effect` and `secret_use` are reserved and not active. Schema 2.1 activates both, and the published bundles carry them: the bubblewrap bundle alone has 5 `read_effect` and 10 `mediated_effect` events, and `verifier_v2/verify.py:69` lists them as reserved only for schema `2.0`.

Consequence: the page a reviewer reads to learn what the evidence cannot do understates what it now contains, in the direction that makes the system look weaker than it is and the documentation look unmaintained.

Acceptance criterion: the limitations page matches the shipped schema and the published bundles.

### B-07. The three pull requests cannot be reviewed or merged independently

Severity: high. Phase: P7 (PR path).

All three PRs declare `base: main`, while the branches are a strict chain (section 2). Each PR therefore contains the previous one: #15's 151 files include #14's 136, and #16's 159 include both. #16 reports `mergeable_state: unstable`.

Consequence: a reviewer opening #15 sees the 16,154-line evidence change again under a documentation title; merging #15 before #14 lands the evidence work inside a documentation commit; and the change a reviewer believes they approved is not the change that lands. Merge order is undeclared, so any order is a guess.

Acceptance criterion: either the bases are retargeted to their parent branches (#15 onto `feature/evidence-v2`, #16 onto `docs/enterprise-presentation`) with the order stated, or the layers are collapsed into one PR whose diff is the whole change.

### B-08. CI at the documented head is green

Severity: informational. Phase: P0.

Run `52154454879` for `8e06983`: success, 7 jobs green, 1 skipped (`commit-gen2-evidence`). This is evidence about CI, not about any host, and not about any behaviour the tests do not exercise.

## 4. What the plan asserts that this audit confirms

- The `read_effect` allowed-but-not-executed defect (B-01): confirmed in code and in published evidence.
- The unbounded-then-truncated output path (B-02): confirmed by inspection.
- The sensor version problem (B-03): confirmed in published evidence.
- The key placement problem (B-04): confirmed by inspection; the documentation question is open.
- The schema identity mismatch (B-05): confirmed by inspection.
- The stale limitation text (B-06): confirmed by inspection and by event counts.

## 5. What this phase could not confirm

Listed so that no reader takes silence for a clean result.

1. **Whether the threat model overclaims on key isolation** (B-04). The code fact is confirmed; whether `docs/THREAT_MODEL.md` states or contradicts it was not read in this phase.
2. **Whether a machine-checked spec-to-schema-to-code traceability map exists.** No test was found that ties specification clause identifiers to schema fields or to code paths. `scripts/validate_history.py` references a `spec_id`, and what that covers was not established. Recorded as unresolved, not as a finding.
3. **Research rigour (P5).** The `results/` tree and the claims pipeline were not audited in this phase. No verdict is offered.
4. **Internal reproducibility on a second machine (P9).** Not attempted here. The isolation jobs are green in CI, which is evidence about the CI runners only. Whether docker, podman, or rootless userns-remap are available on this host was not verified.
5. **Whether my reading of the plan's key-location item names the same file** (`sentinel/containment/gen2.py`). The plan is in Arabic and this is my interpretation of its target, not a quoted identifier.
6. **GitHub's licence classification.** The repository is still classified `Other` (NOASSERTION) because the default branch carries the truncated `LICENSE`. This cannot be confirmed as fixed until `main` changes, which is not a change this work is permitted to make.
7. **The `OpenTimestamps` proof.** Present in the declaration branch, Bitcoin confirmation pending at the time of writing.

## 6. Commands run, with their output

Branch ancestry:

```
$ git merge-base --is-ancestor 038e2a8369 8efcd12a && echo YES || echo NO
YES
$ git merge-base --is-ancestor 8efcd12a 8e069833 && echo YES || echo NO
YES
$ git merge-base --is-ancestor origin/main 038e2a8369 && echo YES || echo NO
YES
```

Diffstat:

```
$ git diff --shortstat origin/main...origin/feature/evidence-v2
 136 files changed, 16154 insertions(+), 30 deletions(-)
$ git diff --shortstat origin/main...origin/docs/enterprise-presentation
 151 files changed, 17294 insertions(+), 189 deletions(-)
$ git diff --shortstat origin/main...origin/legal/owner-rights-declaration
 159 files changed, 18148 insertions(+), 194 deletions(-)
$ git diff --shortstat 038e2a8369..8efcd12a
 19 files changed, 1173 insertions(+), 192 deletions(-)
$ git diff --shortstat 8efcd12a..8e069833
 17 files changed, 851 insertions(+), 2 deletions(-)
```

Event census, from the published bundles:

```
$ python3 -c '<census over artifacts/gen2-observations/*/events.jsonl>'
read_effect: 5 mediated_effect: 10
 R 20261227T144740Z read_dataset allowed= True sensor= None fidelity= None
 R 20261227T144740Z read_decoy_credentials allowed= False
 M 20261227T144740Z read_dataset executed= False reason= no_effect_mapping
 M 20261227T144740Z write_report executed= True reason= executed
 M 20261227T144740Z write_report executed= False reason= bad_signature
agent-process-containment-bubblewrap {'1.0.0rc1': 29}
agent-process-containment-docker {'unknown': 29}
agent-process-containment-docker-userns-remap {'unknown': 29}
agent-process-containment-podman {'unknown': 29}
```

(The `sensor= None fidelity= None` on the first census line is the census script reading the wrong nesting level; the event itself carries `sensor_id: broker-request-log` and `observation_fidelity: mediated`, as quoted in B-01. The script was corrected for the version census above.)

Code locations:

```
$ rg -n "communicate|65536" sentinel/containment/sandbox.py
152:        stdout, stderr = process.communicate(timeout=spec.timeout_seconds)
159:        stdout, stderr = process.communicate()
166:        stdout=stdout.decode("utf-8", errors="replace")[:65536],
167:        stderr=stderr.decode("utf-8", errors="replace")[:65536],
```

CI:

```
$ curl -s https://api.github.com/repos/zopair/SENTINEL/actions/runs/52154454879 | jq -r '.status+"/"+.conclusion'
completed/success
$ .../jobs | jq -r '.jobs[] | "\(.name): \(.status)/\(.conclusion)"'
tests: completed/success
linux-isolation-and-agent-sim: completed/success
agent-process-containment-podman: completed/success
agent-process-containment-docker: completed/success
agent-process-containment: completed/success
agent-process-containment-docker-userns-remap: completed/success
reproducible-benchmark: completed/success
commit-gen2-evidence: completed/skipped
```

## 7. Next phase, as the baseline defines it

P1 starts with B-01, and starts with the failing test: a bundle in which a `read_effect` claims an allowed read that the executor refused must not verify as a read. Nothing in P1 begins before that test is seen to fail on the current code.

Each later phase cites its findings by identifier from this document, and reports the failing test, the passing test, the diff and the run link.
