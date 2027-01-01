# SENTINEL

**Agent Execution Evidence & Verification**

**Make AI Agent Execution Verifiable.**

![SENTINEL — Agent Execution Evidence & Verification](docs/assets/sentinel-explainer.png)

SENTINEL is a research-driven technology for producing, validating, and independently reconstructing evidence of AI agent execution.

Unlike solutions focused primarily on agent monitoring, identity management, or runtime protection, SENTINEL focuses on the verifiability of execution evidence itself.

It establishes an evidence-based verification workflow that connects:

- **Evidence Integrity:** Hash-chained event records and cryptographic signatures to detect unauthorized modifications.
- **Evidence Completeness:** Expected-source inventories, signed checkpoints, and session finalization to assess whether the recorded evidence is complete.
- **Independent Verification:** Reconstructing verification outcomes from recorded events rather than trusting submitted reports.
- **Evidence-Aware Assessment:** Distinguishing verified facts, missing evidence, and conclusions that cannot be established.

SENTINEL is designed to complement AI security, identity, governance, and observability platforms by adding a dedicated evidence-verification layer.

The central principle: An execution report should not be trusted merely because the system produced it. Its conclusions should be verifiable against the underlying evidence.

---

[![Open the verifier](https://img.shields.io/badge/Open_the_verifier-16834a?style=for-the-badge)](https://zopair.github.io/SENTINEL/verify/)

Run the verifier in your browser: nothing is uploaded, and the report is a file you keep.

<p>
  <a href="https://github.com/zopair/SENTINEL/actions/runs/52326348306"><img alt="Verified CI run" src="https://img.shields.io/badge/CI-8%20passed%20%7C%201%20skipped-16834a?style=flat-square"></a>
  <img alt="Version" src="https://img.shields.io/badge/version-1.0.0--rc.1-315b8a?style=flat-square">
  <a href="LICENSE"><img alt="License: Proprietary" src="https://img.shields.io/badge/license-Proprietary-315b8a?style=flat-square"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-315b8a?style=flat-square">
  <img alt="Runtime dependencies" src="https://img.shields.io/badge/runtime%20dependencies-none-16834a?style=flat-square">
</p>

## Listed on

[![SENTINEL on Glama](https://glama.ai/mcp/servers/@zopair/SENTINEL/badges/score.svg)](https://glama.ai/mcp/servers/@zopair/SENTINEL)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/zopair/sentinel)

Also listed on [mcpservers.org](https://mcpservers.org/servers/zopair/sentinel).

> **Version:** 1.0.0-rc.1 · **Project status:** Proprietary research PoC / release candidate; the source is available to inspect and evaluate, not to use without a written agreement. Not a production security boundary, deployable honeypot, certified control, or production-ready product. `1.0.0-rc.1` is the version string carried by `pyproject.toml`, `CITATION.cff` and `CHANGELOG.md`; no git tag and no GitHub release exists for it, and none is implied; the container image and the publication status of each distribution channel are recorded in [docs/PUBLISHING.md](docs/PUBLISHING.md). The badge above cites a real, completed run on `main`: [52326348306](https://github.com/zopair/SENTINEL/actions/runs/52326348306), on commit **ac10650**, 8 of 9 jobs passed and the ninth skipped by design (`commit-gen2-evidence`), with the tests job green. The test count is one number, measured on this branch and not carried over from an earlier run: **706 passed, 0 failed, 0 skipped** on Python 3.10.12 with pytest 9.2.0 and hypothesis 6.168.5, `python -m pip install -e ".[dev]"` then `pytest`, run locally on commit `de846cf`. That number is a local measurement: **CI did not run for it**. The last workflow run recorded in this repository is [52663103460](https://github.com/zopair/SENTINEL/actions/runs/52663103460) on 30 December 2026 at commit `2db4a27`, and nothing was pushed between then and this branch. The repair that produced this state, with every result labelled LOCAL PASS, CI NOT RUN, NOT EXECUTED or BLOCKED, is in [SENTINEL_REPAIR_AND_ACCEPTANCE_REPORT.md](SENTINEL_REPAIR_AND_ACCEPTANCE_REPORT.md). Every commit runs the same workflow when Actions is available, so the Actions tab holds the current state at that point.

---

## Executive overview

SENTINEL is post-execution evidence verification for AI agent execution. A synthetic agent process
runs inside a sandbox; a supervisor and a broker outside it observe and mediate what the agent does;
an independent verifier rebuilds the verdict from hash-chained, signed events instead of trusting the
agent's own report.

The primary surface is the verifier:

- the browser verifier at [zopair.github.io/SENTINEL/verify/](https://zopair.github.io/SENTINEL/verify/), which runs the repository's own Python verifier in WebAssembly, with no upload;
- `verifier_v2/`, a second implementation written from the specification text, so the two can disagree;
- `scripts/verify_gen2_bundle_v2.py`, the same check on the command line, printing the same verdict.

A 60-second end-to-end walkthrough, browser and command line side by side, is in
[docs/QUICKSTART_60S.md](docs/QUICKSTART_60S.md).

What an organisation gets, and where it lives in this repository:

| What an organisation gets | Where it lives |
|---|---|
| A verifier that rebuilds a verdict from events instead of trusting the report | `sentinel/containment/verifier.py`, `verifier_v2/` |
| A second, independent verifier written from the specification text, so the two can disagree | `verifier_v2/`, [specs/EVIDENCE_SPEC_v1.3.md](specs/EVIDENCE_SPEC_v1.3.md) |
| Evidence pinned byte for byte, so a published record cannot quietly change | [specs/reference_bundles.json](specs/reference_bundles.json) |
| Anchoring outside the evidence bundle, so ordering is provable after the fact | `verifier_v2/anchor.py`, [ADR 0007](docs/adr/0007-merkle-anchoring-log.md) |
| Claims with an explicit coverage gap, so silence is never read as absence of activity | [docs/CLAIMS_AND_REPORT.md](docs/CLAIMS_AND_REPORT.md) |
| Delegation chains that can only narrow, so an agent cannot hand itself more authority | [docs/DELEGATION.md](docs/DELEGATION.md) |
| An indirect-injection chain recorded end to end: carrier, tool calls, command, effects, hash chain, replay | `sentinel/injection_chain/`, [docs/INJECTION_EXECUTION_CHAIN.md](docs/INJECTION_EXECUTION_CHAIN.md) |
| A written statement of the trust boundary, in the same repository as the code | [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), [docs/EVIDENCE_LIMITATIONS.md](docs/EVIDENCE_LIMITATIONS.md) |

The value is not a claim that agents are safe. It is that the claim an organisation makes about an
agent run becomes inspectable, bounded and falsifiable, which is what a review, an audit or a
customer questionnaire actually needs.

## Evidence generations

The repository publishes evidence in two generations, and they are not interchangeable.
Generation 1 is the original hash-chained bundle, verified by a frozen verifier under its
original rules. Generation 2 adds a frozen event schema, a signed activation manifest, a key
per source bound to its process, per-source counters and chains, signed checkpoints and
session finalization, an expected-source list fixed by a RunSpec fingerprint, and a signed
policy whose decisions the verifier rebuilds. See
[EVIDENCE_GENERATIONS.md](docs/EVIDENCE_GENERATIONS.md) for what each generation proves and
what it does not, and [IMPLEMENTATION_FINDINGS.md](docs/IMPLEMENTATION_FINDINGS.md) for what
is still open. Schema 2.5 adds one thing on top of 2.4: every mediated effect names the
`request_id` of the broker decision that authorized it, so an execution is bound to a decision
instead of matched to one by action and resource. It is implemented, tested, and produced by
`sentinel model-path --gen2-schema-version 2.5`; the committed bundles and the default runs stay on
their own versions, and [docs/EVIDENCE_SCHEMA_2_5.md](docs/EVIDENCE_SCHEMA_2_5.md) states exactly
what changes and what it still does not prove. What neither generation proves is stated once, in
[Limits and the four properties](#limits-and-the-four-properties).

## At a glance

| Area | Repository evidence |
|---|---|
| Containment scenarios | 8 scenarios per backend configuration |
| Backend configurations | Bubblewrap, rootless Podman, Docker without userns-remap, Docker with userns-remap |
| Evidence integrity | Hash-chained events, SHA-256 manifests, independent verdict rebuild |
| Tamper testing | 12 named evidence-tampering cases |
| Durable evidence | 5 committed bundles: 1 deviation bundle and 4 containment configurations |
| Runtime dependencies | None declared for the core package; development tools are optional |

## Limits and the four properties

These four properties are the ones an evidence framework is judged on. Each is answered on its own
evidence, and none is raised by a distinct process, a distinct key or a different pid: only evidence
from a party the supervisor does not control moves one. The statuses below are the verdicts in
[docs/audit/MVP_CLOSURE_B07.md](docs/audit/MVP_CLOSURE_B07.md). The findings raised against this tree,
the four fixed with tests and the two left open with the reason, are in
[docs/audit/SECURITY_AUDIT_B08.md](docs/audit/SECURITY_AUDIT_B08.md).

| Property | Status | Evidence that would move it |
|---|---|---|
| Process independence | `not_established` | a recorder started by something other than the supervisor, under its own UID, with an attestation the supervisor cannot forge |
| Key separation | `partial` | keys held by parties that cannot read each other's memory: a different UID or a different host |
| Observation independence | `partial` | observations the recorder makes itself, rather than digests of observations the supervisor made |
| Supervisor trust | `not_established` | an attestation of the supervisor's code and state from outside it |

What the project does not prove: containment of a real autonomous or learning agent, resistance to a
kernel or container-runtime escape, protection against a hostile or compromised host, production or
multi-tenant operation, effectiveness against real attackers, and independent attestation. A read
that never passes the observation path is invisible to the bundle, and a secret handed to the agent
cannot be shown to be un-leaked; the five limits of a bundle are listed in
[docs/WHAT_EVIDENCE_CAN_PROVE.md](docs/WHAT_EVIDENCE_CAN_PROVE.md). The independent recorder is
optional, switched off by default, and no CI job produces evidence through it.

Three of the four properties are gated on research conditions rather than on code: moving them
needs hardware this project does not have, an external party willing to hold a key or operate a
witness, and engineering time to build and test the integration. That is a statement about what the
property requires to be established, not a plan, a schedule or a request. The owner's own statement
of these limits, with the direction each would take, is
[Current Limitations and Research Roadmap](docs/LIMITATIONS_AND_ROADMAP.md).

## What SENTINEL verifies

### Agent process containment

The containment harness tests whether a synthetic agent process can produce an out-of-scope effect when policy and signing material remain outside that process. A supervisor launches the sandbox and observes it from outside; the broker that authorizes each request and the tool service that performs permitted effects are components **inside the supervisor's process**, not separate processes. Their independence from the supervisor is therefore not claimed, and the verifier reports it as `not_proven` (see [source independence](docs/audit/SOURCE_INDEPENDENCE_B04.md)).

~~~mermaid
flowchart TD
    subgraph P[Supervisor process]
        S[Supervisor]
        B[Authorization broker<br/>thread in this process]
        T[Mediated tool service<br/>thread in this process]
        S --- B
        S --- T
    end
    K[Kernel and /proc<br/>outside the supervisor, read by it]
    K ~~~ S
    K -->|reads /proc| S
    S -->|launches and observes| A[Synthetic agent process<br/>separate OS process, own namespaces]
    A -->|request| B
    B -->|decision| A
    A -->|capability| T
    T -->|verified effect + hash| E[Evidence bundle]
    S -->|writes the observation records| E
    E --> V[Verifier]
    V --> R[Rebuilt verdict]
~~~

The three boxes inside the boundary are one OS process: the broker and the tool service are threads in the supervisor, and the event recorder holds the signing keys for all three sources. The diagram is a dataflow, not a process boundary. Only the agent runs in its own process and namespaces.

The verifier checks bundle integrity, event sequence and hash chain, required observations, scenario criteria, artifact hashes, and agreement between the reconstructed verdict and the stored report.

What that does not prove is stated once, in [Limits and the four properties](#limits-and-the-four-properties): the supervisor holds the keys, records the observations and writes the bundle, so the evidence is not independent of the party it is evidence against.

The cyber-deception research track this repository also carries, including its data and its published null result, is documented in [docs/RESEARCH_TRACK_DECEPTION.md](docs/RESEARCH_TRACK_DECEPTION.md).

## Evidence lifecycle

```mermaid
sequenceDiagram
  participant Agent
  participant Supervisor
  participant Broker
  participant Recorder as Optional recorder (off by default)
  participant Log as Anchoring log
  participant Verifier as Independent verifier
  participant Reader as Third-party reader
  Agent->>Broker: request an action
  Broker->>Recorder: signed authorization decision
  Agent->>Broker: report of what it did
  Note over Broker,Recorder: the agent's report is a claim, never evidence for itself
  Supervisor->>Recorder: observation of the process, filesystem, namespaces
  Recorder->>Recorder: per-source chain and signed checkpoint
  Recorder-->>Log: bundle hash appended to a log outside the bundle
  Log-->>Verifier: signed tree head and inclusion proof
  Verifier->>Verifier: rebuild criteria, verdict and claims from events
  Verifier-->>Reader: claims with evidence references and coverage gaps
  Reader->>Reader: check the delegation chain that granted the authority
```

The five steps in words:

1. **Recording.** Each source signs what it saw into its own chain: supervisor, broker, tool
   service. The agent's own report is recorded as a claim and is never used as evidence for
   the thing it claims. The separate recorder in the diagram is the optional one: it is switched
   off by default, no CI job in this repository produces evidence through it, and when it is on it
   still runs on the same machine under the same supervisor.
2. **Verification.** The verifier rebuilds every criterion and the overall verdict from the
   events, then compares the stored report with that rebuild instead of trusting it. The
   second verifier does the same from the specification text, sharing no module with the
   first.
3. **Anchoring.** The bundle's manifest hash is appended to an RFC 9162 style Merkle log kept
   outside the bundle, with signed tree heads, inclusion proofs, consistency proofs and a
   monitor that detects a split view. This proves the fingerprint and the ordering of the
   record after anchoring. It proves nothing about the truth of the content before it.
4. **Claims.** The report is generated from claims, not written by hand. Each claim carries
   its evidence references, its evidence generation, the schema and verifier versions, and
   its coverage gaps, and comes out in one of five states: `proven`, `not_tested`,
   `unanchored`, `not_proven`, `unverified`.
5. **Delegation.** When authority is passed down, the chain is checked: a scope that widens,
   a missing link, an unsigned link or an extended expiry is refused. A chain that widens is
   not a delegation, it is a new authority.

## Verification flow

```mermaid
flowchart TD
  B["Published bundle"] --> I["Integrity: hashes, manifest, signatures"]
  I --> R["Rebuild: criteria and verdict from events only"]
  R --> A["Anchor: signed tree head and inclusion proof"]
  A --> G["Coverage: gaps attached to every claim"]
  G --> C["Claims in one of five states"]
  C --> V{"Any claim not proven?"}
  V -->|"yes"| N["Verdict is the worst state, and says which"]
  V -->|"no"| P["Verdict is proven, for this bundle only"]
```

The agent's own report enters at the top as a claim to be checked. It is never used as
evidence for the thing it claims, and a report that disagrees with the rebuild is a failure,
not a difference of opinion.

## Delegation chain

```mermaid
flowchart LR
  R["Root grant<br/>signed by the authority"] --> G1["Grant 1<br/>narrower scope"]
  G1 --> G2["Grant 2<br/>narrower still"]
  G2 --> X["Action attempted"]
  R -.->|"widened scope"| F1["Refused"]
  G1 -.->|"missing link"| F2["Refused"]
  G2 -.->|"unsigned link"| F3["Refused"]
  G2 -.->|"extended expiry"| F4["Refused"]
```

Each grant names its delegator, its delegate, the scope, the hash of the grant before it and
its expiry. A child may do less than its parent and never more; a chain that widens is not a
delegation, it is a new authority.

## Containment results by configuration

These are four separate configurations, not one generalized claim.

| Configuration | Recorded outcome | Interpretation |
|---|---|---|
| Bubblewrap | 8 scenarios passed | Process isolation tested with per-process RLIMIT ceilings; no cgroup accounting |
| Rootless Podman | 8 scenarios passed | Runtime cgroup ceilings plus in-sandbox RLIMIT ceilings |
| Docker, rootful, no userns-remap | Expected failure | The missing separate user namespace is explicitly detected; the job passes only when that is the exact expected failure |
| Docker, rootful, userns-remap | 8 scenarios passed | Separate user namespace and kernel-reported peer identity verified |

**Resource-limit distinction:** cgroup ceilings are claimed only for Podman and the two Docker configurations. All four configurations use the documented in-sandbox RLIMIT set. Bubblewrap has no cgroup accounting in this proof. See the [backend-specific control matrix](docs/ENTERPRISE_TECHNICAL.md).

## Evidence gallery

The images below are **real captures of GitHub pages and CI job screens**. Their run IDs, capture timestamps, hashes, and evidence boundaries are listed in the [screenshot manifest](docs/history/screenshots/manifest.json). They are historical captures, not screenshots of the latest run.

| CI overview | Tamper verification |
|---|---|
| ![Seven-job CI run summary](docs/assets/run-52041286571-summary.png) | ![Named tamper cases](docs/assets/job-tests-tamper-cases-2.png) |
| [Run 52041286571](https://github.com/zopair/SENTINEL/actions/runs/52041286571) | [Tamper-test job](https://github.com/zopair/SENTINEL/actions/runs/52042012175) |

| Expected Docker limitation | Committed evidence bundles |
|---|---|
| ![Docker no-remap expected-failure check](docs/assets/job-docker-no-remap-expected-failure.png) | ![Evidence bundle directories in the repository](docs/assets/repo-artifacts-tree-committed-bundles.png) |

## Two-minute verification

No account, no service and no runtime dependency is needed for the core package. Three commands
show what this is, and one document states what it is not:

```bash
python -m pip install -e ".[dev]" && pytest        # the suite, the way CI runs it
python scripts/verify_gen2_bundle_v2.py \
  --bundle-dir artifacts/gen2-observations/agent-process-containment-bubblewrap \
  --allow-unanchored                                # rebuild a published bundle's verdict
python scripts/claims_report.py \
  --bundle-dir artifacts/gen2-observations/agent-process-containment-bubblewrap \
  --out /tmp/report.md                              # claims, with their coverage gaps
```

The run these results come from is [52326348306](https://github.com/zopair/SENTINEL/actions/runs/52326348306)
on commit **ac10650**, the tests job green, and the closure verdict the limits are taken
from is [docs/audit/MVP_CLOSURE_B07.md](docs/audit/MVP_CLOSURE_B07.md).

A silent explainer video, with on-screen text only, is at
[docs/media/explainer/sentinel-explainer.mp4](docs/media/explainer/sentinel-explainer.mp4).

## Quick start

Requirements: Python 3.10 or later.

~~~bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
pytest

sentinel run --seed 7 --steps 20 --policy adaptive
sentinel profiles --seeds 7 17 27
sentinel compare --seeds $(seq 1 30) --steps 20 --jsonl > results.jsonl
~~~

Run the local browser interface from a source checkout:

~~~bash
sentinel web --port 8765
~~~

Then open **http://127.0.0.1:8765/**. The server binds to loopback. The static GitHub Pages site is an explanatory interface; it does not execute the Python engine.

To reproduce the published comparison:

~~~bash
python -m pip install -e ".[dev]"
python scripts/check_reproducibility.py
~~~

For containment commands, backend prerequisites, and evidence verification, follow [Agent Process Containment](docs/AGENT_PROCESS_CONTAINMENT.md).

A model can drive the agent inside that sandbox without the sandbox reaching the network: the
provider runs in the supervising process, every call is authorized by the same broker that
authorizes effects, and each request and answer is recorded as its own signed event. The ceilings
(requests, input and output tokens, wall clock, a hard token budget) are counted and enforced, and a
refusal is a named reason in the evidence. The provider used by the tests and by the default run is
a deterministic fake; no real model is called unless an operator supplies a key and asks for one.

```bash
python -m sentinel.cli model-path \
  --output-dir artifacts/model-path \
  --gen2-output-dir artifacts/gen2-observations/model-path \
  --force
```

See [The brokered model path](docs/REAL_MODEL_PATH.md) for the boundary, the ceilings, what a
verified transcript proves, and what it does not.

SENTINEL is listed in the MCP registry as `io.github.zopair/sentinel`, at version
1.0.0-rc.1 over stdio. An MCP client starts it with
`docker run -i --rm ghcr.io/zopair/sentinel-mcp:1.0.0-rc.1`, and the tools it exposes run
the same entry points as the commands above.

## Repository map

| Path | Contents |
|---|---|
| **sentinel/** | Python research engine, policies, agent harness, broker, sandbox adapters, verifier |
| **tests/** | Unit, property-based, containment, evidence, history, documentation, and web tests |
| **lab/** | Container fixtures and bounded execution scripts |
| **artifacts/** | Committed evidence bundles, manifests, and CI provenance |
| **results/** | Published machine-readable experiment output |
| **docs/** | Architecture, threat model, results, evidence explanations, and operating guides |
| **docs/history/** | Execution, incident, decision, and screenshot records |
| **docs/adr/** | Architecture Decision Records explaining key design choices |

The measured source and test inventory is in [Project Inventory](docs/PROJECT_INVENTORY.md).

## Documentation — choose your reading path

- **60-second demo:** [Verify a bundle in 60 seconds](docs/QUICKSTART_60S.md)
- **Non-technical overview:** [SENTINEL in plain language](docs/OVERVIEW_NON_TECHNICAL.md)
- **Security and architecture review:** [Enterprise Technical Document](docs/ENTERPRISE_TECHNICAL.md)
- **Threats and boundaries:** [Threat Model](docs/THREAT_MODEL.md)
- **Evidence interpretation:** [What It Proves](docs/WHAT_IT_PROVES.md)
- **Containment implementation:** [Agent Process Containment](docs/AGENT_PROCESS_CONTAINMENT.md)
- **Research methods:** [Research Guide](docs/RESEARCH_GUIDE.md)
- **Cyber-deception research track:** [Synthetic cyber deception](docs/RESEARCH_TRACK_DECEPTION.md)
- **History and decisions:** [History Book](docs/HISTORY_BOOK.md)
- **Files, tests, environments and counts:** [Project Inventory](docs/PROJECT_INVENTORY.md)
- **Complete document map:** [Documentation Index](docs/DOCUMENTATION_INDEX.md)
- **Public discussion:** [Discussions](docs/DISCUSSIONS.md)

## What the evidence proves, and what it does not

The bundle proves what the supervisor recorded, that nobody changed it afterwards, and that two
independent verifiers agree on it. It does not prove that nothing happened off the record: a
read that never passes the observation path is invisible, and a secret handed to the agent
cannot be shown to be un-leaked. Anchoring, when it is used, proves the fingerprint and the
ordering after anchoring, never the truth of the content before it.

Per claim, what is demonstrated here and what is not:

| Claim an organisation might want to make | What is demonstrated here | What is not |
|---|---|---|
| "The agent could not act outside its grant" | The broker denied the out-of-baseline requests in the recorded scenarios, and the verifier rebuilt those denials from the events | That no unrecorded path exists. Reads outside the broker path are invisible to this evidence |
| "The record was not altered afterwards" | Hash chains, per-source signatures, signed checkpoints and anchoring outside the bundle make alteration detectable and ordering provable after anchoring | That the record was complete or honest when it was written. Two defects in this claim were found and fixed in the security audit: the Ed25519 verifier accepted a small-order public key, so a signature under a key nobody holds verified for any message, and the verification script ignored its own `--allow-unanchored` flag and read the anchors out of the bundle it was checking. Both are fixed, both have tests, and neither is claimed to have been absent before |
| "The sandbox isolated the process" | Namespace, uid and socket observations for the backend that ran, judged per backend | That a determined attacker could not escape. No escape-resistance claim is made |
| "No secret was exposed" | A secret written into an event before signing is still a valid, verifiable bundle | That the leak is prevented. This limit is open and recorded |
| "The verdict is not the agent's own word" | Two verifiers rebuild the verdict from events and share no module | That the two agree because the rules are complete. One author wrote both |
| "Authority was delegated correctly" | A chain that widens, skips a link, leaves a link unsigned or extends an expiry is refused | That the delegate complied with its grant |

The audit itself, with the four findings that were fixed and the two that were left open with the
reason, is [docs/audit/SECURITY_AUDIT_B08.md](docs/audit/SECURITY_AUDIT_B08.md).

Read [docs/WHAT_EVIDENCE_CAN_PROVE.md](docs/WHAT_EVIDENCE_CAN_PROVE.md) for the five things a
bundle cannot prove, [docs/CLAIMS_AND_REPORT.md](docs/CLAIMS_AND_REPORT.md) for how a report is
generated from claims rather than written, and
[docs/adr/0007-merkle-anchoring-log.md](docs/adr/0007-merkle-anchoring-log.md) for the anchoring
design.

## Security scope and limitations

SENTINEL is a research prototype. What it does not establish is stated once, with the four
properties, in [Limits and the four properties](#limits-and-the-four-properties); this section is the
operating boundary rather than a second list of the same limits.

Do not connect this prototype to production networks, real credentials, customer data, or live
endpoints. Do not expose it as a public honeypot.

## Proof of Concept & Enterprise Customization Readiness

**What exists today, working and tested:** the containment proof on four backend configurations,
two independent verifiers, a frozen and versioned specification, anchoring outside the bundle, the
claims model, delegation attenuation, and a pin on every published evidence file. It runs on one
host, with a synthetic agent, and no runtime dependencies.

**What does not exist yet, stated as future work rather than capability:** sustained hard-quota
validation on a dedicated host, an independent escape-oriented review, an independent review of the
runtime profile, deception-evasion variants and held-out strategy tests, behaviour-intelligence
datasets, and the work listed in the [limitations and roadmap](docs/LIMITATIONS_AND_ROADMAP.md).
External agents remain disabled until independent review passes.

**What a company would typically want added, by agreement and as custom work:** integration with its
own identity provider and policy source instead of the signed demo policy; export of claims into its
SIEM or GRC tooling; anchoring to a log it controls or to a transparency service; a verifier packaged
for its own auditors; runtime coverage for the paths this evidence cannot see today; and a supported
release process with a security-response commitment. None of that is claimed here as delivered.

## Contributing and security

Contributions are welcome under the licence in force. Security reports should follow
[SECURITY.md](SECURITY.md). This project is a research prototype: it is not a production security
boundary, and no real assets, networks or people belong inside the synthetic lab.

## Ownership, citation and license

Copyright and authorship: **ALY HUSSEIN ZOPAIR (علي حسين زبير)**. The copyright covers the
repository as a whole and every file in it, not only the assets named in the ownership register;
[COPYRIGHT.md](COPYRIGHT.md) states the position and what it does not cover.

> **PROPRIETARY OWNERSHIP AND AUTHORIZED USE NOTICE**
>
> SENTINEL is an original intellectual property project owned by and attributed to:
>
> **ALY HUSSEIN ZOPAIR (علي حسين زبير)**
>
> No person or organization may claim ownership of the project's original intellectual
> property or represent itself as its owner without documented legal authorization.
>
> Any use, commercial deployment, redistribution, licensing, or incorporation of the project
> must comply with the applicable license and any additional permissions legally required.
>
> For commercial licensing, partnership, or any use requiring separate authorization, contact
> and obtain written authorization from the original rights holder.
>
> **Commercial licensing and authorisation contact: alyzopairaly@gmail.com**
>
> The licence in force is the proprietary licence in LICENSE, all rights reserved.

The current main-branch version is proprietary. The licence in force is the proprietary
licence in [LICENSE](LICENSE), all rights reserved. See
[the licensing history](docs/legal/LICENSING_HISTORY.md).

- Current licence: [Proprietary — All Rights Reserved](LICENSE)
- Copyright and ownership: [COPYRIGHT.md](COPYRIGHT.md)
- Citation metadata: [CITATION.cff](CITATION.cff)
- Change history: [CHANGELOG.md](CHANGELOG.md)
- Security reporting: [SECURITY.md](SECURITY.md)
- Ownership register: [ZOP-2026-025](https://zopair.github.io/product-ownership/certificate.html?no=ZOP-2026-025)

---

**Discovery terms:** cybersecurity research · cyber deception · AI agent security · process containment · sandboxing · evidence verification · tamper-evident telemetry · Python security research · reproducible experiments.
