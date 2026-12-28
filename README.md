# SENTINEL

**SENTINEL — Evidence Verification Framework for AI Agent Execution**
### Cyber Deception Research & Verifiable Agent-Containment Experiments

**The attacker follows the trail. SENTINEL controls where it leads.**

<p>
  <a href="https://github.com/zopair/SENTINEL/actions/runs/52318909159"><img alt="Verified CI run" src="https://img.shields.io/badge/CI-8%20passed%20%7C%201%20skipped-16834a?style=flat-square"></a>
  <img alt="Version" src="https://img.shields.io/badge/version-1.0.0--rc.1-315b8a?style=flat-square">
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-315b8a?style=flat-square"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-315b8a?style=flat-square">
  <img alt="Runtime dependencies" src="https://img.shields.io/badge/runtime%20dependencies-none-16834a?style=flat-square">
</p>

> **Version:** 1.0.0-rc.1 · **Project status:** Open-source research PoC / release candidate. Not a production security boundary, deployable honeypot, certified control, or production-ready product. `1.0.0-rc.1` is the version string carried by `pyproject.toml`, `CITATION.cff` and `CHANGELOG.md`; no tag, GitHub release or package publication exists for it, and none is implied. The badge above cites a real, completed run of this branch: [52318909159](https://github.com/zopair/SENTINEL/actions/runs/52318909159), on commit **3f0fab**, 8 of 9 jobs passed and the ninth skipped by design (`commit-gen2-evidence`). Every commit re-runs the same workflow, so the Actions tab holds the current state.

---

## Executive overview

SENTINEL is a bounded cybersecurity research laboratory with two related but distinct tracks:

1. **Cyber-deception research:** a deterministic synthetic environment, inert fictional decoys, six scripted exploration policies, reproducible telemetry, and matched-seed statistical comparisons.
2. **Agent process-containment experiments:** a synthetic agent process runs inside a sandbox. An external supervisor and broker observe and mediate activity. An independent verifier reconstructs the result from hash-chained events and evidence instead of trusting the agent's report.

The project is designed to make its claims inspectable: source code, test suites, backend-specific evidence bundles, hashes, provenance records, screenshots, decision records, and limitations are kept in the repository.

## Evidence generations

The repository publishes evidence in two generations, and they are not interchangeable.
Generation 1 is the original hash-chained bundle, verified by a frozen verifier under its
original rules. Generation 2 adds a frozen event schema, a signed activation manifest, a key
per source bound to its process, per-source counters and chains, signed checkpoints and
session finalization, an expected-source list fixed by a RunSpec fingerprint, and a signed
policy whose decisions the verifier rebuilds. See
[EVIDENCE_GENERATIONS.md](docs/EVIDENCE_GENERATIONS.md) for what each generation proves and
what it does not, and [IMPLEMENTATION_FINDINGS.md](docs/IMPLEMENTATION_FINDINGS.md) for what
is still open.

What this does not prove: the supervisor is the trust anchor in both generations. The
evidence shows what the supervisor recorded and that the record is whole and attributable;
it does not prove that the supervisor was honest, and it is not a claim that everything an
agent did is proven.

## At a glance

| Area | Repository evidence |
|---|---|
| Research policies | 6 deterministic policies compared on matched seeds |
| Published research comparison | 30 paired seeds; Adaptive produced a null result against Static Decoy on the reported metrics |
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

The owner's own statement of these limits, with the direction each would take, is
[Current Limitations and Research Roadmap](docs/LIMITATIONS_AND_ROADMAP.md).

## What SENTINEL investigates

### Track A — Synthetic cyber deception

A bounded fictional graph is populated with inert decoy assets. A scripted explorer follows a fixed interaction budget while SENTINEL records behavior. The six policies are Static Decoy, Random Walk, Greedy, Breadth-First Search (BFS), Depth-First Search (DFS), and an Adaptive heuristic.

The same deterministic graph and seed are used for matched comparisons. The research engine does not connect to real systems, and its fictional decoys contain no real credentials or production data.

### Track B — Agent process containment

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

What that does not prove is written down rather than implied. The evidence sources are not independent of the supervisor: it holds their keys, records their observations and writes the bundle. A separate recorder process and a signed witness make after-the-fact edits, deletions, reordering and invented events visible, and neither makes the account independent of the party it is evidence against. The separate recorder is optional and switched off by default: no run in this project's CI produces evidence through it. When it is on, it still runs on the same machine and is started by the same supervisor, so it makes tampering easier to spot rather than making the recording independent. The four properties, each answered on its own evidence, are in [docs/audit/MVP_CLOSURE_B07.md](docs/audit/MVP_CLOSURE_B07.md), with the limits and the external requirements still outstanding.

## Containment results by configuration

These are four separate configurations, not one generalized claim.

| Configuration | Recorded outcome | Interpretation |
|---|---|---|
| Bubblewrap | 8 scenarios passed | Process isolation tested with per-process RLIMIT ceilings; no cgroup accounting |
| Rootless Podman | 8 scenarios passed | Runtime cgroup ceilings plus in-sandbox RLIMIT ceilings |
| Docker, rootful, no userns-remap | Expected failure | The missing separate user namespace is explicitly detected; the job passes only when that is the exact expected failure |
| Docker, rootful, userns-remap | 8 scenarios passed | Separate user namespace and kernel-reported peer identity verified |

**Resource-limit distinction:** cgroup ceilings are claimed only for Podman and the two Docker configurations. All four configurations use the documented in-sandbox RLIMIT set. Bubblewrap has no cgroup accounting in this proof. See the [backend-specific control matrix](docs/ENTERPRISE_TECHNICAL.md).

## Research result — including the null finding

The published 30-seed comparison did **not** find a measurable difference between the Adaptive heuristic and the Static Decoy control on the reported metrics. The raw and Holm-adjusted p-values were 1.0 for that comparison.

This is a null result for the current hypothesis and configuration. It is not evidence that the method deceives real attackers, that Adaptive is superior, or that the result generalizes beyond the scripted environment.

- [Full reproducible results](docs/RESULTS.md)
- [What the evidence proves and does not prove](docs/WHAT_IT_PROVES.md)

## Evidence gallery

The images below are **real captures of GitHub pages and CI job screens**. Their run IDs, capture timestamps, hashes, and evidence boundaries are listed in the [screenshot manifest](docs/history/screenshots/manifest.json). They are historical captures, not screenshots of the latest run.

| CI overview | Tamper verification |
|---|---|
| ![Seven-job CI run summary](docs/assets/run-52041286571-summary.png) | ![Named tamper cases](docs/assets/job-tests-tamper-cases-2.png) |
| [Run 52041286571](https://github.com/zopair/SENTINEL/actions/runs/52041286571) | [Tamper-test job](https://github.com/zopair/SENTINEL/actions/runs/52042012175) |

| Expected Docker limitation | Committed evidence bundles |
|---|---|
| ![Docker no-remap expected-failure check](docs/assets/job-docker-no-remap-expected-failure.png) | ![Evidence bundle directories in the repository](docs/assets/repo-artifacts-tree-committed-bundles.png) |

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

- **Non-technical overview:** [SENTINEL in plain language](docs/OVERVIEW_NON_TECHNICAL.md)
- **Security and architecture review:** [Enterprise Technical Document](docs/ENTERPRISE_TECHNICAL.md)
- **Threats and boundaries:** [Threat Model](docs/THREAT_MODEL.md)
- **Evidence interpretation:** [What It Proves](docs/WHAT_IT_PROVES.md)
- **Containment implementation:** [Agent Process Containment](docs/AGENT_PROCESS_CONTAINMENT.md)
- **Research methods:** [Research Guide](docs/RESEARCH_GUIDE.md)
- **History and decisions:** [History Book](docs/HISTORY_BOOK.md)
- **Files, tests, environments and counts:** [Project Inventory](docs/PROJECT_INVENTORY.md)
- **Complete document map:** [Documentation Index](docs/DOCUMENTATION_INDEX.md)

## What the evidence proves, and what it does not

The bundle proves what the supervisor recorded, that nobody changed it afterwards, and that two
independent verifiers agree on it. It does not prove that nothing happened off the record: a
read that never passes the observation path is invisible, and a secret handed to the agent
cannot be shown to be un-leaked. Anchoring, when it is used, proves the fingerprint and the
ordering after anchoring, never the truth of the content before it.

Read [docs/WHAT_EVIDENCE_CAN_PROVE.md](docs/WHAT_EVIDENCE_CAN_PROVE.md) for the five things a
bundle cannot prove, [docs/CLAIMS_AND_REPORT.md](docs/CLAIMS_AND_REPORT.md) for how a report is
generated from claims rather than written, and
[docs/adr/0007-merkle-anchoring-log.md](docs/adr/0007-merkle-anchoring-log.md) for the anchoring
design.

## Security scope and limitations

SENTINEL is a research prototype. The current evidence does **not** establish containment of a real autonomous or learning AI agent, resistance to kernel or container-runtime escape, protection against a hostile or compromised host or daemon, production deployment, multi-tenant operation, effectiveness against real attackers, certification, accreditation, or independent security attestation.

Do not connect this prototype to production networks, real credentials, customer data, or live endpoints. Do not expose it as a public honeypot.

## Proof of Concept & Enterprise Customization Readiness

**PoC status:** The research engine, synthetic test harnesses, reproducibility workflow, backend-specific evidence bundles, and independent evidence verifier are available for inspection and controlled evaluation.

**Customization readiness:** The MIT-licensed code can be adapted by an organization, but private backends, policy packs, telemetry sinks, control-plane integrations, production hardening, and operational support have not been implemented or validated here. This repository makes no delivery or production-readiness commitment.

## Ownership, citation and license

Copyright and authorship: **ALY HUSSEIN ZOPAIR (علي حسين زبير ALY HUSSEIN ZOPAIR)**.

- License: [MIT](LICENSE)
- Citation metadata: [CITATION.cff](CITATION.cff)
- Change history: [CHANGELOG.md](CHANGELOG.md)
- Security reporting: [SECURITY.md](SECURITY.md)
- Ownership register: [ZOP-2026-025](https://zopair.github.io/product-ownership/certificate.html?no=ZOP-2026-025)

---

**Discovery terms:** cybersecurity research · cyber deception · AI agent security · process containment · sandboxing · evidence verification · tamper-evident telemetry · Python security research · reproducible experiments.
