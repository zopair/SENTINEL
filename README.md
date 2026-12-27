# SENTINEL

**Evidence verification for AI agent execution, and a bounded cyber-deception research lab**

[![CI: 7 passed, 1 skipped](docs/assets/badges/ci.svg)](https://github.com/zopair/SENTINEL/actions/workflows/tests.yml?query=branch%3Adocs%2Fenterprise-presentation)
![Version 1.0.0-rc.1](docs/assets/badges/version.svg)
[![License: MIT](docs/assets/badges/license.svg)](LICENSE)
![Python 3.10 or newer](docs/assets/badges/python.svg)
![No runtime dependencies](docs/assets/badges/dependencies.svg)
[![390 tests passing](docs/assets/badges/tests.svg)](docs/EVIDENCE_V2_REPORT.md)
[![13 evidence bundles pinned](docs/assets/badges/evidence.svg)](specs/reference_bundles.json)

Each badge states a value and links to where it is proven. The badges are small SVG files in
this repository rather than images served by a third party, so the landing page renders the
same way for everyone, including an air-gapped review machine.

> **Version:** 1.0.0-rc.1 · **Status:** open-source research proof of concept and release
> candidate. Not a production security boundary, not a certified control, not a deployable
> honeypot. **Author and copyright holder:** ALY HUSSEIN ZOPAIR (علي حسين زبير).
>
> Two commits matter, and they are not the same commit. The **evidence this page describes**
> was verified by CI run
> [52141359335](https://github.com/zopair/SENTINEL/actions/runs/52141359335) on commit
> `038e2a83`, eight of eight jobs. **This page itself** was verified by CI run
> [52144086564](https://github.com/zopair/SENTINEL/actions/runs/52144086564) on commit
> `3be95dd`, seven of the seven jobs that ran, with the evidence-committing job skipped by its
> own condition on a documentation branch. The CI badge above states what that run did, seven
> passed and one skipped, and links to this branch's runs rather than to a single one.

---

## Proprietary ownership and authorized use notice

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

The repository is licensed under MIT, and every right that licence has already granted
remains in force. The full declaration, the ownership statement and the asset register are in
[docs/legal/OWNER_INTELLECTUAL_PROPERTY_DECLARATION.md](docs/legal/OWNER_INTELLECTUAL_PROPERTY_DECLARATION.md)
and [docs/legal/OWNER_ASSET_REGISTER.csv](docs/legal/OWNER_ASSET_REGISTER.csv).

## In one screen

**What it is.** A working proof of concept that makes an AI agent's actions checkable by
someone who does not trust the operator: a synthetic agent runs inside a real sandbox,
independent sources sign what they saw, and two verifiers that share no module rebuild the
verdict from the events instead of trusting the agent's report.

**What it proves.** That the recorded decisions and effects are whole, attributable and
unmodified; that the record was anchored in order at a point in time; that each claim states
its own coverage gaps; and that a delegated authority could only have narrowed.

**What it does not prove.** That the supervisor was honest, that every action was observed,
that a secret was never written into an event, or that the sandbox cannot be escaped. The
limits are enumerated below, and they are the part a serious reviewer should read first.

## At a glance

| Measure | Value | Where it comes from |
|---|---|---|
| Test suite, in CI's shape | **390 passed, 0 failed** | CI run [52141359335](https://github.com/zopair/SENTINEL/actions/runs/52141359335) and a clean clone |
| CI jobs on the verified commit | **8 of 8 success** | Same run, commit `038e2a83` |
| Independent verifiers, sharing no module | **2** | `sentinel/containment/`, `verifier_v2/` |
| Containment scenarios, per backend configuration | **8** | `artifacts/gen2/`, `artifacts/gen2-observations/` |
| Backend configurations, each a separate claim | **4** | bubblewrap, rootless Podman, Docker without and with userns-remap |
| Published evidence bundles, pinned byte for byte | **13 bundles, 79 files** | [specs/reference_bundles.json](specs/reference_bundles.json) |
| Reference bundle files unchanged since publication | **28 of 28** | Compared with commit `34eed02` |
| Named evidence-tampering cases rejected | **12** | `tests/test_evidence_tamper.py`, `tests/test_gen2_tamper.py` |
| Faults injected into the first verifier, caught by the second | **5 of 5** | [docs/PHASE_B_REPORT.md](docs/PHASE_B_REPORT.md) |
| Defects found and fixed while building phases A to F | **12** | [docs/EVIDENCE_V2_REPORT.md](docs/EVIDENCE_V2_REPORT.md) |
| Verdict states, closed vocabulary | **5** | [docs/CLAIMS_AND_REPORT.md](docs/CLAIMS_AND_REPORT.md) |
| Runtime dependencies | **0** | `pyproject.toml` |

## The problem

An AI agent that runs tools, reads data and writes files leaves a story behind. The
difficult question is not whether it produced a log. It is whether anyone who was not in the
room can tell, from that log, what the agent was permitted to do, what it actually did, what
nobody observed, and whether the record has been altered since. Today the usual answer is a
report the agent wrote about itself, in a format the operator controls, on infrastructure the
operator controls.

SENTINEL attacks that problem in the small, where it can be tested: a synthetic agent runs
inside a real sandbox, independent sources record what they saw, and a verifier that never
trusts the agent's report rebuilds the verdict from the recorded events. Everything below is
built to make one property checkable by a third party who does not have to trust the
operator: **what the evidence proves, and exactly where that proof stops.**

## The practical value

| What an organisation gets | Where it lives |
|---|---|
| A verifier that rebuilds a verdict from events instead of trusting the report | `sentinel/containment/verifier.py`, `verifier_v2/` |
| A second, independent verifier written from the specification text, so the two can disagree | `verifier_v2/`, [specs/EVIDENCE_SPEC_v1.3.md](specs/EVIDENCE_SPEC_v1.3.md) |
| Evidence that is pinned byte for byte, so a published record cannot quietly change | [specs/reference_bundles.json](specs/reference_bundles.json) |
| Anchoring outside the evidence bundle, so ordering is provable after the fact | `verifier_v2/anchor.py`, [ADR 0007](docs/adr/0007-merkle-anchoring-log.md) |
| Claims with an explicit coverage gap, so silence is never read as absence of activity | [docs/CLAIMS_AND_REPORT.md](docs/CLAIMS_AND_REPORT.md) |
| Delegation chains that can only narrow, so an agent cannot hand itself more authority | [docs/DELEGATION.md](docs/DELEGATION.md) |
| A written statement of the trust boundary, in the same repository as the code | [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), [docs/EVIDENCE_LIMITATIONS.md](docs/EVIDENCE_LIMITATIONS.md) |

The value is not a claim that agents are safe. It is that the claim an organisation makes
about an agent run becomes inspectable, bounded and falsifiable, which is what a review, an
audit or a customer questionnaire actually needs.

## Architecture overview

```mermaid
flowchart LR
  A1["Synthetic agent process"]
  S["Supervisor<br/>sandbox, scenarios, probes"]
  B["Broker<br/>authorization decisions"]
  T["Tool service<br/>mediated effects"]
  P["Policy<br/>signed document"]
  E1["Generation 1 evidence<br/>hash-chained events"]
  E2["Generation 2 evidence<br/>signed per-source events"]
  L["Anchoring log<br/>outside the bundle"]
  V1["First verifier"]
  V2["Second verifier"]
  C["Claims and the<br/>three-level report"]
  D["Delegation chain<br/>attenuation proof"]
  A1 -->|"requests"| B
  B -->|"decisions"| E1
  B -->|"signed events"| E2
  T -->|"effects"| E1
  S -->|"observations"| E2
  P --> B
  E1 --> V1
  E1 --> V2
  E2 --> V2
  E2 --> L
  L --> V2
  V2 --> C
  V2 --> D
```

Two generations of evidence are published and they are not interchangeable. Generation 1 is
the original hash-chained bundle; generation 2 adds a frozen schema, a signed activation
manifest, a key per source bound to its process, per-source chains, signed checkpoints, and a
signed policy whose decisions the verifier rebuilds. A bundle is judged by the version its
own events declare. See [docs/EVIDENCE_GENERATIONS.md](docs/EVIDENCE_GENERATIONS.md).

## Evidence lifecycle

```mermaid
sequenceDiagram
  participant Agent
  participant Supervisor
  participant Broker
  participant Recorder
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
   the thing it claims.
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

## Quick start

Requires Python 3.10 or newer. No runtime dependencies.

```bash
git clone https://github.com/zopair/SENTINEL.git
cd SENTINEL
python -m venv .venv && . .venv/bin/activate
python -m pip install -e ".[dev]"

# 1. The whole suite, the same way CI runs it
python -m pytest

# 2. Verify a published generation-2 bundle and rebuild its verdict
python scripts/verify_gen2_bundle.py \
  --bundle-dir artifacts/gen2-observations/agent-process-containment-bubblewrap \
  --allow-unanchored

# 3. Generate the three-level report from that bundle's claims
python scripts/claims_report.py \
  --bundle-dir artifacts/gen2-observations/agent-process-containment-bubblewrap \
  --out /tmp/report.md

# 4. Anchor a bundle outside itself, then check the log for a split view
python scripts/anchor_log.py \
  --bundle-dir artifacts/gen2-observations/agent-process-containment-bubblewrap \
  --log /tmp/anchors/log.jsonl --log-id demo-log --timestamp 2026-12-27T16:00:00Z \
  --generate-key /tmp/anchors/key
python scripts/monitor_log.py --log /tmp/anchors/log.jsonl --head /tmp/anchors/head-1.json
```

Running the containment proof itself needs a sandbox backend: bubblewrap, rootless Podman, or
Docker. It writes evidence for the backend that actually ran and refuses to overwrite a
published bundle unless you ask for it:

```bash
# bubblewrap, on a Linux host with bwrap installed
python -m sentinel.cli agent-containment --backend bubblewrap \
  --output-dir /tmp/containment-run --run-id local-demo

# verify what that run produced
python -m sentinel.cli agent-containment-verify --evidence-dir /tmp/containment-run
```

Every scenario result names the backend it came from. One backend's result is never
generalised onto another.

## Test results and proven evidence

Verified at commit `038e2a83` by CI run
[52141359335](https://github.com/zopair/SENTINEL/actions/runs/52141359335): eight of eight
jobs success, including the `tests` job and the job that commits evidence.

| Result | Number | Where it is proven |
|---|---|---|
| Test suite, in CI's shape (fresh venv, `pip install -e .`, plain `pytest`) | 390 passed, 0 failed | [docs/EVIDENCE_V2_REPORT.md](docs/EVIDENCE_V2_REPORT.md) |
| Containment scenarios per backend configuration | 8 | `artifacts/gen2/`, `artifacts/gen2-observations/` |
| Backend configurations, each a separate claim | 4: bubblewrap, rootless Podman, Docker without userns-remap, Docker with userns-remap | [docs/AGENT_PROCESS_CONTAINMENT.md](docs/AGENT_PROCESS_CONTAINMENT.md) |
| Named evidence-tampering cases the verifier rejects | 12 | `tests/test_evidence_tamper.py`, `tests/test_gen2_tamper.py` |
| Faults injected into the first verifier that the second catches | 5 of 5 | [docs/PHASE_B_REPORT.md](docs/PHASE_B_REPORT.md) |
| Published evidence bundles pinned byte for byte | 13 bundles, 79 files | [specs/reference_bundles.json](specs/reference_bundles.json) |
| Reference bundles unchanged since they were published | 28 of 28 files identical to commit `34eed02` | [docs/EVIDENCE_V2_REPORT.md](docs/EVIDENCE_V2_REPORT.md) |
| Research comparison over matched seeds | 30 paired seeds; the adaptive policy produced a null result against the static decoy on the reported metrics | [docs/RESULTS.md](docs/RESULTS.md) |

The engineering record for phases A to F, including every defect found and how it was closed,
is in [docs/EVIDENCE_V2_REPORT.md](docs/EVIDENCE_V2_REPORT.md). The research record is in
[docs/RESULTS.md](docs/RESULTS.md) and [docs/VALIDATION_PROTOCOL.md](docs/VALIDATION_PROTOCOL.md).

## Security claims vs demonstrated results

| Claim an organisation might want to make | What is demonstrated here | What is not |
|---|---|---|
| "The agent could not act outside its grant" | The broker denied the out-of-baseline requests in the recorded scenarios, and the verifier rebuilt those denials from the events | That no unrecorded path exists. Reads outside the broker path are invisible to this evidence |
| "The record was not altered afterwards" | Hash chains, per-source signatures, signed checkpoints, and anchoring outside the bundle make alteration detectable and ordering provable after anchoring | That the record was complete or honest at the moment it was written |
| "The sandbox isolated the process" | Namespace, uid and socket observations for the backend that ran, judged per backend | That a determined attacker could not escape. No escape-resistance claim is made |
| "No secret was exposed" | A secret written into an event before signing is still a valid, verifiable bundle | That the leak is prevented. This limit is open and recorded |
| "The verdict is not the agent's own word" | Two independent verifiers rebuild the verdict from events and share no module | That the two agree because the rules are complete. One author wrote both |
| "Authority was delegated correctly" | A chain that widens, skips a link, leaves a link unsigned or extends an expiry is refused | That the delegate complied with its grant |

The full statement of what the evidence can and cannot prove is in
[docs/WHAT_EVIDENCE_CAN_PROVE.md](docs/WHAT_EVIDENCE_CAN_PROVE.md) and
[docs/EVIDENCE_LIMITATIONS.md](docs/EVIDENCE_LIMITATIONS.md). Nothing in this repository
claims absolute protection, and no document claims certification or accreditation.

## Known limitations and trust boundaries

1. **The supervisor is the trust anchor.** Registration binds a key to a process
   fingerprint, and the fingerprint check compares what the supervisor observed with what it
   registered. A compromised supervisor controls both sides of that comparison. This is the
   declared boundary, not a gap a later check closes.
2. **The secret-at-emission limit is open.** A source that writes a secret into an event
   before signing produces a valid bundle and the verifier accepts it. Signatures prove the
   log was not altered afterwards; nothing here prevents the leak at the moment of emission.
3. **Coverage gaps are recorded, not closed.** What the sensors do not observe, no proof
   recovers. A claim with a gap cannot come out `proven`.
4. **Anchoring proves fingerprint and ordering after anchoring**, never the truth of the
   content before it.
5. **Delegation proves authority, not compliance.** A valid chain says who may act, not that
   the act was right.
6. **Partial independence of the verifiers.** One author wrote both. Structural independence
   is real and tested; agreement between them is not proof of completeness.
7. **No distributed or multi-host ordering claim.** Each source chains its own events; the
   supervisor's receive order is the global order within one run.
8. **Development keys only.** No production root key exists in this repository, and none is
   requested.

The threat model, the controls and their per-backend differences are in
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and
[docs/ENTERPRISE_TECHNICAL.md](docs/ENTERPRISE_TECHNICAL.md).

## Proof of concept, and what enterprise customisation would add

**What exists today, working and tested:** the containment proof on four backend
configurations, two independent verifiers, a frozen and versioned specification, anchoring
outside the bundle, the claims model, delegation attenuation, and a pin on every published
evidence file. It runs on one host, with a synthetic agent, and no runtime dependencies.

**What does not exist yet, stated as future work rather than capability:** sustained
hard-quota validation on a dedicated host, an independent escape-oriented review, an
independent review of the runtime profile, deception-evasion variants and held-out strategy
tests, behaviour-intelligence datasets, and the trusted-access work in the roadmap. External
agents remain disabled until independent review passes. The roadmap tracks these at
[docs/ROADMAP.md](docs/ROADMAP.md).

**What a company would typically want added, by agreement and as custom work:** integration
with its own identity provider and policy source instead of the signed demo policy; export of
claims into its SIEM or GRC tooling; anchoring to a log it controls or to a transparency
service; a verifier packaged for its own auditors; runtime coverage for the paths this
evidence cannot see today; and a supported release process with a security-response
commitment. None of that is claimed here as delivered.

## Intellectual property and authorship

**Author and copyright holder:** ALY HUSSEIN ZOPAIR (علي حسين زبير).

The rights, the licence position and the commercial path are documented as review documents,
written to be handed to an IP and software-licensing lawyer rather than to be read as legal
advice:

| Document | What it covers |
|---|---|
| [COPYRIGHT.md](docs/legal/COPYRIGHT.md) | Who owns what: code, design, specifications, documents, tests, original evidence |
| [OWNER_INTELLECTUAL_PROPERTY_DECLARATION.md](docs/legal/OWNER_INTELLECTUAL_PROPERTY_DECLARATION.md) | The owner's declaration: the seventeen asset groups tied to real paths, the ownership statement, and the notice |
| [OWNER_ASSET_REGISTER.csv](docs/legal/OWNER_ASSET_REGISTER.csv) | The same seventeen assets as a register, with the first recorded commit for each |
| [OWNER_DECLARATION_FINGERPRINT.txt](docs/legal/OWNER_DECLARATION_FINGERPRINT.txt) | The declaration's SHA-256 and the OpenTimestamps proof that fixes the date it existed in this form |
| [LICENSING.md](docs/legal/LICENSING.md) | The licence comparison (MIT, AGPL-3.0-or-later with a commercial licence, closed commercial) and a recommendation for the owner's decision |
| [COMMERCIAL_LICENSE_DRAFT.md](docs/legal/COMMERCIAL_LICENSE_DRAFT.md) | A draft commercial licence framework, marked as a draft |
| [TRADEMARK_NOTICE.md](docs/legal/TRADEMARK_NOTICE.md) | The SENTINEL name and brand, kept separate from the code licence; no registration is claimed |
| [THIRD_PARTY_NOTICES.md](docs/legal/THIRD_PARTY_NOTICES.md) | The dependency and component audit |
| [LICENSING_HISTORY.md](docs/legal/LICENSING_HISTORY.md) | The record of licensing decisions and changes |

The repository is currently licensed under **MIT** ([LICENSE](LICENSE)). That is the licence
in force. A change of licence is a decision for the copyright holder, taken after the
comparison in [LICENSING.md](docs/legal/LICENSING.md) has been reviewed; nothing in this
branch changes it. No patent, trademark registration or other legal exclusivity is claimed.
The name is used as an unregistered mark, and no claim of registration is made anywhere.

## Repository map

| Start here | For |
|---|---|
| [docs/DOCUMENTATION_INDEX.md](docs/DOCUMENTATION_INDEX.md) | Every document, grouped by purpose: specifications, reports, decision records, legal, research |
| [docs/OVERVIEW_NON_TECHNICAL.md](docs/OVERVIEW_NON_TECHNICAL.md) | The project without the engineering detail |
| [docs/ENTERPRISE_TECHNICAL.md](docs/ENTERPRISE_TECHNICAL.md) | Controls, per-backend differences, and the review material |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | The layered architecture and trust boundaries |
| [docs/WHAT_IT_PROVES.md](docs/WHAT_IT_PROVES.md) | The short statement of what the evidence proves |
| [docs/EVIDENCE_V2_REPORT.md](docs/EVIDENCE_V2_REPORT.md) | Phases A to F in one record: defects, commits, CI runs, tests, limits |
| [docs/legal/OWNER_INTELLECTUAL_PROPERTY_DECLARATION.md](docs/legal/OWNER_INTELLECTUAL_PROPERTY_DECLARATION.md) | Who owns the project, asset by asset, with the evidence for each |
| [CHANGELOG.md](CHANGELOG.md) | What changed, and the readiness state |

## Contributing and security

Contributions are welcome under the licence in force. Security reports should follow
[SECURITY.md](SECURITY.md). This project is a research prototype: it is not a production
security boundary, and no real assets, networks or people belong inside the synthetic lab.
