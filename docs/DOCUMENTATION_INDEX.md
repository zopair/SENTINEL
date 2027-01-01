# Documentation index

Every document in this repository, what it is for, and who it is for. `tests/test_documentation.py`
fails if a document under `docs/` is missing from this table or if a relative link here does not
resolve.

## Start here

| Document | Audience | Purpose |
|---|---|---|
| [../README.md](../README.md) | everyone | What SENTINEL is, quick start, status and readiness statement |
| [QUICKSTART_60S.md](QUICKSTART_60S.md) | everyone | One 60-second workflow: the browser verifier, the same check on the command line, and the values to compare |
| [OVERVIEW_NON_TECHNICAL.md](OVERVIEW_NON_TECHNICAL.md) | non-specialist | The project in plain language, including what it cannot claim |
| [ENTERPRISE_TECHNICAL.md](ENTERPRISE_TECHNICAL.md) | reviewer, architect | Six-level technical document: summary, architecture, controls, backends, evidence, reproducibility |
| [WHAT_IT_PROVES.md](WHAT_IT_PROVES.md) | reviewer | What the evidence supports and what it does not |
| [LIMITATIONS_AND_ROADMAP.md](LIMITATIONS_AND_ROADMAP.md) | reviewer, partner | The owner's statement of the five current limits, the direction each would take, and that the roadmap commits to nothing |
| [PROJECT_TIMELINE.md](PROJECT_TIMELINE.md) | reviewer | Every phase with its commits, pull requests and CI runs |
| [HISTORY_BOOK.md](HISTORY_BOOK.md) | reviewer, partner, executive | Narrative history, incidents, decisions and evidence provenance |
| [PROJECT_INVENTORY.md](PROJECT_INVENTORY.md) | reviewer, engineer | Source lines, tests, environments, stages and evidence inventory |

## Containment and evidence

| Document | Audience | Purpose |
|---|---|---|
| [AGENT_PROCESS_CONTAINMENT.md](AGENT_PROCESS_CONTAINMENT.md) | security engineer | The eight scenarios, the backends, the verifier, the Docker finding, durable evidence |
| [REAL_MODEL_PATH.md](REAL_MODEL_PATH.md) | reviewer, security engineer | The brokered model path: the provider outside the sandbox, the enforced ceilings, the recorded transcript, how to run it, and what it does not prove |
| [REAL_LLM_VALIDATION_PLAN.md](REAL_LLM_VALIDATION_PLAN.md) | reviewer | The plan for a real-model experiment, what it would count as a result, and where the implemented path departs from it |
| [AGENT_DEVIATION_TEST.md](AGENT_DEVIATION_TEST.md) | security engineer | The phase-one deviation harness and its evidence |
| [MCP_SCOPE.md](MCP_SCOPE.md) | reviewer, registry reviewer | The MCP server's real scope: the transport, the nine tools and what each runs, what it can and cannot do, and how the image is tagged |
| [REAL_MODEL_RUNS.md](REAL_MODEL_RUNS.md) | reviewer, researcher | The six real-model runs of 30 December 2026: what ran, the negative result, the stub control, the two deviations, and every field that is NOT RECORDED |
| [INJECTION_EXECUTION_CHAIN.md](INJECTION_EXECUTION_CHAIN.md) | security engineer, reviewer | The injection-to-execution harness: the two carriers, the chain event by event, what proves each step, how the evidence maps onto an execute-violation finding, and its limits |
| [EVIDENCE_GENERATIONS.md](EVIDENCE_GENERATIONS.md) | reviewer, security engineer | The two evidence generations, which verifier reads which, and the rules that keep them apart |
| [PHASE_A_REPORT.md](PHASE_A_REPORT.md) | reviewer | Phase A: git state, architecture, what is provable, tests, the four bundles, CI, the adversarial review, limitations and the verdict |
| [PHASE_B_REPORT.md](PHASE_B_REPORT.md) | reviewer | Phase B: the frozen specification, the independent verifier, differential and mutation results, limitations and the verdict |
| [EVIDENCE_SCHEMA_2_2.md](EVIDENCE_SCHEMA_2_2.md) | engineer, reviewer | Schema 2.2: the read record typed as an authorisation, why the effect-typed record is retired, what "not observed" means, and what the verifier answers per version |
| [EVIDENCE_SCHEMA_2_4.md](EVIDENCE_SCHEMA_2_4.md) | engineer, reviewer | Schema 2.4: the two brokered model event types, the closed refusal vocabulary, the `model_transcript` rebuild rule, and what a verified transcript does and does not prove |
| [EVIDENCE_SCHEMA_SPEC.md](EVIDENCE_SCHEMA_SPEC.md) | engineer, reviewer | The frozen event schema: envelope, event types, validation and rejection rules, canonical serialization, hashing and signing |
| [../specs/EVIDENCE_SPEC_v1.4.md](../specs/EVIDENCE_SPEC_v1.4.md) | engineer, reviewer | The frozen specification at 1.4: section 14 defines the brokered model transcript, its closed vocabulary and the rule a verifier applies to it |
| [ACTIVATION_MANIFEST_SPEC.md](ACTIVATION_MANIFEST_SPEC.md) | engineer, reviewer | The signed activation manifest: format, its own version, the four verifier checks, and version rollback |
| [KEY_MANAGEMENT.md](KEY_MANAGEMENT.md) | security engineer | Key hierarchy, cross-signed rotation, revocation, the four key states, and what the keys do not prove |
| [RUNSPEC_AND_POLICY.md](RUNSPEC_AND_POLICY.md) | engineer, reviewer | The RunSpec fingerprint and expected-source contract, the signed policy, and how decisions are rebuilt |
| [EVIDENCE_LIMITATIONS.md](EVIDENCE_LIMITATIONS.md) | reviewer | What generation 2 proves and what it does not, including the supervisor trust boundary |
| [audit/VERDICT_CHANGE_B01.md](audit/VERDICT_CHANGE_B01.md) | reviewer, security engineer | What happened to the four published 2.1 bundle verdicts when the verifier stopped crediting an unobserved read: historical and new verdict side by side, with fingerprints |
| [audit/B01_REVIEW.md](audit/B01_REVIEW.md) | reviewer | Review of the B-01 change set: the numbers with the commands that produced them, the six tests and the defect each catches, proof each fails without the fix, the over-correction guard, and the duplication check |
| [audit/SANDBOX_LIMITS_B02.md](audit/SANDBOX_LIMITS_B02.md) | reviewer, security engineer | B-02: the output cap enforced during the read, process-group cleanup on every exit path, what is tested, and what each backend does and does not enforce |
| [audit/SENSOR_VERSION_B03.md](audit/SENSOR_VERSION_B03.md) | reviewer, security engineer | B-03: what sensor version each published bundle names, the version derived from the commit its provenance names, the recorder guard, and the verifier's gap report |
| [audit/SOURCE_INDEPENDENCE_B04.md](audit/SOURCE_INDEPENDENCE_B04.md) | reviewer, security engineer | B-04: the key lifecycle traced, why the sources are not independent, what the verifier now reports, and the separation of integrity from claim sufficiency in report version 2 |
| [audit/FOUR_PROPERTIES_B04.md](audit/FOUR_PROPERTIES_B04.md) | reviewer, security engineer | B-04 part two: process independence, key separation, observation independence and supervisor trust as four separately answered properties, with the component table and the limits that remain |
| [audit/INDEPENDENT_WITNESS_B05.md](audit/INDEPENDENT_WITNESS_B05.md) | reviewer, security engineer | B-05: what a witness can prove in a free configuration (edits, deletions, reordering, truncation) and what it cannot (truth, independence, completeness), with the alternatives and their limits |
| [audit/INDEPENDENT_RECORDER_B06.md](audit/INDEPENDENT_RECORDER_B06.md) | reviewer, security engineer | B-06: a recorder in its own OS process with its own key, what that detects and what it does not, the attestation mechanisms a free environment allows, and the exact requirements for real separation |
| [audit/MVP_CLOSURE_B07.md](audit/MVP_CLOSURE_B07.md) | reviewer, enterprise architect | B-07: final architecture and trust boundary, the four properties, the limits of each claim, integration status, deferred external requirements and the closure verdict |
| [audit/SECURITY_AUDIT_B08.md](audit/SECURITY_AUDIT_B08.md) | reviewer, security engineer | Security audit at the B-07 head: four findings with evidence, fix and test (degenerate signing key, self-chosen trust anchors, world-readable bundles, an unhardened recorder socket), the two that remain open, and the residual risk |
| [media/explainer/README.md](media/explainer/README.md) | reviewer | The silent explainer video, its captures and hashes, how it was rendered, and what it shows |
| [release/LAUNCH_PAGE_DRAFT.md](release/LAUNCH_PAGE_DRAFT.md) | owner, reviewer | Draft launch page in five sections: why verifiable evidence matters, what was achieved, what distinguishes it, current limitations, roadmap; then how to run it and the licence and ownership block |
| [release/EXECUTIVE_SUMMARY.md](release/EXECUTIVE_SUMMARY.md) | owner | One-page summary of what SENTINEL is, what is proven, what is not, and what it is not |
| [IMPLEMENTATION_FINDINGS.md](IMPLEMENTATION_FINDINGS.md) | reviewer, security engineer | What was found while building generation 2, by slice, including what it does not close |
| [VALIDATION_PROTOCOL.md](VALIDATION_PROTOCOL.md) | reviewer | How a result is validated before it is reported |
| [THREAT_MODEL.md](THREAT_MODEL.md) | security engineer | Assets, adversaries, trust boundaries, threats, non-goals |
| [CONTAINMENT_GATEWAY.md](CONTAINMENT_GATEWAY.md) | security engineer | The mediation design for tool requests |
| [AGENT_RUNTIME.md](AGENT_RUNTIME.md) | engineer | How the synthetic agent process runs |
| [ARCHITECTURE.md](ARCHITECTURE.md) | engineer | Component map of the engine |

## Research

| Document | Audience | Purpose |
|---|---|---|
| [RESULTS.md](RESULTS.md) | researcher | Published results, including the null finding |
| [RESEARCH_GUIDE.md](RESEARCH_GUIDE.md) | researcher | Definitions, metrics, statistics, reproduction |
| [RESEARCH_TRACK_DECEPTION.md](RESEARCH_TRACK_DECEPTION.md) | researcher | The synthetic cyber-deception track in full, including the published null result; kept out of the landing flow |
| [RESEARCH_SOURCES.md](RESEARCH_SOURCES.md) | researcher | External references; no endorsement implied |
| [ROADMAP.md](ROADMAP.md) | everyone | Planned work, explicitly not claims |
| [PROJECTS.md](PROJECTS.md) | everyone | Related projects |
| [OPEN_SOURCE_TOOLING.md](OPEN_SOURCE_TOOLING.md) | engineer | Tooling choices |
| [COMPUTING_AND_ISOLATION_OPTIONS.md](COMPUTING_AND_ISOLATION_OPTIONS.md) | engineer | Isolation options considered |

## Publication

| Document | Audience | Purpose |
|---|---|---|
| [TECHNICAL_WRITEUP.md](TECHNICAL_WRITEUP.md) | external reader | Standalone twelve-section write-up; every number with its source |
| [PUBLICATION_QA.md](PUBLICATION_QA.md) | reviewer | The "where is the LLM?" answer and the seven short answers |
| [REAL_LLM_VALIDATION_PLAN.md](REAL_LLM_VALIDATION_PLAN.md) | reviewer | The real-model experiment, proposed and not run |
| [PUBLISHING.md](PUBLISHING.md) | reviewer | Where the project is and is not published, with the platform documentation behind each line |
| [DISCUSSIONS.md](DISCUSSIONS.md) | reviewer, external reader | Public discussion of the project: who engaged, what they said, and what changed as a result |

## History and decisions

| Document | Audience | Purpose |
|---|---|---|
| [history/schema.md](history/schema.md) | reviewer, tooling | The record schema for the three JSONL histories |
| [history/execution_history.jsonl](history/execution_history.jsonl) | reviewer, tooling | Every executed operation with its environment, result, commit and CI run |
| [history/incident_history.jsonl](history/incident_history.jsonl) | reviewer | What went wrong, how it was found, how it was resolved |
| [history/decision_history.jsonl](history/decision_history.jsonl) | reviewer | Decisions with alternatives, rationale and consequences |
| [history/screenshots/manifest.json](history/screenshots/manifest.json) | reviewer | Real captures: URL, capture time, and the run or commit each belongs to |
| [history/local_runs/README.md](history/local_runs/README.md) | reviewer | Why the local runs are text transcripts and not terminal images |
| [../docs/assets/](../docs/assets/) | reviewer | Eleven provenance-documented captures; the assets folder contains twelve PNGs, one not listed in the manifest |
| [adr/0001-verifier-rebuilds-from-events.md](adr/0001-verifier-rebuilds-from-events.md) | reviewer | Why the verifier rebuilds rather than trusts |
| [adr/0002-four-backends-four-claims.md](adr/0002-four-backends-four-claims.md) | reviewer | Why four backends are never merged into one number |
| [adr/0003-expected-failure-instead-of-continue-on-error.md](adr/0003-expected-failure-instead-of-continue-on-error.md) | reviewer | Why the Docker no-remap job asserts its failure |
| [adr/0004-durable-evidence-in-the-repository.md](adr/0004-durable-evidence-in-the-repository.md) | reviewer | Why CI commits its own bundle |
| [adr/0005-independent-admin-probe.md](adr/0005-independent-admin-probe.md) | reviewer | Why the agent does not report on itself |
| [adr/0006-release-branch-from-main.md](adr/0006-release-branch-from-main.md) | reviewer | How the release branch was formed |
| [adr/0007-merkle-anchoring-log.md](adr/0007-merkle-anchoring-log.md) | reviewer | Why a Merkle log anchors a bundle, why the anchor lives outside it, and what anchoring does not prove |

## Evidence model: claims, delegation and what a bundle proves

| Document | Audience | Purpose |
|---|---|---|
| [DELEGATION.md](DELEGATION.md) | reviewer | Delegation chains that can only narrow: the rules a verifier enforces and what a chain does not prove |
| [CLAIMS_AND_REPORT.md](CLAIMS_AND_REPORT.md) | reviewer | The claims model and the three-level report generated from it, with the closed five-state vocabulary |
| [EVIDENCE_V2_REPORT.md](EVIDENCE_V2_REPORT.md) | reviewer | Phases A to F in one record: what each phase delivers, every defect and its fix, commits, CI runs, tests, clean-clone checks, the pin, and the limits |
| [WHAT_EVIDENCE_CAN_PROVE.md](WHAT_EVIDENCE_CAN_PROVE.md) | reviewer | What a bundle proves, and the five things it cannot: secret at emission, reads off the observation path, agent-reported data, supervisor honesty, sensor correctness |

## Specifications

The normative documents. A new specification is a new version; an earlier version is never
edited, and a bundle is judged by the version its own events declare.

| Document | Audience | Purpose |
|---|---|---|
| [../specs/EVIDENCE_SPEC_v1.3.md](../specs/EVIDENCE_SPEC_v1.3.md) | implementer, reviewer | The current specification: schema 2.1, observations, anchoring outside the bundle |
| [../specs/EVIDENCE_SPEC_v1.2.md](../specs/EVIDENCE_SPEC_v1.2.md) | implementer | Schema 2.1 without anchoring |
| [../specs/EVIDENCE_SPEC_v1.1.md](../specs/EVIDENCE_SPEC_v1.1.md) | implementer | The first frozen version, with the two clarifications |
| [../specs/EVIDENCE_SPEC_v1.0.md](../specs/EVIDENCE_SPEC_v1.0.md) | historian | The original text, kept unchanged |
| [../specs/frozen.json](../specs/frozen.json) | tooling | The pin that ties the specification to a commit |
| [../specs/reference_bundles.json](../specs/reference_bundles.json) | tooling, reviewer | The pin on every published evidence file: 13 bundles, 81 files |
| [EVIDENCE_SCHEMA_2_5.md](EVIDENCE_SCHEMA_2_5.md) | implementer, reviewer | Schema 2.5: the effect names the request_id of the decision that authorized it, what changes, what does not, and what it still does not prove |

## Reference evidence

Published evidence is a fixed record. It is never regenerated, overwritten or moved, and the
pin above fails the test suite if a single byte of it changes.

| Evidence | What it is | Provenance |
|---|---|---|
| [../artifacts/gen2/agent-process-containment/](../artifacts/gen2/agent-process-containment/) | Generation 2, bubblewrap | Run 52101687414 on `805b700`, committed by `34eed02` |
| [../artifacts/gen2/agent-process-containment-podman/](../artifacts/gen2/agent-process-containment-podman/) | Generation 2, rootless Podman | Same run |
| [../artifacts/gen2/agent-process-containment-docker/](../artifacts/gen2/agent-process-containment-docker/) | Generation 2, Docker without userns-remap, published with its by-design failure | Same run |
| [../artifacts/gen2/agent-process-containment-docker-userns-remap/](../artifacts/gen2/agent-process-containment-docker-userns-remap/) | Generation 2, Docker with userns-remap | Same run |
| [../artifacts/gen2-observations/](../artifacts/gen2-observations/) | Schema 2.1 bundles with reads and secret uses recorded, one per backend | CI runs on this branch |
| [../artifacts/agent-process-containment/](../artifacts/agent-process-containment/) | Generation 1 containment bundle, 8 of 8 on bubblewrap | Its own run; the frozen legacy verifier reproduces its verdict |
| [../artifacts/agent-deviation-proof/](../artifacts/agent-deviation-proof/) | The phase-one deviation bundle | Its own run |

## Tests as documentation

The suite is part of the argument: each file below states a property that would otherwise be
a claim. Run `python -m pytest` to see all of them.

| Test file | What it holds |
|---|---|
| [../tests/test_verifier_v2.py](../tests/test_verifier_v2.py) | The second verifier, including the RFC 8032 test vectors for its own Ed25519 |
| [../tests/test_legacy_verifier.py](../tests/test_legacy_verifier.py) | The frozen first verifier still reproduces each published verdict, and the two share no module |
| [../tests/test_evidence_tamper.py](../tests/test_evidence_tamper.py) | Twelve named tampering cases the verifier rejects |
| [../tests/test_gen2_tamper.py](../tests/test_gen2_tamper.py) | Tampering against generation 2 |
| [../tests/test_anchoring.py](../tests/test_anchoring.py) | The anchor outside the bundle, inclusion and consistency proofs, split view, rotation |
| [../tests/test_claims.py](../tests/test_claims.py) | The closed five-state vocabulary, precedence, coverage gaps, versions, generated text |
| [../tests/test_delegation.py](../tests/test_delegation.py) | Attenuation and each refusal |
| [../tests/test_reference_bundles.py](../tests/test_reference_bundles.py) | The pin, and that it covers every published bundle |
| [../tests/test_bundle_overwrite_guard.py](../tests/test_bundle_overwrite_guard.py) | A write over a published bundle is refused without an explicit `--force` |
| [../tests/test_differential.py](../tests/test_differential.py) | The two verifiers agree on reference bundles and refuse every tampered one |
| [../tests/test_documentation.py](../tests/test_documentation.py) | This index, the links, the version agreement, and that no document claims certification |

## Legal, licensing and intellectual property

Review documents, written for a lawyer specialising in IP and software licensing. They are
not legal advice. The current main-branch licence is proprietary, all rights reserved.

| Document | Audience | Purpose |
|---|---|---|
| [legal/COPYRIGHT.md](legal/COPYRIGHT.md) | lawyer, buyer | Who owns what: code, design, specifications, documents, tests, original evidence |
| [legal/OWNER_INTELLECTUAL_PROPERTY_DECLARATION.md](legal/OWNER_INTELLECTUAL_PROPERTY_DECLARATION.md) | lawyer, buyer, owner | The owner's declaration: seventeen asset groups tied to real paths, the ownership statement, and the authorized-use notice |
| [legal/OWNER_ASSET_REGISTER.csv](legal/OWNER_ASSET_REGISTER.csv) | lawyer, buyer | The asset register: identifier, paths, claimant, authorship evidence, first recorded commit, status |
| [legal/OWNER_ASSET_REGISTER.json](legal/OWNER_ASSET_REGISTER.json) | tooling, buyer | The same register as JSON, checked by the test suite |
| [legal/OWNER_RIGHTS_CHANGELOG.md](legal/OWNER_RIGHTS_CHANGELOG.md) | lawyer, buyer | Every change to the ownership documents, with version and date |
| [legal/OWNER_DECLARATION_FINGERPRINT.txt](legal/OWNER_DECLARATION_FINGERPRINT.txt) | lawyer, buyer | The declaration's SHA-256, its size, and how to verify the OpenTimestamps proof beside it |
| [legal/OWNER_INTELLECTUAL_PROPERTY_DECLARATION.md.ots](legal/OWNER_INTELLECTUAL_PROPERTY_DECLARATION.md.ots) | lawyer, buyer | The OpenTimestamps proof for the declaration; pending Bitcoin confirmation at the time of writing |
| [legal/LICENSING.md](legal/LICENSING.md) | lawyer, buyer, holder | Current proprietary licensing decision, the dated record of the licence change, and controls for future commercial agreements |
| [legal/COMMERCIAL_LICENSE_DRAFT.md](legal/COMMERCIAL_LICENSE_DRAFT.md) | lawyer, buyer | The commercial licence framework, marked as a draft |
| [legal/TRADEMARK_NOTICE.md](legal/TRADEMARK_NOTICE.md) | lawyer, buyer | The name and brand, kept separate from the code licence, with no registration claimed |
| [legal/THIRD_PARTY_NOTICES.md](legal/THIRD_PARTY_NOTICES.md) | lawyer, procurement | The dependency and component audit |
| [legal/LICENSING_HISTORY.md](legal/LICENSING_HISTORY.md) | lawyer, holder | The dated record of licensing decisions and changes |

## Project files

| Document | Audience | Purpose |
|---|---|---|
| [../CHANGELOG.md](../CHANGELOG.md) | everyone | Version history; the version matches `CITATION.cff` |
| [../SECURITY.md](../SECURITY.md) | everyone | How to report a vulnerability |
| [../CITATION.cff](../CITATION.cff) | researcher | Citation metadata and the exact holder |
| [../LICENSE](../LICENSE) | everyone | Current proprietary all-rights-reserved notice |
| [audit/BASELINE_AUDIT.md](audit/BASELINE_AUDIT.md) | reviewer, security engineer | Phase 0 baseline: every finding recorded before any repair, with its evidence, its reproduction, its acceptance criterion, and what could not be confirmed |
| [../COPYRIGHT.md](../COPYRIGHT.md) | everyone | Copyright and ownership of the repository as a whole |

## Verified state and review notes

| Document | Audience | Purpose |
|---|---|---|
| [STATE_AND_EVIDENCE.md](STATE_AND_EVIDENCE.md) | reviewer, buyer, researcher | The project's verified state on 2026-12-29, with the source beside every line, and what is proven against what is not |
| [EXTERNAL_REVIEW_NOTES.md](EXTERNAL_REVIEW_NOTES.md) | reviewer, collaborator | The gaps reviewers named, each with what closing it takes and whether it is in scope now, later or out of scope |
| [evidence/README.md](evidence/README.md) | reviewer | The evidence images and proofs in `docs/evidence/`, with the page each was captured from and when |
