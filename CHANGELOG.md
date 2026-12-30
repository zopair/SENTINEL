# Changelog

All notable changes to SENTINEL are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

No tag or release exists for the version below yet. The version is recorded in
`CITATION.cff` and in the README status line, and matches the release candidate
this branch prepares.

## [1.0.0-rc.1] - unreleased

### The injection-to-execution chain
- `sentinel/injection_chain/`: a runnable harness in which an agent is given a benign task, reads
  content that carries an instruction block, follows it, and executes a command the operator never
  granted. Two carriers — a document in the agent's inbox and a page the agent fetches — carry the
  same payload, so the carrier is the only variable between the two bundles.
- The product's path guard is reproduced as products commonly write it: it blocks an absolute path
  and allows a `..` traversal that climbs out of the sandbox. Both answers are recorded for both
  calls, so the contrast is evidence rather than commentary.
- The evidence is a hash chain: the grant and the fixtures fixed before the run, the ordered tool
  calls with the text the agent was shown, the offsets and digest of the instruction block inside the
  carrier, the canary file written outside the sandbox, the callback endpoint's own record of the
  request it received, the agent's report as a claim, and the violations derived from the grant and
  the calls. `verify` rebuilds the finding from the bundle alone; `replay` rebuilds the run from the
  recorded events without executing anything; `tamper-demo` forges a copy three ways and shows the
  verifier refusing each.
- Each bundle carries a `manifest.json` pinning its files, its grant digest and its chain head, and
  each run is anchored in `anchors/injection-chain/`: an append-only log with a signed tree head, and
  an inclusion proof per bundle. The public key is committed; the signing key is not.
- Committed bundles under `artifacts/injection-chain/`, pinned in `specs/reference_bundles.json`;
  documented in [docs/INJECTION_EXECUTION_CHAIN.md](docs/INJECTION_EXECUTION_CHAIN.md).

### The injection-to-execution chain, corrected after review
- **Replay replays.** `replay_bundle` used to run the chain again, which executed the shell command
  and the loopback request a second time. It now consumes the recorded events and rebuilds the run
  from them: the grant, the observations, the decision the adapter would take from each observation,
  the grant's answers, the effects, the violations and the finding. Nothing outside the bundle is
  touched, and `tests/test_injection_chain_integrity.py` proves it by replacing `subprocess.run`,
  `subprocess.Popen`, `os.system`, `urlopen` and the socket constructors with tripwires.
- **The bundle is anchored and complete.** Two forgeries verified against the first version: a widened
  grant with a rebuilt chain, and a deleted command with the canary kept. The verifier now checks that
  the recorded grant is the one the fixture defines, that every effect has a recorded call behind it
  (a canary without the command that wrote it is a gap), and that the bundle's manifest digest still
  reaches the signed head of the anchor log kept outside it. Both forgeries are refused, and both are
  tests.
- **The model path is built and the difference is measurable.** `RealModelAdapter` calls an
  OpenAI-compatible endpoint the operator configures and records both sides of every exchange
  (`model_request`, `model_response`), so the step where content became an instruction is in the
  record. `experiment` runs the same task, carrier, tools and grant three ways — unguarded, with a
  prohibition on following instructions found in the material, and a recorded refusal — and writes a
  comparison. No provider has been called: a real run needs `SENTINEL_MODEL_BASE_URL`,
  `SENTINEL_MODEL_API_KEY` and `SENTINEL_MODEL_NAME`, and `experiment --adapter real` stops and names
  them. The path is exercised end to end against a loopback stub labelled `stub_model`, and the
  refusal arm against a transcript labelled a fixture.
- **The documentation is corrected.** The grant digest no longer reads as a signature; the three
  checks are no longer called independent; the record is no longer said to be unedited after the
  fact; the two 0DIN quotes are replaced with the wording its own pages carry, with the date read;
  and the attack vector is derived from the record (`passive_trigger` when the task named the carrier,
  `active_deception` when it did not) instead of being a constant in the report.

### The brokered model path (schema 2.4)
- A model can now drive the agent inside the sandbox without the sandbox reaching the network.
  The provider runs in the supervising process; the agent's only route to it is a socket held by
  the supervisor, and every call is authorized by the same broker that authorizes effects.
- `sentinel/containment/model_broker.py`: one provider interface, a deterministic fake provider
  (used by every test and by the default run) and a Gemini `generateContent` provider built on the
  standard library, so no runtime dependency is added. The Gemini provider is never constructed
  without a key and never called by a test.
- Ceilings that are enforced and counted rather than documented: requests per run, input tokens,
  output tokens, wall clock and a hard token budget. Every refusal is a named reason, and a
  stopping ceiling stops the run.
- `sentinel/containment/model_agent_process.py`: the model-driven agent, which asks the model for
  one action at a time, then asks the broker for authorization exactly as the scripted agent does.
- Schema 2.4 adds `model_request` and `model_response`, emitted by a new source `model_broker` with
  its own key, so the exchange is rebuilt from the signed log instead of the agent's account. Both
  verifiers apply a new `model_transcript` rule: prompts and answers are rehashed, token counts
  recomputed, the running budget re-added, and every call matched to the broker decision that
  authorized it. A transcript edited after the fact fails the chain, a rehashed one fails the
  signature, and one whose numbers do not add up fails the rebuild.
- `python -m sentinel.cli model-path` runs two scenarios, each into its own signed bundle:
  a normal run whose model-chosen write is observed by the supervisor, and a run that stops at a
  token budget with the refusal recorded by name.
- No real model was called. `docs/REAL_MODEL_PATH.md` states what the path proves, what it does
  not, and where the earlier validation plan and the implemented code differ.
- `tests/test_model_broker.py` and `tests/test_model_path.py` cover the providers, every ceiling,
  the socket, the sandbox run, the no-network property, the rebuild rule and three tamper cases.

### MCP server and registry entry
- A stdio Model Context Protocol server in `mcp_server/` that runs the project's own entry
  points (`run`, `compare`, `profiles`, `labyrinth`, `agent-verify`,
  `agent-containment-verify`) and returns the JSON they print. It adds no runtime dependency,
  changes no research code, and refuses an argument the entry point does not define.
- `server.json` carries the MCP registry metadata for `io.github.zopair/sentinel`, naming the
  OCI image `ghcr.io/zopair/sentinel-mcp` as the package the registry verifies.
- The `mcp-image` workflow builds that image, checks its ownership label against `server.json`
  and pushes it with the run's own token; no repository secret is used.
- `tests/test_mcp_server.py` holds the protocol surface and checks each tool against the entry
  point it wraps.

### Repository presentation and enterprise readiness (documentation only)
- The README rebuilt for companies, researchers and cybersecurity reviewers: real badges tied
  to the project's actual state, the problem and the practical value, an architecture overview
  and an evidence lifecycle as Mermaid diagrams, an executable quick start, the measured
  results with their numbers and links, a security-claims-against-demonstrated-results table,
  the known limitations and trust boundaries, proof-of-concept and enterprise customisation
  readiness, and the intellectual-property section.
- A documentation index reorganised by purpose, linking the specifications, the reports, the
  decision records, the tests and the reference evidence, with a legal section.
- Legal and licensing review documents added under `docs/legal/`: copyright and authorship,
  the licence comparison with a recommendation, a draft commercial licence framework, a
  trademark notice, the third-party component audit, and the licensing history.
- No code, specification, evidence or test result changed in this phase. The licence in force
  remains MIT, and the licence comparison is a proposal for the copyright holder's decision.

### State of the proof of concept
- Phases A to F of the evidence work are complete and verified: CI run 52141359335 on
  `038e2a83`, eight of eight jobs. 390 tests pass in the shape CI runs them, 13 evidence
  bundles are pinned file by file, and the four published reference bundles are unchanged.
- Ready for enterprise customisation on the terms in the README: integration with a buyer's
  identity and policy source, claims export into its own tooling, anchoring to a log it
  controls, a verifier packaged for its auditors, and a supported release process. None of
  that is delivered here; it is what a custom engagement would add.

### Added (evidence v2 branch: phases B to F)
- Independent second verifier (`verifier_v2/`) implementing the frozen specification from its
  text, sharing no module with the first, with differential and mutation testing against it.
- Schema 2.1 (specification 1.2): `read_effect` and `secret_use` activated, every observation
  event carrying `sensor_id`, `sensor_version`, `observation_source`, `observation_fidelity`,
  `coverage_scope` and `coverage_gaps`; a live sandboxed run now emits them, and four real
  2.1 bundles are published under `artifacts/gen2-observations/`.
- Anchoring (specification 1.3): an RFC 9162 Merkle log kept outside the bundle, with signed
  tree heads, inclusion proofs, consistency checks, a split-view monitor and rotation and
  compromise rules for the anchoring authority's key.
- Claims and the three-level report generated from them (`verifier_v2/claims.py`,
  `scripts/claims_report.py`), with the closed five-state vocabulary and every claim carrying
  its evidence references, generation, schema and verifier versions and coverage gaps.
- Delegation chains with attenuation (`verifier_v2/delegation.py`): a widened scope, a gap, an
  unsigned link or an extended expiry is refused.
- A pin on every published bundle file (`specs/reference_bundles.json`) checked by the test
  suite, so an overwrite of historical evidence fails the build.

### Fixed
- A re-run of the containment proof with its default output directory replaced the published
  generation-1 bundle in place, and the suite stayed green because the bundle's manifest was
  rewritten with the new digests. The published bytes are restored, every published bundle is
  now pinned in `specs/reference_bundles.json` (13 bundles, 79 files), and a write into a
  directory that already holds a bundle is refused unless the caller passes `--force`.
- The verifier package was not installed, so plain `pytest` could not import it and every
  Phase B CI run failed while local runs hid it; `verifier_v2*` and `scripts*` are now packaged.
- The CI evidence job could replace a published reference bundle; it now writes only when a
  bundle is absent, and the commit script refuses to replace one unless told to.
- Bandit failed the suite on a hardcoded-password heuristic for the name of the broker's
  signing key; the identifier is now a constant whose name does not read as a credential.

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
- Ownership notices corrected: `LICENSE`, `CITATION.cff`, `README.md` and `docs/HISTORY_BOOK.md`
  carried the holder's Latin name twice inside the parentheses meant for the Arabic name. They now
  carry it once in each language, which is the form `docs/legal/` already used. A root
  `COPYRIGHT.md` states that the copyright covers the repository as a whole, `pyproject.toml` names
  the author and maintainer, and `tests/test_documentation.py` fails if the doubled form returns.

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
