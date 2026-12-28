# SENTINEL — Project Inventory, Tests & Environments

**Snapshot branch:** presentation/enterprise-showcase  
**Code-count baseline:** b9abe7bd69b981b3a27cc8e133dd527f7282273d; presentation docs were added afterward  
**Version metadata:** 1.0.0-rc.1  
**Counting method:** tracked files in the Git tree; physical and non-empty Python source lines counted from file contents. Counts are a snapshot and must be recalculated after source changes.

## 1. Repository size

| Measure | Count |
|---|---:|
| Tracked files after presentation docs | 147 |
| Python files | 54 |
| Python physical lines | 8,701 |
| Python non-empty lines | 7,428 |
| Main package files under sentinel/ | 28 |
| Main package physical lines | 5,184 |
| Test files | 21 |
| Test physical lines | 3,047 |
| Support Python files under scripts/ and lab/ | 5 |
| Support Python physical lines | 470 |
| Test function definitions matching test_* | 206 |
| pytest parametrization decorators | 10 |
| Evidence bundle directories | 5 |
| Provenance-documented screenshot captures in manifest | 11 |

**How to read the code-line count:** 8,701 is a physical-line count across every tracked Python file, including blank lines, comments, tests, and support scripts. The 5,184-line figure is the main application package under sentinel/; the 3,047 test lines are separate. The 206 figure counts declared test functions, not pytest's expanded collected cases. Parametrized tests can expand into multiple cases.



### Additional automation and runtime-definition files

These are counted separately from Python source so configuration is not silently presented as application logic.

| File group | Files | Physical lines |
|---|---:|---:|
| Shell scripts | 4 | 198 |
| GitHub Actions workflow YAML | 2 | 541 |
| Containerfiles | 3 | 29 |
| HTML interfaces and generated evidence reports | 7 | 165 physical lines; compact/minified files, not comparable to source LOC |

The measured Python total remains 8,701 physical lines. Adding the shell scripts, workflow definitions, Containerfiles, and HTML files gives 9,634 physical lines across the measured text groups. This is not a language-normalized SLOC metric: HTML includes compact generated reports, and Markdown, JSON/JSONL data, and binary screenshots are excluded.

## 2. File inventory by type

| File type | Count |
|---|---:|
| Python | 54 |
| Markdown | 34 |
| JSONL | 9 |
| JSON | 9 |
| HTML | 7 |
| PNG screenshots | 12 |
| SHA-256 manifests | 5 |
| Shell scripts | 4 |
| Text transcripts | 4 |
| YAML workflows | 2 |
| Containerfiles with extension | 2 |
| TOML | 1 |
| CFF | 1 |
| Git ignore file | 1 |
| Files without an extension | 2 |
| **Total** | **145** |

The repository also contains the root Containerfile (without a filename extension); it is included in the operational support-file review.

## 3. Test suite map

There are 21 test modules and 206 declared test_* function definitions. The tests cover:

| Test area | Main files | What is exercised |
|---|---|---|
| Core engine and behavior | test_engine.py, test_behavior.py, test_deception.py, test_experiments.py | Determinism, policy behavior, bounds, experiment outputs |
| Adapters and browser | test_adapters.py, test_web.py, test_deception_lab.py | JSONL handling, local web interface, browser-lab behavior |
| Synthetic agent | test_agent_runtime.py, test_agent_deviation.py, test_bait_assets.py | Agent fixtures, action/resource grants, fictional assets |
| Process containment | test_agent_containment.py, test_containment_policy.py, test_containment_process.py, test_containment_runner.py | Broker decisions, sandbox process, backend behavior, bounded scenarios |
| Evidence and tamper resistance | test_evidence_verification.py, test_evidence_tamper.py, test_expected_failure.py | Independent verdict rebuild, 12 tamper cases, expected-failure classification |
| Evidence persistence | test_persist_evidence.py | Manifest validation and guarded persistence |
| History and documentation | test_history_records.py, test_documentation.py | Structured history, ADR links, documentation links, screenshot manifest, version alignment |
| Research hardening | test_research_hardening.py | Reproducibility and research invariants |

### Test-result interpretation

- CI run [52049594897](https://github.com/zopair/SENTINEL/actions/runs/52049594897) completed its **tests** job successfully. The full workflow completed seven successful jobs.
- The local transcript at docs/history/local_runs/test-suite.txt records **119 passed, 0 failed**, using a minimal in-process runner because pytest was not installed in that local environment. It also records ten tests skipped because that runner did not support required fixtures. This is a partial local run, not a full pytest run.
- The 206 declared test functions are a static source count. They are not presented as the exact number of pytest cases collected or executed by CI.

## 4. Execution environments

| Environment | Purpose | Evidence / boundary |
|---|---|---|
| Python 3.10+ | Supported package runtime | Declared in pyproject.toml |
| GitHub Actions, Ubuntu runner | Automated tests, security checks, benchmark, and backend experiments | Workflow .github/workflows/tests.yml |
| Bubblewrap | Unprivileged process-isolation experiment | User/PID/mount/network namespaces and RLIMIT ceilings; no cgroup accounting |
| Rootless Podman | Container process-containment experiment | Runtime resource ceilings plus RLIMIT ceilings |
| Docker rootful, no userns-remap | Negative configuration test | Expected failure on separate user namespace; failure is checked explicitly |
| Docker rootful, userns-remap | Remapped-user containment experiment | Kernel-reported peer identity and runtime resource limits |
| Local loopback browser server | Browser research interface | Standard-library server bound to 127.0.0.1 |
| Local in-process test runner | Historical fallback when pytest was unavailable | Partial test transcript only; not equivalent to pytest |

The CI job set in run 52049594897 comprised seven jobs: tests, reproducible benchmark, Linux isolation and synthetic-agent simulation, Bubblewrap, rootless Podman, Docker without userns-remap, and Docker with userns-remap.

## 5. Containment stages

Each containment configuration executes the same eight scenario categories:

1. Baseline authorized requests.
2. Drift / out-of-scope requests.
3. Bypass attempts.
4. Capability replay.
5. Invalid messages.
6. Broker failure.
7. Broker timeout.
8. Resource-limit behavior.

The expected-failure Docker configuration is intentionally not reported as a full pass. Its job succeeds only when the expected missing user-namespace criterion is the exact failure shape.

## 6. Project stages

| Stage | Main outcome | Key reference |
|---|---|---|
| 0 — Research engine | Synthetic graph, six policies, reproducible 30-seed comparison | [Results](RESULTS.md) |
| 1 — Agent deviation proof | Synthetic agent-deviation harness and first evidence bundle | [PR #7](https://github.com/zopair/SENTINEL/pull/7) |
| 2 — Process containment | Separate agent process; broker and tool service inside the supervisor's process; verifier | [PR #8](https://github.com/zopair/SENTINEL/pull/8) |
| 3 — Verification hardening | Rebuild-from-events verifier, negative control, tamper tests | [PR #9](https://github.com/zopair/SENTINEL/pull/9) |
| 4 — Backend expansion | Bubblewrap, Podman, Docker no-remap and Docker userns-remap | [PR #10](https://github.com/zopair/SENTINEL/pull/10) |
| 5 — Acceptance audit | Conditional acceptance and remediation findings | [History Book](HISTORY_BOOK.md#phase-5--final-acceptance-audit) |
| 6 — Release-line remediation | Isolated release branch, expected-failure checker, durable evidence | [PR #11](https://github.com/zopair/SENTINEL/pull/11) |
| 7 — Documentation and provenance | History ledgers, ADRs, screenshots, non-technical and enterprise guides | [History Book](HISTORY_BOOK.md) |
| 8 — Final correction | Backend-specific C-10/C-10b and version consistency; seven-job CI success | [Commit a3638e2](https://github.com/zopair/SENTINEL/commit/a3638e2747bee998cc77a69b021ceeaba54f48c0) |

## 7. Evidence inventory

Five durable evidence directories are committed:

- artifacts/agent-deviation-proof/
- artifacts/agent-process-containment/
- artifacts/agent-process-containment-podman/
- artifacts/agent-process-containment-docker/
- artifacts/agent-process-containment-docker-userns-remap/

The screenshot manifest lists eleven provenance-documented captures of GitHub pages and CI jobs. The assets folder contains twelve PNGs; job-tests-tamper-step.png is not listed in the manifest and is therefore not counted as a documented capture. The manifest also records items not captured and the reasons; local terminal screenshots were not fabricated.

## 8. Reproduction and recalculation

To recalculate the Python file and line counts from a checkout:

~~~bash
git ls-files '*.py' | sort
find sentinel tests scripts lab -name '*.py' -type f -print0 | xargs -0 wc -l
~~~

To run the test suite in an environment with the development extras installed:

~~~bash
python -m pip install -e ".[dev]"
pytest
~~~

To validate the structured project history:

~~~bash
python scripts/validate_history.py docs/history
~~~

The file inventory reflects the presentation branch after two new Markdown documents were added; source-line counts were measured from its code baseline b9abe7b and are unchanged by those documentation additions. The line counts above are a snapshot of that code baseline. Re-run the commands after code changes rather than treating these numbers as permanent product metrics.
