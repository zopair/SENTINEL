# SENTINEL repair and acceptance report

**Order:** Aly's execution order of 1 January 2027, 11:20 EET (eight workstreams, no merge, no
release, no licence change).
**Branch:** `fix/repair-and-acceptance-2027-01-01`, from `main` at `2db4a27`.
**What this branch does not do:** it does not merge, does not tag, does not release, does not
change the licence, and does not add a paid service or a dependency. `main` is untouched.

Every result in this report is in one of four states, and the state is part of the result:

| State | Meaning |
|---|---|
| **LOCAL PASS** | Ran on this machine, on this branch, and passed. Not a CI result. |
| **CI NOT RUN** | The check exists in the workflow, and no GitHub Actions run has executed it for this branch. |
| **NOT EXECUTED** | The check was not run here, with the reason. |
| **BLOCKED** | The check could not be run, with what was found and what is needed. |

## 1. The order, and where each part landed

| # | The order | Where it landed | State |
|---|---|---|---|
| 1 | Evidence integrity: no replacing experiment results, unique run ids, independent storage per run, manifest and SHA-256, tests that old evidence cannot be lost | `sentinel/evidence_integrity.py` (new), `sentinel/injection_chain/runner.py`, `sentinel/injection_chain/experiment.py`, `sentinel/injection_chain/__main__.py`, `scripts/persist_evidence.py`, `tests/test_evidence_integrity.py` (new), `tests/test_persist_evidence.py` | LOCAL PASS |
| 2 | Model transport: HTTPS enforced, HTTP local only, redirects cannot leak the key, real size and time limits by bounded reading | `sentinel/model_transport.py` (new), `sentinel/injection_chain/model.py`, `sentinel/containment/model_broker.py`, `tests/test_model_transport.py` (new) | LOCAL PASS |
| 3 | ZIP verification: file, total, count, unpacked-size and ratio limits, with bomb and path-traversal tests | `verify/verifier_runner.py`, `tests/test_zip_limits.py` (new) | LOCAL PASS |
| 4 | The six real-model runs documented as they happened, separated from the stub, no claim of protection or injection resistance, NOT RECORDED where nothing is available | `docs/REAL_MODEL_RUNS.md` (new) | DONE |
| 5 | Unify README, RESULTS, PROJECT_INVENTORY, LIMITATIONS_AND_ROADMAP and the related documents; tie numbers to the commit and the environment; add a re-runnable inventory tool | `scripts/inventory.py` (new), `tests/test_inventory.py` (new), `docs/PROJECT_INVENTORY.md` (regenerated), `README.md`, `docs/RESULTS.md`, `docs/LIMITATIONS_AND_ROADMAP.md`, `docs/DOCUMENTATION_INDEX.md` | LOCAL PASS |
| 6 | MCP scope, images tied to commit and digest, no reuse of a published version tag | `docs/MCP_SCOPE.md` (new), `.github/workflows/container.yml`, `.github/workflows/mcp-image.yml`, `.github/workflows/pages.yml`, `tests/test_workflow_policy.py` (new) | LOCAL PASS for the text rules; CI NOT RUN for the workflows themselves |
| 7 | Run the current and new tests; verify G1, G2, the verifiers, signatures, evidence persistence, provider security, ZIP, CI | section 3 | mixed, each line labelled |
| 8 | Independent review for regressions, holes, secret leaks and documentation contradictions, and this report | section 5 and this file | DONE |

## 2. What was wrong, and what changed

### 2.1 A run could replace the run before it

The run id was a constant. `runner.run_chain` fell back to `injection-chain-<variant>-001` and
`experiment.run_arm` to `injection-experiment-<arm>-001`, so every later run of the same arm
claimed the identity of the first. The bundle writer then opened its files with
`mkdir(parents=True, exist_ok=True)` and `"w"`, which replaced the earlier run's record and
rewrote `manifest.json` to match the new bytes. The replacement therefore left no trace in the
bundle itself: the manifest agreed with whatever was written last. This is the defect that made
"three arms, two repetitions" impossible to represent honestly: the second repetition would have
overwritten the first.

Now: `new_run_id` draws a timestamp and eight random hex digits per call; `claim_run_directory`
creates a directory with `mkdir` and no `exist_ok`, so the operating system refuses a name that
is taken; `write_bundle` refuses a directory that already holds a manifest; `run_experiment`
claims one run directory and writes each arm, the comparison and a `manifest.json` inside it, and
appends one line to an append-only `runs.jsonl` at the output root. The CI persistence step writes
`target/<run id>/` and refuses a repeat instead of copying over the previous bundle and its
provenance.

`verify_manifest` recomputes every digest and reports a modified file, a missing file, an added
file and a manifest whose own digest no longer covers its list.

### 2.2 The model path could send its key to the wrong place

The base URL was used as given, so `http://` to a remote host would have put the operator's key in
clear text. `urllib` rebuilds a redirected request with the original headers, `Authorization`
included, so a provider answering `302` to another origin would have received the key. And
`response.read()` reads until the peer stops, which let the provider decide how much time and
memory one call used.

Now: HTTPS for every host except loopback, where a local stub provider is the documented way to
test the machinery; a redirect to a different origin, or to plain HTTP off the loopback, is
refused before the request is rebuilt; the answer is read in 64 KiB chunks under a byte ceiling
(1 MiB by default) and a wall-clock deadline derived from the configured timeout; a declared
`Content-Length` over the ceiling is refused before reading. Both the injection-chain adapter and
the Gemini broker go through the same module.

The seed is now optional (`ModelConfig.seed: int | None`, `SENTINEL_MODEL_SEED=none`), and the
request event records `null` rather than a value the provider never received. That is the
deviation the 30 December real-model run actually needed.

### 2.3 A dropped zip was bounded by nothing

The browser verifier checked member paths and extracted the archive into the page's own memory.
A zip declaring a gigabyte, a million members or a 10,000:1 ratio was read before any check could
run. Now the limits are enforced before extraction: 2000 members, 32 MiB per file, 128 MiB in
total, a 100:1 ratio per member, and members that are encrypted or are not files or folders are
refused. Members are extracted one at a time, so a refusal cannot leave a partial tree that a
second check would run against.

### 2.4 The inventory was a memory

`docs/PROJECT_INVENTORY.md` stated 147 tracked files, 54 Python files and 21 test modules. The
tree has 504 tracked files, 162 Python files and 67 test modules. Nothing recomputed the document
and nothing failed when it drifted. `scripts/inventory.py` now measures the tree, writes the
document between two markers, and `--check` fails when the committed block no longer matches;
`tests/test_inventory.py` runs that check and also proves a tampered block is reported.

### 2.5 Images and workflows

`container.yml` used unpinned actions (`actions/checkout@v4` and the docker actions) and a fixed
`1.0.0-rc.1` tag that would be republished on every run. `mcp-image.yml` pushed a version tag read
from `server.json` with no check that it had already been published. `pages.yml` used four moving
major tags.

Now every action in every workflow is pinned to a commit SHA with the version in a comment; both
image workflows refuse to push a version tag that already exists in the registry, so one tag
cannot come to name two trees; each push also carries `sha-<full commit>`; and the pushed digest
is recorded in the run summary. `tests/test_workflow_policy.py` holds all of it, including that
the guard runs before anything is published.

`docs/MCP_SCOPE.md` states what the MCP server actually does: stdio only, no listener, no network
client, nine tools that map to entry points that already exist in `sentinel/cli.py`, no signing or
anchoring, and no sandbox around the subprocess it starts.

## 3. Tests and verification

Environment for every local line: Python 3.10.12, pytest 9.2.0, hypothesis 6.168.5, bubblewrap
0.6.1 available (so the sandbox tests ran rather than skipping), no Docker and no Podman on this
machine.

| Check | Result | State |
|---|---|---|
| Full suite, 67 test modules, run as four pytest processes (one CPU) | 706 passed, 0 failed, 0 skipped | LOCAL PASS |
| `tests/test_evidence_integrity.py` (new) | 13 passed | LOCAL PASS |
| `tests/test_model_transport.py` (new) | 19 passed | LOCAL PASS |
| `tests/test_zip_limits.py` (new) | 9 passed | LOCAL PASS |
| `tests/test_inventory.py` (new) | 7 passed | LOCAL PASS |
| `tests/test_workflow_policy.py` (new) | 8 passed | LOCAL PASS |
| `scripts/check_reproducibility.py` | "11777 records identical to results/compare_seeds1-30_steps20.jsonl (excluding elapsed_ms)" | LOCAL PASS |
| G2, `scripts/verify_gen2_bundle.py --allow-unanchored`, four bundles under `artifacts/gen2-observations/` | `proven`, exit 0 for all four | LOCAL PASS |
| G2, `scripts/verify_gen2_bundle_v2.py`, same four | `not_proven`, exit 0, with the verifier's own reason "schema 2.1: the second verifier said 'not_proven' as expected" | LOCAL PASS (expected) |
| G1, `sentinel agent-containment-verify`: bubblewrap, podman, docker-userns-remap | `verified: true` | LOCAL PASS |
| G1, `sentinel agent-containment-verify`: rootful Docker | `verified: false` with the single failed criterion `separate_user_namespace`; the bundle's own `not_provided` names user-namespace identity mapping, and CI produces this bundle through `sentinel.containment.expected_failure --expect separate_user_namespace` | LOCAL PASS (the recorded expected failure, not a new defect) |
| `python scripts/inventory.py --check` | "the inventory document matches the tree" | LOCAL PASS |
| `bandit -r sentinel` | 0 issues over 12,280 lines, 0 `nosec` markers | LOCAL PASS |
| `pip-audit --skip-editable` | the project declares no runtime dependencies, so there is nothing for it to resolve for the project; the run reported only Ubuntu system packages it could not resolve on PyPI | NOT EXECUTED (nothing to audit) |
| The GitHub Actions workflow (`tests.yml`), every job | run [53124594867](https://github.com/zopair/SENTINEL/actions/runs/53124594867) on `d62a1f4`: **success**, all jobs | CI PASS |
| The same workflow on the previous head | run [53122850869](https://github.com/zopair/SENTINEL/actions/runs/53122850869) on `bbe4fa3`: **failure**, one test (`tests/test_inventory.py::test_the_committed_inventory_matches_the_tree`), 705 passed, 1 failed. Diagnosed and fixed; see section 4 | CI FAIL, fixed |
| CodeQL | runs 53122850934 (`bbe4fa3`) and 53124594833 (`d62a1f4`): success | CI PASS |
| `act` as a local workflow runner | `act` is not installed and this machine has no Docker or Podman, which `act` requires to start a job. Installing `act` would not let it run a workflow here, so the workflow's substantive steps were run directly instead: pytest, the two verifiers, the reproducibility script, bandit | NOT EXECUTED (blocked by the missing container engine, stated rather than worked around) |
| Docker and Podman containment jobs (`linux-isolation-and-agent-sim`, the three container containment jobs) | cannot run on this machine (no container engine); **ran in CI** on `d62a1f4` and all four succeeded, including both verifiers on each generation-2 bundle | CI PASS |
| Scorecard workflow | runs on a schedule, not on a pull request | NOT EXECUTED |

## 4. The CI situation

**What was asked:** find out why GitHub Actions stopped on the account, and whether it blocks CI
only or something more.

**What was found:** it has not stopped. Opening the pull request started two runs at
12:01:44 EET on 1 January 2027 (`tests-and-security` 53122850869 and CodeQL 53122850934), and the
last run before today, `52663103460` on 30 December 2026 at `2db4a27`, also completed
successfully. The "billing stopped" line came from earlier reports, not from the repository's
history, and it is contradicted by live evidence. What could not be read from here is the
account's billing page itself; what can be said is that workflows start and jobs run.

**CI found a real defect in this branch, and the first head was red.** Run 53122850869 failed on
one test: `tests/test_inventory.py::test_the_committed_inventory_matches_the_tree`, with 705
passed and 1 failed. The cause was not the runner:

- `scripts/inventory.py` measures `git ls-files`, and it was run in a working copy whose git
  index had lost five entries after an interrupted `git checkout`. There, `git ls-files` returned
  504 files for a 509-file tree.
- The document was generated from that copy, so it recorded 504 tracked files, 626 declared test
  functions and 82 documents. A clean clone of the same commit reports 509, 638 and 83.
- `--check` passed in the damaged copy because the document and the index were wrong in the same
  way. It failed on the runner, which had the real tree. That is the exact failure mode a check
  like this exists to catch, and it caught it.

**The fix.** The tool now refuses to measure at all when a tracked file is not in the working
tree, so a partial checkout fails loudly instead of recording a number no clean clone agrees
with; `tests/test_inventory.py` holds that refusal. The document was regenerated from a clean
clone of the branch, and the check now passes in a clean clone.

**The re-run.** Run [53124594867](https://github.com/zopair/SENTINEL/actions/runs/53124594867)
on head `d62a1f4` is **success**, job by job:

| Job | Result |
|---|---|
| `tests` | success: unit and property tests, tamper cases, history and documentation validation, sensor-version resolution, reproducibility check, bandit, pip-audit |
| `sandbox output and cleanup limits` | success |
| `agent-process-containment` (bubblewrap) | success, both verifiers |
| `agent-process-containment-podman` | success, both verifiers |
| `agent-process-containment-docker` | success, including the expected-failure check |
| `agent-process-containment-docker-userns-remap` | success, both verifiers |
| `linux-isolation-and-agent-sim` | success |
| `reproducible-benchmark` | success |
| `commit-gen2-evidence` | skipped by design: it runs only on `feature/evidence-v2` |
| CodeQL (run 53124594833) | success |

The Docker and Podman containment jobs could not run on this machine at all. They ran here, and
they passed, so the container-level containment claims now rest on a fresh run rather than only
on the committed bundles.

## 5. Independent review

Method: a read of the whole diff against `main`, with the questions the order names, plus the
verifier and workflow rules re-read against the code. What the review found, including in my own
work:

1. **A defect I introduced and caught.** The first version of the CI persistence change wrote the
   new run manifest over the bundle's own `manifest.sha256`, which would have destroyed the
   bundle's own record of itself. It now writes `manifest.json` beside the bundle's manifest and
   leaves the bundle's file byte-identical; `tests/test_persist_evidence.py` asserts the copy is
   unchanged.
2. **A false positive I introduced and caught.** `verify_manifest` first reported the
   injection-chain bundle's own manifest as broken because that manifest has a different schema
   and no combined digest. It now checks file hashes on any manifest and the combined digest only
   on a manifest this module wrote.
3. **A test double that hid an unbounded read.** A response object whose `read()` ignores its
   argument made the bounded reader loop until the ceiling fired, which is the correct behaviour
   for a stream that never ends but the wrong result for a fixture that always returns its whole
   body. The reader now treats a no-argument `read()` as reading to the end, which is what that
   call means.
4. **A behaviour change the tests caught.** `run_experiment` used to fail before creating
   anything when a real run had no key; claiming the run directory first left an empty directory
   behind that a reader could mistake for a recorded run. The adapter checks now run before the
   directory is claimed, and the existing test that asserts the directory does not exist passes.
5. **Secret handling.** The branch adds no secret to any file, log or record. The transport module
   never logs the `Authorization` header, the refusal messages name hosts and schemes only, and
   the model config still records `"api_key": "supplied by the operator, not recorded"`. The
   push to GitHub used the stored credential through an askpass helper that was deleted in the
   same command; the token was never printed.
6. **Documentation contradictions found and fixed.** README said `616 passed`; `RESULTS.md` said
   `107 tests passed`; the inventory said 21 test modules. All three are now the same measured
   number, with its commit and environment, and `tests/test_inventory.py` keeps the inventory from
   drifting again. `RESULTS.md` no longer implies that a CI run happened.
7. **One contradiction left deliberately.** The README badge cites run `52326348306` on commit
   `ac10650`. That run is real and is on `main`, and the badge still describes it correctly; it is
   not evidence for this branch, and the README now says which commit the local number belongs to.

## 6. Remaining defects, and what is still not proven

- **The image workflows have not executed.** `container.yml` and `mcp-image.yml` run on
  `workflow_dispatch`, a release branch or a tag, so their new guard steps are reviewed and tested
  as text but have not run. `tests.yml` has.
- **The transport guard is tested against a loopback server only.** It has not been tested against
  a hostile TLS endpoint, an intercepting proxy, or a DNS answer that changes between the check and
  the connection.
- **The zip limits trust the sizes the archive declares.** A member that lies about its size is
  caught while it is written, not before.
- **`pip-audit` has nothing to audit** because the project declares no runtime dependencies; it is
  not a clean bill of health for the tooling used to build and test.
- **The Docker and Podman containment jobs and the isolation job cannot run here** (no container
  engine), so the container-level containment claims rest on the committed evidence bundles, which
  were verified, and not on a fresh run.
- **The six real-model runs remain unrecorded at the artefact level.** `docs/REAL_MODEL_RUNS.md`
  states the result and marks every missing field NOT RECORDED. It is not evidence that can be
  re-verified; only a repeat can produce that.
- **Nothing was merged, tagged or released**, per the order.

## 7. What this branch does not claim

- It does not claim that SENTINEL resists prompt injection. The real-model result is negative.
- It does not claim a green pipeline beyond the run named above: run 53124594867 on `d62a1f4` is
  the evidence, and any later commit needs its own run.
- It does not claim a production security boundary. The five research boundaries in
  [docs/LIMITATIONS_AND_ROADMAP.md](docs/LIMITATIONS_AND_ROADMAP.md) stand, and section 6 there
  states the boundary of each fix.
- It does not claim the CI question is fully closed. Workflows run; the account's billing page
  was not readable from here, so why earlier reports believed billing had stopped is not
  established.
