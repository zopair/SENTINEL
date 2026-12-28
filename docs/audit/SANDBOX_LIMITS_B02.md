# B-02 report: output limits, process cleanup and resource ceilings

Finding: B-02 of [BASELINE_AUDIT.md](https://github.com/zopair/SENTINEL/blob/audit/baseline-phase-0/docs/audit/BASELINE_AUDIT.md)
(PR #17, `63d199b1`). Phase: P4, sandbox hardening. Branch: `p2/sandbox-limits`, cut from the
B-01 head `bd88fefe`. No merge, no tag, no release, `main` untouched.

Every number below is copied from a command whose output is quoted next to it. Where a number
was not produced by a run, the text says so.

## 1. What was examined

`sentinel/containment/sandbox.py` (the one launch path, `_run`, shared by the Bubblewrap, Podman
and Docker backends), `sentinel/containment/sandbox_entry.py` (the in-sandbox ceilings), the
`SandboxSpec` and `SandboxResult` contracts, the harness that consumes them, and the CI jobs that
run the containment proofs.

## 2. What was a problem

1. **Unbounded buffering.** `_run` called `communicate()`, which collects the child's whole output
   in the supervisor's memory, and cut each stream to 64 KiB afterwards, at the point of building
   the result. The documented limit was a presentation limit, not a resource limit.
2. **The stderr tail was not the tail.** Because the cut kept the head of each stream, the
   `stderr_tail` a failure report quotes was the last 800 characters of the first 64 KiB of the
   run, not of the run.
3. **Cleanup ran only on timeout.** The process group was killed when `communicate()` raised
   `TimeoutExpired`, and at no other exit. A child the agent started and did not wait for
   survived a successful run.
4. **A surviving child could invert the verdict.** A child that held the stdout pipe open kept
   `communicate()` waiting until the timeout, so a run that had finished its work was reported
   `timed_out`.
5. **Cleanup failures had no representation.** The kill was wrapped in `try/except OSError` that
   fell back to `process.kill()`; nothing recorded that the group kill had failed.

## 3. The tests, written first

`tests/test_sandbox_limits.py`, sixteen tests. On the code as it stood, with the reporting
surface added so the failures are behavioural rather than `AttributeError`, five of the eleven
tests that existed at that first run fail:

    $ pytest tests/test_sandbox_limits.py -o addopts="" -q     # _run restored from bd88fef
    FAILED test_output_flood_does_not_grow_supervisor_memory
    FAILED test_stderr_keeps_the_true_tail_and_is_capped
    FAILED test_no_child_survives_a_successful_run
    FAILED test_a_cleanup_error_does_not_lose_the_result
    FAILED test_the_output_cap_is_reported_with_the_result
    5 failed, 6 passed in 28.69s

The assertion messages are the defects:

    E  AssertionError: supervisor memory grew by 806232064 bytes
    E  assert 806232064 < ((64 * 1024) * 1024)
    E  assert False ... .endswith('FINAL-MARKER')          # stderr kept the head, not the tail
    E  AssertionError: SandboxResult(status='timed_out', ... stdout='finished')
    E  assert 'timed_out' == 'completed'                   # a finished run, held open by a child

Six of those eleven pass on the old code, and that is stated rather than hidden: the timeout path
did kill the group, a zero cap and a descriptor-count check already held, and the launcher's own
`NOFILE` and `CORE` limits were already applied in `preexec_fn`.

The arithmetic, so no reader has to work it out: eleven at the first run, five failing, six
passing. Five tests were added after that run, which is how eleven became sixteen:

- a signalled run is reported as failed rather than as a clean exit (item 7 of the instruction);
- the per-backend flag comparison behind the table in section 6, so that table is not an
  untested claim (items 9 and 10);
- a check that the run report carries the output, process-group and cleanup facts, so the
  reporting path cannot be dropped silently;
- the harness-level tail test, added on review: it runs a real flooding child through the harness
  and asserts that the signed 400-character `admin_access_probe` tail and the 800-character
  `sandbox.stderr_tail` end with the stream's last marker. It fails on the old code for the same
  reason the launcher test does, and it pins the two cuts where they are actually made;
- a guard against a collecting read returning under a different cap, added on review: the same
  256 MiB flood with a 16 MiB cap must still peak far below the stream size, so a refactor that
  collects first and truncates afterwards cannot hide behind the cap value.

The memory test itself was rewritten on review. It used to sample `VmHWM` before and after the run
inside pytest, and a delta against a high-water mark pytest had already raised can pass while the
run allocated freely. It now measures in a fresh interpreter, against that process's absolute peak.

## 3a. How the memory number is measured

The supervisor runs in a fresh interpreter, not inside pytest, because `VmHWM` is a monotonic
high-water mark: a delta taken in a process that has already peaked high can pass while the run
allocated freely.

The peak is sampled from outside, from `/proc/<pid>/status` field `VmHWM`, every 10 ms while the
helper process runs. `VmHWM` is that process's own high-water mark, which is exactly the question.
The process's own `ru_maxrss` is recorded too and not asserted on: on this kernel it read higher
than `VmHWM` for the same run (26.67 MiB against 18.41 MiB), so it is not a clean measure of what
the supervisor itself held. The child writes 256 MiB to stdout in 1 MiB blocks.

Measured at the head this report describes:

| Cap | Written | Retained | Baseline RSS | Sampled peak | Old code, sampled peak |
|---|---|---|---|---|---|
| 65,536 bytes (default) | 256 MiB | 65,536 B | 17.48 MiB | 18.41 MiB | 786.49 MiB |
| 16,777,216 bytes | 256 MiB | 16,777,216 B | 17.55 MiB | 50.45 MiB | 802.40 MiB |

The old-code column is the same measurement with `_run` restored from `bd88fefe`. The tests assert
bounds, not these values: under 64 MiB sampled peak with the default cap, and under 96 MiB with the
16 MiB cap. The numbers are one machine's; the bounds are what CI checks.

One implementation detail belongs here because it affects the peak: the reader fills one reused
64 KiB buffer with `os.readv` for every chunk instead of allocating a new bytes object per read. A
256 MiB stream is 4,096 reads, and a per-read allocation churns the allocator for no reason.

## 3b. What the cap bounds, and what it does not

Precisely: the cap bounds what the supervisor **retains** per stream, not every byte it touches.
During a read it holds one reused 64 KiB buffer per stream, and the retained bytes are decoded to a
string of at most the cap. So a run's supervisor memory is bounded by roughly the cap plus that
buffer plus the interpreter, which the table above shows: an 18.41 MiB sampled peak against a
17.48 MiB baseline with the default cap. It is not true that memory never exceeds the cap, and
this report does not claim it.

## 4. The fix

- **Bounded read.** Each stream is read by `_StreamReader` in 64 KiB chunks through `select`,
  keeping at most `SandboxSpec.output_cap_bytes` (default 65536): the head for stdout, because the
  agent's own summary is parsed from the start of it, and the true tail for stderr, because that is
  what a failure report needs. Bytes beyond the cap are read and discarded, so the child never
  blocks on a full pipe and the supervisor retains at most the cap per stream. What is not bounded
  by the cap is the transient chunk being read; section 3b states both.
- **The cap is reported.** `SandboxResult` carries `stdout_bytes`, `stderr_bytes`,
  `stdout_truncated` and `stderr_truncated`, and the run's facts carry an `output` block with the
  cap and both counts. A truncated stream can no longer look like a complete one.
- **Cleanup on every exit path.** The run's own process group is killed after `wait()` returns,
  whether the run succeeded, failed or timed out. `start_new_session=True` makes the child the
  leader of a new session and group, so its pid is the group id; the supervisor's own group is
  refused rather than signalled.
- **Zombies are not survivors.** `_live_group_members` reads `/proc/<pid>/stat` and counts only
  processes whose state is not `Z`. A killed descendant whose parent is gone can linger as a
  zombie until a reaper collects it; it holds no CPU, memory or descriptors, and reporting it as a
  surviving process would be a false finding. The run's facts record `surviving_pids` either way.
- **Cleanup errors are recorded, not raised.** A failed group kill goes into
  `facts["process_group"]["cleanup_error"]` and `facts["cleanup_errors"]`, the direct child is
  killed as a fallback, and the result is returned.
- **No interface change for callers.** `_run(argv, spec, backend)` keeps its signature and
  `SandboxResult` keeps its field order, with the new fields defaulted, so the three backends and
  the harness needed no change beyond reporting the new facts.

## 5. The tests, after

    $ pytest tests/test_sandbox_limits.py -o addopts="" -q
    16 passed in 8.85s

    $ pytest -o addopts="" -q                                  # full suite at this branch
    419 passed in 95.20s (0:01:35)

That is 403 tests before this change set and 16 new ones, the five additions listed in section 3
included. Numbers are locally measured; the CI `tests` job runs the same suite.

## 6. What each backend enforces, and what it does not

This is the answer to item 9 and item 10 of the B-02 instruction, and it is deliberately not one
statement:

| Ceiling | Bubblewrap | Podman | Docker |
|---|---|---|---|
| CPU time, address space, process count, descriptors | `RLIMIT_*` applied inside the sandbox by `sandbox_entry.py` | the same `RLIMIT_*` inside the sandbox, plus `--cpus`, `--memory`, `--pids-limit` | the same `RLIMIT_*` inside the sandbox, plus the same container flags |
| Output cap | the supervisor's bounded read (this change) | the same | the same |
| cgroup accounting | none | yes, by the container runtime | yes, by the container runtime |
| What it is not | not a cgroup boundary; the ceilings are per-process rlimits | a rootless runtime is not the same claim as a rootful one | rootful by default; a separate claim, and the userns-remap bundle is published as a failure |

No backend is claimed to provide the same enforcement as another. The `describe()` strings each
backend already publishes state its own controls and its own `not_provided` list; this change adds
no equivalence claim and removes none.

## 7. What is still not covered

- A process that leaves the run's session with `setsid` is outside the group and is not killed.
  The run's facts would show the group empty while that process lives. Closing it needs a cgroup
  or a PID-namespace kill, which is a backend capability, not a Python one.
- The cap bounds what the supervisor keeps; it does not throttle the agent's write rate. A
  flooding agent still consumes its own CPU until the timeout or its CPU ceiling stops it.
- The output facts are properties of the run report, not of the signed evidence record: the 2.1
  and 2.2 `sandbox_process` event keeps its frozen fields. Adding them to the evidence would be a
  schema change, which this phase does not make.
- The Docker userns-remap bundle remains a published failure; nothing here changes that verdict.

## 8. Findings

- **Closed:** B-02 (unbounded buffering, the head-only stderr cut, cleanup only on timeout, no
  representation of a cleanup failure).
- **Open, recorded here:** session escape by `setsid` (above); output facts not in the signed
  record (above).
- **Not touched:** B-03 to B-07. They belong to their own phases.

## 9. Effect on the specification and compatibility

None. No schema file, event shape, verifier or evidence bundle changes. The published bundles keep
their bytes; the harness report gains three keys under `sandbox` (`output`, `process_group`,
`cleanup_errors`) that are not part of the signed record.

## 10. CI

**The run for this head.** Run 52184017694 at `ab42f80b7e389d54c7742a48f77946c07458f651`, 9 jobs:
8 success and 1 skipped (`commit-gen2-evidence`). It includes the `sandbox-limits` job, which runs
`tests/test_sandbox_limits.py` on every push and pull request, and the four containment jobs, which
run the real backends. From that run's job logs: the `tests` job reports `419 passed in 100.92s
(0:01:40)` and the `sandbox-limits` job reports `16 passed in 10.97s`.

**Historical runs, kept so the record shows how this head was reached.** Run 52174759942 at
`f85965c9` was the first green run of the job set, before the harness-level tail test and the
outside-sampled measurement; it is not the run that verifies the final head. Run 52173714301 at
`70020c58` failed in the new job, and run 52182510030 at `b1cdfb8` failed the memory assertions,
both for reasons recorded below. Neither is deleted from this record.

The `sandbox-limits` job failed on its first run: it installed only `pytest` and invoked the
console script, so the repository root was not on `sys.path` and the import of `sentinel` failed
before any test ran (`ModuleNotFoundError: No module named 'sentinel'`, run 52173714301). The job
now installs the project the way the other jobs do and runs `python -m pytest`. No test was changed
to make the job pass.

The memory assertions then failed once, at 269,672,448 bytes on the runner, because the reader was
allocating a new 64 KiB object per read; section 3a records the change to a reused buffer and the
outside-sampled measurement.

## 11. Links

- Branch: `p2/sandbox-limits`, cut from `bd88fefe`.
- Pull request: [#19](https://github.com/zopair/SENTINEL/pull/19), against `p1/read-effect-truth`,
  draft, not merged.
- CI for this head: https://github.com/zopair/SENTINEL/actions/runs/52184017694
  (head `ab42f80b7e389d54c7742a48f77946c07458f651`)
- Baseline: PR #17, `63d199b1`.
