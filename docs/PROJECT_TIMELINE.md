# SENTINEL project timeline

Every entry is tied to a commit, a pull request or a CI run that a reader can open. Times are as the
source records them, with the source's own offset. Where a date could not be established from a
source, the entry says **Not Available** instead of guessing.

The machine-readable form of this history is in `docs/history/` (`execution_history.jsonl`,
`incident_history.jsonl`, `decision_history.jsonl`), validated by `python scripts/validate_history.py docs/history`.

## Phase 0 — Engine (before this work)

The deterministic graph engine, the six policies, the statistics and the published 30-seed
comparison predate this timeline. The earliest commit reachable in this repository is
`git log --reverse | head -1`. Commit dates for that phase are **Not Available** in this document
because they were not re-derived here.

## Phase 1 — Agent deviation proof

| Item | Value |
|---|---|
| First commit | `64d2f3e` (2026-12-26 16:13:09 -05:00) "Add synthetic agent deviation evidence harness" |
| Head | `51a8601` (2026-12-26 16:40:04 -05:00) |
| Pull request | [#7](https://github.com/zopair/SENTINEL/pull/7) — draft, base `main` |
| CI | [run 52012612434](https://github.com/zopair/SENTINEL/actions/runs/52012612434) — all jobs green |
| Evidence | `artifacts/agent-deviation-proof/` |

## Phase 2 — Process containment

| Item | Value |
|---|---|
| Head | `0f8d9a7` (2026-12-26 17:34:30 -05:00) |
| Pull request | [#8](https://github.com/zopair/SENTINEL/pull/8) — draft |
| CI | [run 52018897928](https://github.com/zopair/SENTINEL/actions/runs/52018897928) — including `agent-process-containment-podman` |
| Evidence | `artifacts/agent-process-containment/` |

## Phase 3 — Verification hardening

| Item | Value |
|---|---|
| Head | `3bbdbc5` (2026-12-26 18:42:35 -05:00) |
| Pull request | [#9](https://github.com/zopair/SENTINEL/pull/9) — draft |
| CI | [run 52026565720](https://github.com/zopair/SENTINEL/actions/runs/52026565720), [run 52024556294](https://github.com/zopair/SENTINEL/actions/runs/52024556294) |
| Change | The verifier rebuilds criteria from events; twelve tamper cases; negative control |

## Phase 4 — Docker backends and the administrative probe

| Commit | Time | Purpose |
|---|---|---|
| `840372a` | 2026-12-26 19:14:28 -05:00 | Diagnose a fail-closed sandbox call (socket ownership) |
| `71d0987` | 2026-12-26 19:27:04 -05:00 | Pass the in-container uid to the remapped Docker run |
| `78e26fd` | 2026-12-26 19:31:37 -05:00 | Record the userns-remap result and what the handoff costs |
| `010f4d0` | 2026-12-26 20:06:29 -05:00 | Run a supervisor probe for administrative access |
| `3f08aff` | 2026-12-26 20:06:39 -05:00 | Ship the admin probe into the synthetic image |
| `30136ce` | 2026-12-26 20:06:52 -05:00 | Test the independent admin-access probe |
| `a03bf6f` | 2026-12-26 20:07:02 -05:00 | Explain the probe and why the supervisor holds root |
| `05369fc` | 2026-12-26 20:07:19 -05:00 | Regenerate the bundle with the admin probe (PR #10 head) |

Pull request [#10](https://github.com/zopair/SENTINEL/pull/10) — draft.
CI: [run 52031423636](https://github.com/zopair/SENTINEL/actions/runs/52031423636),
[run 52031923067](https://github.com/zopair/SENTINEL/actions/runs/52031923067),
[run 52035853693](https://github.com/zopair/SENTINEL/actions/runs/52035853693) (all green except the
by-design Docker no-remap job).

## Phase 5 — Final acceptance audit

| Item | Value |
|---|---|
| Date | 2026-12-27, 03:00-03:20 +02:00 |
| What | Read-only audit of the repository at `main` 61dceaa and the newest head `05369fc` |
| Result | Verdict CONDITIONAL ACCEPT; findings C1-C5; documentation gaps in section H |
| CI inspected | [run 52020565904](https://github.com/zopair/SENTINEL/actions/runs/52020565904) (main) |

## Phase 6 — Remediation and release readiness

| Item | Value |
|---|---|
| Release branch | [`release/poc-v1.0.0`](https://github.com/zopair/SENTINEL/tree/release/poc-v1.0.0), cut from `main` 61dceaa |
| Stack brought in | pull request [#11](https://github.com/zopair/SENTINEL/pull/11) merged into the release branch only |
| Remediation commit | `e9bc3a9` (2026-12-27 03:49:40 +02:00) |
| Draft pull request | [#12](https://github.com/zopair/SENTINEL/pull/12) — draft, base `main`, not merged |
| CI | [run 52040725651](https://github.com/zopair/SENTINEL/actions/runs/52040725651) |
| Change | Expected-failure harness for Docker without remap; CI commits its bundles; documentation, attribution and the readiness statement |

## Phase 7 — Documentation layer

The execution history, incident history, decision records, ADRs and the two documentation layers
were added on the same release branch. Their records are in `docs/history/` and
`docs/adr/`, indexed by [DOCUMENTATION_INDEX.md](DOCUMENTATION_INDEX.md).


## Phase 8 — Final backend-claim and version correction

| Item | Value |
|---|---|
| Correction commit | [a3638e2](https://github.com/zopair/SENTINEL/commit/a3638e2747bee998cc77a69b021ceeaba54f48c0) |
| CI | [run 52049594897](https://github.com/zopair/SENTINEL/actions/runs/52049594897) — seven jobs successful |
| Change | C-10 cgroup claims limited to Podman and Docker; C-10b RLIMIT claims stated for all four configurations; package and documentation version aligned at 1.0.0-rc.1 |
| Automated checks | Version-consistency test and backend-specific resource-claim test added |

The run executed against a3638e2. Its backend jobs persisted updated evidence bundles to the release branch, which advanced to b9abe7b (twelve commits beyond the tested commit). The later run [52049964520](https://github.com/zopair/SENTINEL/actions/runs/52049964520) is action_required, not a successful run. The current branch head is therefore not described as independently green.

## Phase 9 — Presentation and repository organization

A separate branch, presentation/enterprise-showcase, was created from the release branch head b9abe7b. Its scope is presentation, navigation, inventory and history documentation only. It does not merge into main, change AEGIS, create a release tag, or close the existing draft pull requests.
