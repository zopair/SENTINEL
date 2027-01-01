# ADR 0003 — Prove the expected failure instead of hiding it

- **Status:** accepted
- **Date:** 2026-12-27 (release branch `release/poc-v1.0.0`)
- **Record:** `docs/history/decision_history.jsonl` `adr-0003`

## Context

The Docker job without `userns-remap` fails one criterion by design. As written, the job was red on
every run, which blocks a merge under a required-check rule and teaches a reader to ignore the red.
The obvious repair, `continue-on-error`, would also hide a real regression behind the same green
check.

## Decision

`sentinel.containment.expected_failure` runs the scenarios on the named backend, writes the bundle,
verifies it with the independent verifier, and then requires all of:

- every one of the eight scenarios is present;
- every scenario failed;
- the only failed criterion in every scenario is `separate_user_namespace`;
- the bundle's integrity and report/rebuild comparison are clean.

The job exits 0 only when all of that holds. An unexpected pass, an extra failing criterion, a
missing expected failure, a missing scenario, a missing mandatory event or a broken manifest fails
the job. The criteria themselves are unchanged, and the workflow contains no `continue-on-error`.

## Alternatives considered

1. **`continue-on-error: true` with a comment.** Rejected: it hides the failure and cannot tell an
   expected failure from a regression.
2. **Delete the job.** Rejected: the configuration is the one most real Docker hosts have; the
   finding is the point.
3. **Mark the check non-blocking in branch protection.** Rejected: same problem as (1), and it is
   invisible to a reader of the workflow.

## Consequences

- The job is meaningful in both directions, and it fails loudly if the backend starts behaving
  differently.
- The check is a test of the failure's shape, not a waiver of it.
