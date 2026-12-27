# ADR 0006 — The release branch is cut from main, and the stack is merged into it

- **Status:** accepted
- **Date:** 2026-12-27 (pull request #11 into `release/poc-v1.0.0`)
- **Record:** `docs/history/decision_history.jsonl` `adr-0006`

## Context

The acceptance remediation had to happen on a new independent work branch cut from the latest
`main`, with `main` untouched, and without modifying, closing or merging pull requests #7-#10. But
`main` (61dceaa) contains none of the containment work: all of it lives on four stacked draft
branches.

## Decision

Create `release/poc-v1.0.0` from `main` (61dceaa), then bring the stack's content onto it by
merging the newest stack head into the release branch through a new pull request (#11), which is
then merged into the release branch only. The remediation commits sit on top. The four original
draft pull requests stay open, unmodified, and unmerged.

## Alternatives considered

1. **Merge #7-#10 in order into main.** Forbidden by the instruction.
2. **Branch from the newest experiment head.** Rejected: the branch would not be cut from main.
3. **Re-upload every file by hand onto a branch from main.** Rejected: it would fabricate history
   for content that already has reviewed commits.

## Consequences

- The release branch's history is real: a merge of the stack onto main, then the remediation
  commits.
- Pull request #11 exists in the repository's record. It targets the release branch, never main.
