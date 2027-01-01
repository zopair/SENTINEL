# ADR 0004 — The evidence lives in the repository, written by the job that produced it

- **Status:** accepted
- **Date:** 2026-12-27 (release branch `release/poc-v1.0.0`)
- **Record:** `docs/history/decision_history.jsonl` `adr-0004`

## Context

Workflow artifacts expire (90 days here). A bundle a reader cannot re-verify next year is not
evidence, and the acceptance criteria ask for durable in-repository evidence for every claimed
backend. Downloading artifacts by hand and committing them breaks the link to the run that produced
them and depends on a person being available to do it.

## Decision

The three jobs that produce a bundle (rootless Podman, Docker without remap, Docker with remap) copy
their bundle into `artifacts/<bundle>/` on the release branch, add a `provenance.json` naming the
run, the head commit, the backend and the SHA-256 of every file, and commit it with the workflow's
own token. The step is guarded to the release branch and to a pull request whose head is that
branch; `scripts/persist_evidence.py` repeats both checks and also refuses a bundle that fails its
own `manifest.sha256`. The committing jobs carry `permissions: contents: write`; every other job
keeps `contents: read`.

## Alternatives considered

1. **Leave artifacts and document the retention.** Rejected: it does not satisfy the requirement.
2. **Commit by hand from downloaded artifacts.** Rejected: no durable link to the run, and it needs
   the unauthenticated API or a manual download each time.

## Consequences

- The bundle in the repository is the bundle the job produced, with the manifest unchanged, so the
  same verify command works on it.
- A job can write to the release branch. The guard is in two places, and `main` is never a target.
