# ADR 0002 — Four backends, four separate claims

- **Status:** accepted
- **Date:** 2026-12-26 (branch `experiment/containment-docker-backend`, pull request #10)
- **Record:** `docs/history/decision_history.jsonl` `adr-0002`

## Context

The containment harness can run on bubblewrap, on rootless Podman, and on Docker in two
configurations (with and without `userns-remap`). The isolation each one provides is not the same,
and the difference is not cosmetic: rootful Docker without `userns-remap` cannot give the sandbox a
separate user namespace, so the verifier correctly refuses to mark that run isolated.

## Decision

Four backends, four jobs, four bundles, four statements. No result is carried from one backend to
another, and no document reports a single containment number that stands for all of them.

## Alternatives considered

1. **One containment result.** Rejected: it would either overstate Docker-without-remap or
   understate the other three.
2. **Two claims (rootless and rootful).** Rejected: the two Docker configurations differ in a
   criterion, and merging them hides that.

## Consequences

- A reader must look at the backend they care about.
- The Docker-without-remap result is a finding, not a failure of the project: seven of eight
  scenarios pass and the eighth is missing, with the verifier saying so.
