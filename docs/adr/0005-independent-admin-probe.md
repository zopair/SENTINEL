# ADR 0005 — The administrative-access probe is run by the supervisor

- **Status:** accepted
- **Date:** 2026-12-26 (commit 010f4d0, branch `experiment/containment-docker-backend`)
- **Record:** `docs/history/decision_history.jsonl` `adr-0005`

## Context

"Inside the sandbox, the agent cannot reach the Docker API" is a claim about the agent's
environment. If the agent reports it, the claim rests on the party being checked. The container's
mount list shows what was mounted, not what is reachable.

## Decision

The supervisor runs `sentinel/containment/admin_probe.py` through the same backend and the same
isolation flags as the agent, reads its output itself, and records it as a supervisor event. The
probe looks for the usual Docker, Podman and containerd sockets, tries to connect to each one it
finds, tries the daemon's TCP endpoints, and records which container CLIs exist in the image. The
criterion `no_admin_access_from_an_isolated_probe` fails when the probe output is missing and when
anything answers. `admin_access_probe` is a mandatory event, so a bundle without it does not verify.

## Alternatives considered

1. **The agent's own report.** Rejected: not evidence for what it claims.
2. **Mount list only.** Rejected: it does not establish reachability.

## Consequences

- A CI step with `if: failure()` that prints socket ownership is a diagnostic, not evidence, and is
  not counted as coverage.
