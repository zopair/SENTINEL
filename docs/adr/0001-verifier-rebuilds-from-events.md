# ADR 0001 — The verifier rebuilds the verdict from the events

- **Status:** accepted
- **Date:** 2026-12-26 (commit 0f8d9a7, branch `experiment/agent-process-containment`)
- **Record:** `docs/history/decision_history.jsonl` `adr-0001`

## Context

The harness writes `report.json` next to a hash-chained `events.jsonl`. A hash chain proves that
the records were not altered after they were written. It does not prove that the verdict in
`report.json` follows from those records. A report could be internally consistent, correctly
hashed, and still claim a pass the events do not support.

## Decision

The verifier (`python -m sentinel.cli agent-containment-verify`) does not read the report's verdict
as evidence. It rebuilds each scenario's criteria and the overall verdict from `events.jsonl`
alone, using its own implementation of the criteria (`facts_from_events`, `criteria_for`, `rebuild`
in `sentinel/containment/evidence.py`), and then compares the stored report against that rebuild
(`_compare_with_report`). Any disagreement is an error that names the scenario and the criterion.

No criterion can be waived: the `applicable=` escape hatch was removed, so a criterion is either
satisfied by the recorded evidence or it fails.

## Alternatives considered

1. **Trust `report.json` and check only its hash.** Rejected: this makes the report the source of
   truth, and the agent that produced the run is the party being checked.
2. **Check only the hash chain.** Rejected: an unaltered but wrong record set is still wrong.

## Consequences

- Every criterion must be expressible from events alone.
- A bundle written by an older verifier can fail a newer one. This is intentional: the bundle is a
  claim about the current criteria, and stale bundles are regenerated rather than grandfathered.
- The negative control (a permissive run) must be detected as FAIL, which it is
  (`test_negative_control_is_detected_and_marked_fail`).
