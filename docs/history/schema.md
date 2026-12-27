# History record schema

Three append-only JSONL files record what happened, what went wrong and what was decided.
Each line is one JSON object. The field set is fixed; a record that does not validate is
rejected by `python scripts/validate_history.py`.

## Common fields (every record, every file)

| Field | Type | Meaning |
|---|---|---|
| `record_id` | string, `^[a-z]+-[0-9]{4}$` | Stable identifier, unique within its file. Prefix is `exec`, `inc` or `adr`. |
| `timestamp` | string | ISO 8601 with an explicit offset, e.g. `2026-12-27T03:53:07+02:00`. `"Not Available"` when the source does not carry a time. |
| `phase` | string | One of `engine`, `phase-one-deviation`, `phase-two-containment`, `hardening`, `docker-backends`, `remediation`, `release-readiness`. |
| `summary` | string, 1-400 chars | What happened, in one sentence. |
| `source_url` | string | The primary source a reader can open. `"Not Available"` when no source exists. |
| `recorded_at` | string | When this record was written (ISO 8601 with offset). |
| `supersedes` | string or null | `record_id` this record corrects. Corrections are new records; nothing is edited silently. |

## `execution_history.jsonl`

Adds: `environment` (`local`, `github-actions`, `bubblewrap`, `podman`, `docker`, `docker-userns-remap`),
`command`, `purpose`, `result` (`success`, `failure`, `expected-failure`, `not-available`),
`tests` (array of strings), `files` (array of paths), `commit` (SHA or `"Not Available"`),
`commit_url`, `ci_run_url`, `ci_job`, `evidence` (array of paths or URLs), `tool_versions` (object).

## `incident_history.jsonl`

Adds: `severity` (`low`, `medium`, `high`), `symptom`, `cause` (`"Not Independently Verified"` when the cause
was never established from a source), `detection`, `resolution`, `resolved` (boolean).

## `decision_history.jsonl`

Adds: `decision`, `alternatives` (array), `rationale`, `consequences`, `adr` (path to the ADR, or `null`).

## Rules

1. No invented history. A field the source cannot fill is `"Not Available"`, and a cause that was never
   established is `"Not Independently Verified"`.
2. No silent replacement: a correction is a new record whose `supersedes` names the old `record_id`.
3. `record_id` is unique per file; the validator fails on a duplicate.
4. Every record carries a `source_url` or the literal `"Not Available"`.
