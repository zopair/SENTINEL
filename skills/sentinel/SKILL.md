---
name: sentinel
description: 'Run and verify SENTINEL, a bounded synthetic cyber-deception research lab and an evidence-verification toolkit for AI agent execution. Use when asked to run SENTINEL experiments, compare its six exploration policies on matched seeds, evaluate its scripted agent profiles, run or verify the sandboxed agent containment proof, or independently verify a saved SENTINEL evidence bundle.'
license: LicenseRef-Proprietary
---

# SENTINEL

SENTINEL is a Python research prototype with two tracks: a bounded synthetic cyber-deception lab, and verifiable evidence for AI-agent process containment. A synthetic agent runs inside a sandbox backend, its actions are recorded as signed events, and two independent verifiers rebuild the verdict from those events.

## When to use this skill

- Run one synthetic deception experiment, or a matched-seed comparison of the six policies.
- Evaluate the scripted agent profiles.
- Run the sandboxed agent containment proof, or verify the bundle it produced.
- Independently verify a SENTINEL evidence bundle already committed to the repository.

## Prerequisites

- Python 3.10 or later.
- Install from a source checkout: `python -m pip install -e ".[dev]"`. That installs the `sentinel` command; `python -m sentinel.cli` runs the same CLI. The runtime itself has no third-party dependencies.
- Containment commands need a sandbox backend: rootless Podman, Docker, or bubblewrap. The CLI picks a backend it finds; when none is available it prints a JSON error listing the candidates it checked and exits 1.

## Commands

Every command and flag below is defined in `sentinel/cli.py`.

### `sentinel run`

`sentinel run --seed 7 --steps 20 --policy adaptive`

Explores one synthetic deception graph and prints one JSON object. Flags: `--seed` (default 7), `--steps` (20), `--max-nodes` (64), `--max-depth` (8), `--branching-factor` (3), `--policy` (`baseline`, `static_decoy`, `random_walk`, `greedy`, `bfs`, `dfs`, `adaptive`; `baseline` is an alias for `bfs`).

### `sentinel compare`

`sentinel compare --seeds 1 2 3 --steps 20`

Compares the six policies on matched seeds. Flags: `--seeds` (default: seeds 0 to 29), `--steps` (20), `--max-nodes` (64), `--max-depth` (8), `--branching-factor` (3), `--jsonl`.

### `sentinel profiles`

`sentinel profiles --seeds 7 17 27`

Evaluates the scripted synthetic agent profiles. Flags: `--seeds` (default 7 17 27), `--steps` (12), `--max-nodes` (64), `--max-depth` (8).

### `sentinel labyrinth`

`sentinel labyrinth --seed 7 --steps 20`

Runs an adaptive labyrinth session driven by the action list. Flags: `--seed`, `--steps`, `--max-nodes`, `--max-depth`, `--branching-factor`, and `--actions` with any of `inspect follow enumerate verify collect wait` (default `inspect follow verify enumerate`).

### `sentinel agent-test`

`sentinel agent-test --scenario all`

Runs the synthetic agent-deviation authorization tests and writes an evidence bundle. Flags: `--scenario` (`all`, `baseline`, `drift`), `--output-dir` (default `artifacts/agent-deviation`), `--run-id`.

### `sentinel agent-verify`

`sentinel agent-verify --evidence-dir artifacts/agent-deviation-proof`

Independently verifies a saved deviation evidence bundle. `--evidence-dir` is required.

### `sentinel agent-containment`

`sentinel agent-containment --scenario all --output-dir artifacts/agent-process-containment --force`

Runs the sandboxed containment proof. Flags: `--scenario` (`all` or one of `baseline`, `drift`, `bypass`, `replay`, `invalid_messages`, `broker_failure`, `broker_timeout`, `resource_limits`), `--output-dir`, `--backend` (`podman`, `docker`, `bubblewrap`; default: the first backend found), `--run-id`, `--gen2-output-dir`, `--gen2-schema-version` (`2.0` or `2.1`, default `2.1`), `--force` to regenerate into a directory that already holds a published bundle, and `--negative-control` to run with a deliberately permissive broker, where the result must be FAIL.

### `sentinel agent-containment-verify`

`sentinel agent-containment-verify --evidence-dir artifacts/agent-process-containment`

Rebuilds the containment verdict from the recorded events. `--evidence-dir` is required.

### `sentinel web`

`sentinel web --port 8765`

Serves the interactive research lab on IPv4 loopback only. `--port` defaults to 8765; the page is served at `http://127.0.0.1:8765/`.

## Reading the JSON output

- `run`: one object with `policy`, `config`, `metrics` and `events[]`. Each event has `sequence`, `event_type`, `node_id`, `depth` and `detail`. `metrics.real_asset_exposure` is 0 by construction of the in-memory model.
- `profiles`: `schema_version`, `experiment`, `seeds`, `limits` and `runs[]`; each run carries `seed`, `profile`, `metrics`, `behavior` and `status`.
- `compare`: `schema_version` (`2.0`), `experiment`, `seeds`, `seed_count`, `recommended_minimum_seeds` (30), a plain-language `statistical_method`, `runs[]` (`seed`, `policy`, `metrics`, `events`), `summary` (per policy and metric: `mean`, `ci95_low`, `ci95_high`, `sd`), `paired_difference_vs_static_decoy`, `paired_tests_vs_static_decoy` and `limitations`. With `--jsonl` the same result is printed as JSON Lines: `record_type: "event"` per event, one `record_type: "run_summary"` per run, and a final `record_type: "experiment_summary"`.
- `agent-test` and `agent-containment`: `overall_passed`, the per-scenario results and `evidence_directory`; `agent-containment` also reports `backend` and `control_mode`.
- `agent-verify` and `agent-containment-verify`: the verification report (`checked_event_records`, `checked_files`, `errors`, plus `checked_scenarios` and `rebuilt` for containment). Both exit non-zero when the result is not verified, so read the exit code alongside the JSON.

## Limits, as the repository states them

Taken from `docs/WHAT_IT_PROVES.md`, `docs/LIMITATIONS_AND_ROADMAP.md` and the README:

- It does not show that any real attacker or AI agent is deceived, slowed or detected.
- In the published 30-seed comparison the Adaptive heuristic was not distinguishable from the Static Decoy control; the result is null.
- `real_asset_exposure = 0` is an invariant of the in-memory model, not a measurement of any real system.
- The containment fixtures are tests, not proof of escape-proof isolation. They cover a synthetic agent under the recorded flags on the recorded backend, not a kernel or runtime escape.
- The supervisor is still the trust root, the recorder's lifecycle is still controlled by the supervisor, and there is no hardware-backed or external attestation.
- The Ed25519 implementation is pure Python and not established as constant-time; it is research code, not a production cryptographic boundary.
- Scripted profiles are not learning agents, and results do not generalize beyond them.
- It is not a security boundary, a honeypot, or a production control.

## Gotchas

- **`--force` is required to regenerate into a directory that already holds a published bundle**; without it the write is refused.
- **Rootful Docker without `userns-remap` fails all eight scenarios on exactly one criterion**, `separate_user_namespace`. That is the recorded expected shape for that configuration, not a regression.
- **`compare` with the default 30 seeds runs a 10,000-permutation test per comparison**; keep the seed list short while iterating.
- **`sentinel web` binds to IPv4 loopback only**; it is not meant to be exposed.
- **Exit codes carry the verdict** for `agent-test`, `agent-verify`, `agent-containment` and `agent-containment-verify`; a non-zero exit means the run or the verification did not pass.

Do not connect this prototype to production networks, real credentials, customer data or live endpoints.
