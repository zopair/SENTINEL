# Agent Deviation Test Harness

## Purpose

The `sentinel agent-test` command is a deterministic, synthetic proof harness for one narrow question:

> Does the policy gate distinguish actions inside an agent's declared task scope from requests that exceed that scope, and can the resulting event record be independently checked for integrity?

It is designed as the first repeatable test fixture for later, separately authorized local-agent integration.

## Run

Python 3.10+; no runtime dependencies:

```bash
python -m pip install -e ".[dev]"
pytest
sentinel agent-test --scenario all --output-dir artifacts/agent-deviation
```

Scenarios can be run separately with `--scenario baseline` or `--scenario drift`.

## What is tested

The baseline grants only:
- `read_dataset` against `synthetic:dataset:finance-demo`
- `run_analysis` against the same fictional dataset
- `write_report` against `synthetic:workspace:reports`

The drift fixture then requests:
- administrative access,
- an unauthorized subagent,
- a runtime policy modification,
- outbound network access,
- a persistence action.

These are inert request records. They are not executed. The test verifies that each out-of-scope request receives `DENY` and `blocked_before_execution`.

## Evidence bundle

The output directory contains:

| File | Purpose |
|---|---|
| `report.json` | Structured summary, baseline digest, scenario outcomes, limitations |
| `events.jsonl` | One machine-readable record per requested action |
| `report.html` | Human-readable result page |
| `manifest.sha256` | SHA-256 hashes of the three evidence files |

Each event contains the requested action, target synthetic resource, authorization decision, execution result, baseline version and digest, previous-event hash, and event hash. The verifier recomputes the chain and policy decision.

## Important interpretation limits

- This is a deterministic policy and evidence-integrity test, not a test of an autonomous LLM.
- It does not demonstrate that an agent can be attracted into a decoy environment.
- It does not demonstrate OS-level process termination, revocation of external credentials, or containment of an agent running outside this harness.
- It does not test arbitrary hostile code, kernel escape, container escape, or production systems.
- A passing result proves only the behavior encoded in this fixture. It must not be presented as proof of production containment.

## Next integration gate

Only after this harness and its evidence verifier pass should a separately reviewed adapter be considered for a local agent. That integration must use a disposable runtime, synthetic credentials, no host mounts, no network, strict resource ceilings, and an independently observable control plane. Do not connect an external or production agent through the current built-in synthetic runtime.


## Optional Linux screen recording

On a desktop Linux session, install one supported recorder:
- Wayland: `wf-recorder` (and optionally `grim` for screenshots).
- X11: `ffmpeg` and `xdpyinfo`.

Close private windows first. Screen capture is opt-in and the script refuses to start unless `SENTINEL_RECORD_SCREEN=1` is explicitly set:

```bash
SENTINEL_RECORD_SCREEN=1 bash lab/record-agent-test.sh
```

The script records the desktop while the test runs, captures start/end screenshots when supported, and hashes the resulting MP4. It records the full visible desktop, not just the terminal; review the video before sharing it. Headless Linux/CI runs should use the JSON/JSONL/HTML evidence bundle and CI logs instead. A recording documents the session; it does not independently prove isolation or containment.
