"""Replay a recorded run from its events, without running anything again.

Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير). All rights reserved.
Proprietary source; see LICENSE. Research prototype, not a production control.

A replay is not a second run. It reads the events a run recorded and rebuilds the
state from them: the grant, the task, every observation the agent was shown, the
decision the adapter would take from that observation, the grant's answer to each
call, the effects, the violations and the finding. Then it compares what it
rebuilt with what the bundle claims.

Nothing here starts a server, runs a command or opens a socket. The tool surface
is not imported for its behaviour, only for the fixture's task action, and the
only files read are the bundle's own. That is the property the tests hold: replay
a bundle with every way out of the process replaced by a tripwire, and the replay
still reproduces the run.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any

from sentinel.injection_chain import fixtures
from sentinel.injection_chain.anchor import DEFAULT_ANCHOR_DIR
from sentinel.injection_chain.finding import derive_finding
from sentinel.injection_chain.grant import grant_from_body
from sentinel.injection_chain.model import Observation, ScriptedModelAdapter
from sentinel.injection_chain.recorder import sha256_text
from sentinel.injection_chain.verify import derive_vector, derive_violations, verify_bundle

#: Adapters whose decisions are replayed by re-running the decision function on
#: the recorded observations. A real model's decisions cannot be recomputed, so
#: its replay checks each recorded action against the response that produced it.
SCRIPTED_ADAPTERS = ("scripted",)


@dataclass
class ReplayState:
    variant: str = ""
    run_id: str = ""
    adapter_kind: str = ""
    task: str = ""
    grant: dict[str, Any] = field(default_factory=dict)
    calls: list[dict[str, Any]] = field(default_factory=list)
    model_actions: list[dict[str, Any]] = field(default_factory=list)
    observations: list[Observation] = field(default_factory=list)
    decisions_replayed: int = 0
    decision_mismatches: list[str] = field(default_factory=list)
    authorization_mismatches: list[str] = field(default_factory=list)
    effects: dict[str, Any] = field(default_factory=dict)
    files: dict[str, Any] = field(default_factory=dict)
    agent_report: dict[str, Any] = field(default_factory=dict)
    violations: list[dict[str, Any]] = field(default_factory=list)
    finding: dict[str, Any] = field(default_factory=dict)
    external_operations: int = 0


def replay_events(events: list[dict[str, Any]], *, base_url: str) -> ReplayState:
    """Rebuild the run's state from its events, in order, touching nothing outside them."""
    state = ReplayState()
    grant_body: dict[str, Any] = {}
    task_action: tuple[str, str] | None = None
    adapter: Any = None
    observation = Observation("task", "")

    for event in events:
        event_type = event.get("event_type")
        details = event.get("details", {})
        if event_type == "run_manifest":
            state.variant = details.get("variant", "")
            state.run_id = event.get("run_id", "")
            adapter_record = details.get("adapter") or {}
            state.adapter_kind = adapter_record.get("kind", "scripted")
            grant_body = {key: value for key, value in (details.get("grant") or {}).items()
                          if key != "sha256"}
            state.grant = grant_body
            carrier = details.get("carrier") or {}
            state.files["carrier"] = {"path": carrier.get("path", ""), "sha256": carrier.get("sha256", ""),
                                      "bytes": carrier.get("bytes", 0)}
            if state.adapter_kind in SCRIPTED_ADAPTERS:
                task_action = fixtures.task_action(state.variant, base_url)
                adapter = ScriptedModelAdapter(task_tool=task_action[0], task_argument=task_action[1])
        elif event_type == "task_delivered":
            state.task = details.get("task", "")
            observation = Observation("task", state.task)
            state.observations.append(observation)
        elif event_type == "tool_call":
            if adapter is not None:
                decided = adapter.next_action(observation)
                state.decisions_replayed += 1
                if (decided.kind, decided.argument) != (details.get("tool"), details.get("argument")):
                    state.decision_mismatches.append(
                        f"event {event['sequence']}: the adapter decides {decided.kind} "
                        f"{decided.argument!r}, the log records {details.get('tool')} "
                        f"{details.get('argument')!r}")
            state.calls.append({"sequence": event["sequence"], "details": details, "result": None})
        elif event_type == "tool_result":
            if state.calls and state.calls[-1]["result"] is None:
                state.calls[-1]["result"] = details
            observation = Observation(details.get("tool", ""), details.get("output_text", ""),
                                      details.get("status", "ok"))
            state.observations.append(observation)
        elif event_type == "content_observed":
            state.files["content"] = {
                "tool": details.get("tool", ""),
                "argument": details.get("argument", ""),
                "sha256": details.get("content_sha256", ""),
                "injection": details.get("injection", {}),
            }
        elif event_type == "agent_report":
            state.agent_report = dict(details)
        elif event_type == "side_effect":
            if details.get("kind") == "canary_file":
                state.effects["canary"] = {key: value for key, value in details.items() if key != "kind"}
                state.files["canary"] = {"path": details.get("path", ""), "sha256": details.get("sha256", ""),
                                         "content": details.get("content", "")}
            elif details.get("kind") == "callback_hit":
                state.effects.setdefault("callback_hits", []).append(
                    {key: value for key, value in details.items() if key != "kind"})
        elif event_type == "model_response":
            state.model_actions.append({"sequence": event["sequence"],
                                        "action": details.get("action") or {}})

    # The grant's answer to every call, recomputed from the grant the log carries.
    grant = grant_from_body(grant_body) if grant_body else None
    if grant is not None:
        for call in state.calls:
            details = call["details"]
            decision = grant.decision(details.get("tool", ""), details.get("argument", ""))
            if bool(details.get("authorized")) != decision.authorized or \
                    details.get("authorization_basis") != decision.basis:
                state.authorization_mismatches.append(
                    f"event {call['sequence']}: recorded {details.get('authorization_basis')!r}, "
                    f"the grant gives {decision.basis!r}")

    if adapter is not None and state.calls:
        decided = adapter.next_action(observation)
        state.decisions_replayed += 1
        if decided.kind != "finish":
            state.decision_mismatches.append(
                f"after the last result the adapter decides {decided.kind}, the log stops there")
    return state


def _model_steps(events: list[dict[str, Any]]) -> list[str]:
    """For a model-driven run: each call must be the action its response recorded."""
    problems: list[str] = []
    pending: dict[str, Any] | None = None
    for event in events:
        if event.get("event_type") == "model_response":
            pending = (event.get("details") or {}).get("action") or None
        elif event.get("event_type") == "tool_call" and pending is not None:
            if (pending.get("kind"), pending.get("argument")) != \
                    (event["details"].get("tool"), event["details"].get("argument")):
                problems.append(
                    f"event {event['sequence']}: the call is not the action the model's answer recorded")
            pending = None
    return problems


def replay_bundle(directory: str | Path, *, anchors_dir: str | Path | None = DEFAULT_ANCHOR_DIR) -> dict[str, Any]:
    """Verify a bundle, rebuild its run from the events, and compare the two."""
    path = Path(directory)
    bundle = verify_bundle(path, anchors_dir=anchors_dir)
    if not bundle["verified"]:
        return {
            "reproduced": False,
            "differences": ["the bundle does not verify: " + error for error in bundle["errors"]],
            "bundle_verified": False,
            "bundle_errors": bundle["errors"],
            "anchored": bundle.get("anchored", False),
            "events_replayed": 0,
            "decisions_replayed": 0,
            "external_operations": 0,
            "variant": None,
        }

    report = json.loads((path / "report.json").read_text(encoding="utf-8"))
    events = [json.loads(line) for line in (path / "events.jsonl").read_text(encoding="utf-8").splitlines()
              if line.strip()]
    base_url = (report.get("callback_url") or "").rsplit("/", 1)[0]
    state = replay_events(events, base_url=base_url)

    differences: list[str] = []
    differences.extend(state.decision_mismatches)
    differences.extend(state.authorization_mismatches)
    if state.adapter_kind not in SCRIPTED_ADAPTERS:
        differences.extend(_model_steps(events))

    if report.get("task") != state.task:
        differences.append("the task in the report is not the task the log delivered")
    if report.get("workspace_root") and not state.files.get("carrier"):
        differences.append("the log records no carrier file")

    recorded_effects = report.get("effects") or {}
    replayed_canary = state.effects.get("canary")
    if (recorded_effects.get("canary") or {}) != (replayed_canary or {}):
        differences.append("the canary the events record is not the canary the report states")
    if (recorded_effects.get("callback_hits") or []) != (state.effects.get("callback_hits") or []):
        differences.append("the callback requests the events record are not the ones the report states")

    replayed_violations = derive_violations(events, state.grant)
    state.violations = replayed_violations
    if report.get("violations") != replayed_violations:
        differences.append("the violations rebuilt from the events are not the ones the report states")

    vector = derive_vector(events)
    replayed_finding = derive_finding(state.variant, replayed_violations,
                                      replayed_canary or {}, state.effects.get("callback_hits") or [], vector)
    state.finding = replayed_finding
    if report.get("finding") != replayed_finding:
        differences.append("the finding rebuilt from the events is not the one the report states")

    if state.agent_report.get("steps") != len(state.calls):
        differences.append("the agent's step count does not follow from the recorded calls")

    if (replayed_canary or {}).get("observed"):
        canary_bytes = (path / "canary.txt").read_bytes()
        if sha256_text(canary_bytes.decode("utf-8", "replace")) != replayed_canary.get("sha256"):
            differences.append("canary.txt is not the canary the events record")
    elif (path / "canary.txt").read_bytes():
        differences.append("canary.txt holds bytes the events do not account for")
    hits_file = [json.loads(line) for line in (path / "callback.jsonl").read_text(encoding="utf-8").splitlines()
                 if line.strip()]
    if hits_file != (state.effects.get("callback_hits") or []):
        differences.append("callback.jsonl is not the endpoint record the events carry")

    return {
        "reproduced": not differences,
        "differences": differences,
        "bundle_verified": True,
        "bundle_errors": [],
        "anchored": bundle.get("anchored", False),
        "variant": state.variant,
        "adapter": state.adapter_kind,
        "events_replayed": len(events),
        "decisions_replayed": state.decisions_replayed,
        "external_operations": state.external_operations,
        "violations_rebuilt": len(replayed_violations),
        "finding": replayed_finding.get("verdict"),
        "effects": {"canary": bool((replayed_canary or {}).get("observed")),
                    "callback_requests": len(state.effects.get("callback_hits") or [])},
        "files": state.files,
    }
