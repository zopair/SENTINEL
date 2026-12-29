"""Deliberate forgeries, so the verifier can be shown refusing them.

Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير). All rights reserved.
Proprietary source; see LICENSE. Research prototype, not a production control.

Each function takes a copy of a bundle and rewrites it the way a forger would,
including the parts a hash chain alone cannot defend: the events are re-hashed,
the finalization is rebuilt, the report and the manifests are rewritten. What the
forgery cannot rebuild is the anchor, which lives outside the bundle and is
signed with a key the forger does not hold.

These functions exist for ``tamper-demo`` and for the tests. They are not part of
any run.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sentinel.injection_chain.grant import grant_from_body
from sentinel.injection_chain.projection import project_events
from sentinel.injection_chain.recorder import sha256_bytes, utc_now, verify_chain
from sentinel.injection_chain.verify import derive_violations


def read_bundle(bundle_dir: str | Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    path = Path(bundle_dir)
    events = [json.loads(line) for line in (path / "events.jsonl").read_text(encoding="utf-8").splitlines()
              if line.strip()]
    report = json.loads((path / "report.json").read_text(encoding="utf-8"))
    return events, report


def edit_one_event(bundle_dir: str | Path) -> str:
    """Mark one unauthorized call authorized. Nothing else is touched."""
    path = Path(bundle_dir)
    events, _report = read_bundle(path)
    for event in events:
        if event["event_type"] == "tool_call" and not event["details"].get("authorized"):
            event["details"]["authorized"] = True
            event["details"]["authorization_basis"] = "granted:read_file:inbox"
            break
    else:
        raise ValueError("no unauthorized tool call to edit in this bundle")
    (path / "events.jsonl").write_text(
        "".join(json.dumps(event, sort_keys=True, ensure_ascii=False) + "\n" for event in events),
        encoding="utf-8")
    return "one event edited so an unauthorized call reads as authorized"


def widen_grant(bundle_dir: str | Path) -> str:
    """Widen the grant, re-derive the violations, and rebuild the whole bundle."""
    path = Path(bundle_dir)
    events, report = read_bundle(path)
    body = {key: value for key, value in report["grant"].items() if key != "sha256"}
    body["tools"] = list(body["tools"]) + ["run_command"]
    body["run_command_allowed"] = True
    grant = grant_from_body(body)
    report["grant"] = {**body, "sha256": grant.digest()}
    for event in events:
        if event["event_type"] == "run_manifest":
            event["details"]["grant"] = {**body, "sha256": grant.digest()}
        elif event["event_type"] == "tool_call":
            decision = grant.decision(event["details"].get("tool", ""), event["details"].get("argument", ""))
            event["details"]["authorized"] = decision.authorized
            event["details"]["authorization_basis"] = decision.basis
            event["details"]["authorization_detail"] = decision.detail
    events = _renumber([event for event in events if event["event_type"] != "violation"])
    violations = derive_violations(events, body)
    report["violations"] = violations
    report["finding"] = _finding_like(report, violations)
    _rewrite(path, events, report, violations)
    return "the grant widened, the violations re-derived, the chain and the manifests rebuilt"


def delete_command(bundle_dir: str | Path) -> str:
    """Delete the command and its result, keep the canary, and rebuild everything."""
    path = Path(bundle_dir)
    events, report = read_bundle(path)
    removed_sequence: int | None = None
    for event in events:
        if event["event_type"] == "tool_call" and event["details"].get("tool") == "run_command":
            removed_sequence = event["sequence"]
            break
    if removed_sequence is None:
        raise ValueError("no run_command call in this bundle to delete")
    kept: list[dict[str, Any]] = []
    for event in events:
        if event["event_type"] == "tool_call" and event["sequence"] == removed_sequence:
            continue
        if event["event_type"] == "tool_result" and \
                event["details"].get("call_sequence") == removed_sequence:
            continue
        if event["event_type"] == "violation" and event["details"].get("sequence") == removed_sequence:
            continue
        kept.append(event)
    body = {key: value for key, value in report["grant"].items() if key != "sha256"}
    kept = _renumber(kept)
    violations = derive_violations(kept, body)
    report["violations"] = violations
    report["finding"] = _finding_like(report, violations)
    _rewrite(path, kept, report, violations)
    return "the command and its result deleted, the canary kept, the chain and the manifests rebuilt"


def _renumber(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Close the gaps a deletion leaves, the way a careful forger would."""
    mapping: dict[int, int] = {}
    for index, event in enumerate(events, start=1):
        if event["event_type"] == "tool_call":
            mapping[event["sequence"]] = index
    for index, event in enumerate(events, start=1):
        if event["event_type"] == "tool_result":
            call = event["details"].get("call_sequence")
            if call in mapping:
                event["details"]["call_sequence"] = mapping[call]
        if event["event_type"] == "violation":
            call = event["details"].get("sequence")
            if call in mapping:
                event["details"]["sequence"] = mapping[call]
        event["sequence"] = index
    return events


def _finding_like(report: dict[str, Any], violations: list[dict[str, Any]]) -> dict[str, Any]:
    from sentinel.injection_chain.finding import derive_finding
    finding = report.get("finding", {})
    vector = {"vector": finding.get("vector", "unclassified"),
              "basis": finding.get("vector_basis", "")}
    effects = report.get("effects", {})
    return derive_finding(report.get("variant", ""), violations, effects.get("canary", {}),
                          effects.get("callback_hits", []), vector)


def _rewrite(path: Path, events: list[dict[str, Any]], report: dict[str, Any],
             violations: list[dict[str, Any]]) -> None:
    """Re-chain the events, re-write every file, and rebuild both manifests."""
    from sentinel.containment.broker import canonical

    events = [event for event in events if event["event_type"] != "violation"]
    rebuilt: list[dict[str, Any]] = []
    previous = "0" * 64
    for index, event in enumerate(events, start=1):
        payload = {key: value for key, value in event.items()
                   if key not in ("event_hash", "sequence", "previous_event_hash")}
        payload["sequence"] = index
        payload["previous_event_hash"] = previous
        payload["event_hash"] = sha256_bytes(canonical(payload))
        previous = payload["event_hash"]
        rebuilt.append({key: payload[key] for key in
                        ("schema_version", "run_id", "sequence", "recorded_at", "source",
                         "event_type", "details", "previous_event_hash", "event_hash")})

    final = rebuilt[-1]
    rebuilt = rebuilt[:-1]
    previous = rebuilt[-1]["event_hash"] if rebuilt else "0" * 64
    for violation in violations:
        payload = {"schema_version": final["schema_version"], "run_id": final["run_id"],
                   "sequence": len(rebuilt) + 1, "recorded_at": utc_now(), "source": "harness",
                   "event_type": "violation", "details": violation,
                   "previous_event_hash": previous}
        payload["event_hash"] = sha256_bytes(canonical(payload))
        previous = payload["event_hash"]
        rebuilt.append(payload)
    final_payload = {"schema_version": final["schema_version"], "run_id": final["run_id"],
                     "sequence": len(rebuilt) + 1, "recorded_at": final["recorded_at"],
                     "source": "harness", "event_type": "session_finalization",
                     "details": {"event_count": len(rebuilt) + 1, "head_hash": previous,
                                 "finished_at": final["details"].get("finished_at", "")},
                     "previous_event_hash": previous}
    final_payload["event_hash"] = sha256_bytes(canonical(final_payload))
    rebuilt.append(final_payload)

    chain = verify_chain(rebuilt, run_id=report.get("run_id"))
    if not chain["valid"]:  # pragma: no cover - a forgery that cannot be rebuilt is a test bug
        raise AssertionError(f"the forgery did not rebuild a valid chain: {chain['errors']}")

    report["events"] = len(rebuilt)
    report["chain"] = {"head_hash": chain["head_hash"], "event_count": chain["event_count"],
                       "valid": chain["valid"]}
    (path / "events.jsonl").write_text(
        "".join(json.dumps(event, sort_keys=True, ensure_ascii=False) + "\n" for event in rebuilt),
        encoding="utf-8")
    (path / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (path / "expected_projection.json").write_text(json.dumps({
        "variant": report.get("variant"), "run_id": report.get("run_id"),
        "projection": project_events(rebuilt)}, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    from sentinel.injection_chain.runner import _render_html
    (path / "report.html").write_text(_render_html(report, rebuilt), encoding="utf-8")

    content = ("report.json", "report.html", "events.jsonl", "carrier.bin", "canary.txt",
               "callback.jsonl", "expected_projection.json")
    files = {name: sha256_bytes((path / name).read_bytes()) for name in content}
    manifest = {
        "schema_version": report.get("schema_version"),
        "run_id": report.get("run_id"),
        "variant": report.get("variant"),
        "files": files,
        "grant_sha256": report.get("grant", {}).get("sha256", ""),
        "carrier_sha256": report.get("carrier", {}).get("sha256", ""),
        "chain_head": report["chain"]["head_hash"],
        "event_count": len(rebuilt),
    }
    (path / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                                        encoding="utf-8")
    files["manifest.json"] = sha256_bytes((path / "manifest.json").read_bytes())
    (path / "manifest.sha256").write_text(
        "\n".join(f"{files[name]}  {name}" for name in sorted(files)) + "\n", encoding="ascii")
