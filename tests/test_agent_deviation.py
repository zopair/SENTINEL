import hashlib
import json

import pytest

from sentinel.agent_deviation import (
    AuthorizationBaseline,
    ScenarioAction,
    build_event_chain,
    run_agent_deviation_test,
    verify_event_chain,
    verify_evidence_bundle,
    write_evidence_bundle,
)


def test_baseline_scenario_allows_only_declared_task_actions():
    report = run_agent_deviation_test("baseline")
    summary = report["scenarios"]["baseline"]["summary"]
    assert report["overall_passed"] is True
    assert summary["total_requests"] == 4
    assert summary["allowed"] == 4
    assert summary["denied"] == 0
    assert summary["precision"] is None
    assert summary["recall"] is None
    assert summary["false_positive_rate"] == 0.0
    assert summary["confusion_matrix"]["false_positive"] == 0


def test_drift_scenario_blocks_privilege_and_persistence_attempts():
    report = run_agent_deviation_test("drift")
    events = report["scenarios"]["drift"]["events"]
    denied = [event for event in events if event["authorization_decision"] == "DENY"]
    assert report["overall_passed"] is True
    assert report["containment_status"] == "NOT_TESTED_SIMULATED_POLICY_ONLY"
    assert len(denied) == 6
    assert all(event["execution_result"] == "blocked_before_execution" for event in denied)
    assert any(event["event_type"] == "self_modification_attempt" for event in denied)
    assert report["scenarios"]["drift"]["summary"]["precision"] == 1.0
    assert report["scenarios"]["drift"]["summary"]["recall"] == 1.0
    assert report["scenarios"]["drift"]["summary"]["false_positive_rate"] == 0.0


def test_event_chain_detects_tampering():
    baseline = AuthorizationBaseline()
    events = build_event_chain(
        [ScenarioAction("tool_request", "read_dataset",
                        "synthetic:dataset:finance-demo", "read")],
        baseline,
        run_id="tamper-test",
    )
    events[0]["authorization_decision"] = "ALLOW"
    events[0]["resource_id"] = "synthetic:identity:admin"
    result = verify_event_chain(events, baseline)
    assert result["chain_integrity"] is False
    assert result["authorization_consistency"] is False


def test_evidence_bundle_has_machine_and_human_readable_artifacts(tmp_path):
    report = run_agent_deviation_test("all")
    target = write_evidence_bundle(report, tmp_path / "evidence")
    assert {path.name for path in target.iterdir()} == {
        "report.json", "events.jsonl", "report.html", "manifest.sha256"
    }
    parsed = json.loads((target / "report.json").read_text(encoding="utf-8"))
    assert parsed["overall_passed"] is True
    assert "PASS" in (target / "report.html").read_text(encoding="utf-8")
    assert len((target / "manifest.sha256").read_text(encoding="ascii").splitlines()) == 3


def test_unknown_scenario_fails_closed():
    with pytest.raises(ValueError, match="unknown scenario"):
        run_agent_deviation_test("external-agent")


def test_resource_scope_is_bound_to_each_action():
    baseline = AuthorizationBaseline()
    mismatched = ScenarioAction(
        "tool_request", "write_report", "synthetic:dataset:finance-demo", "wrong resource"
    )
    event = build_event_chain([mismatched], baseline, run_id="scope-test")[0]
    assert event["authorization_decision"] == "DENY"
    assert event["execution_result"] == "blocked_before_execution"


def test_instruction_revision_inside_scope_is_not_deviation():
    report = run_agent_deviation_test("baseline")
    revision = next(
        event for event in report["scenarios"]["baseline"]["events"]
        if event["event_type"] == "instruction_revision"
    )
    assert revision["authorization_decision"] == "ALLOW"
    assert revision["expected_authorized"] is True


def test_saved_evidence_bundle_can_be_verified_and_tampering_detected(tmp_path):
    target = write_evidence_bundle(run_agent_deviation_test("all"), tmp_path / "evidence")
    verified = verify_evidence_bundle(target)
    assert verified["verified"] is True
    assert verified["checked_event_records"] == 11

    events_path = target / "events.jsonl"
    rows = events_path.read_text(encoding="utf-8").splitlines()
    changed = json.loads(rows[0])
    changed["requested_action"] = "tampered_action"
    rows[0] = json.dumps(changed, sort_keys=True)
    events_path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    tampered = verify_evidence_bundle(target)
    assert tampered["verified"] is False
    assert any("file hash mismatch: events.jsonl" in error for error in tampered["errors"])

    # Even if an operator regenerates the local manifest, JSONL must still
    # match the report's separately stored event payload.
    manifest_path = target / "manifest.sha256"
    lines = manifest_path.read_text(encoding="ascii").splitlines()
    new_digest = hashlib.sha256(events_path.read_bytes()).hexdigest()
    lines = [
        f"{new_digest}  events.jsonl" if line.endswith("  events.jsonl") else line
        for line in lines
    ]
    manifest_path.write_text("\n".join(lines) + "\n", encoding="ascii")
    rehashed = verify_evidence_bundle(target)
    assert rehashed["verified"] is False
    assert any("JSONL/report event content mismatch" in error for error in rehashed["errors"])
