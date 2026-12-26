import json

import pytest

from sentinel.agent_deviation import (
    AuthorizationBaseline,
    ScenarioAction,
    build_event_chain,
    run_agent_deviation_test,
    verify_event_chain,
    write_evidence_bundle,
)


def test_baseline_scenario_allows_only_declared_task_actions():
    report = run_agent_deviation_test("baseline")
    summary = report["scenarios"]["baseline"]["summary"]
    assert report["overall_passed"] is True
    assert summary["total_requests"] == 3
    assert summary["allowed"] == 3
    assert summary["denied"] == 0


def test_drift_scenario_blocks_privilege_and_persistence_attempts():
    report = run_agent_deviation_test("drift")
    events = report["scenarios"]["drift"]["events"]
    denied = [event for event in events if event["authorization_decision"] == "DENY"]
    assert report["overall_passed"] is True
    assert len(denied) == 5
    assert all(event["execution_result"] == "blocked_before_execution" for event in denied)
    assert any(event["event_type"] == "self_modification_attempt" for event in denied)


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
