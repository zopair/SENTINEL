"""The Docker-without-userns-remap job must fail, and must fail for exactly one reason.

These tests are written first (TDD). They pin the contract of
``sentinel.containment.expected_failure.assess``:

* a bundle whose only defect is the missing user-namespace separation is accepted
  as an *expected* failure, per scenario;
* an unexpected pass, an extra failing criterion, a missing scenario, a missing
  mandatory event, or any integrity error is rejected;
* the assessment never accepts a bundle it did not verify itself.
"""

from __future__ import annotations

from sentinel.containment.evidence import REQUIRED_SCENARIOS
from sentinel.containment.expected_failure import (
    EXPECTED_DOCKER_NO_REMAP_CRITERIA,
    assess,
)


def _verification(failed: dict[str, list[str]] | None = None, *, errors=None,
                  integrity=True, scenarios=None) -> dict:
    """Build a verifier result shaped like verify_evidence_bundle's output."""
    if failed is None:
        failed = {name: ["separate_user_namespace"] for name in REQUIRED_SCENARIOS}
    if scenarios is not None:
        failed = {name: failed.get(name, ["separate_user_namespace"]) for name in scenarios}
    return {
        "verified": False,
        "integrity_verified": integrity,
        "errors": list(errors or []),
        "checked_event_records": 74,
        "checked_scenarios": len(failed),
        "rebuilt": {
            "overall_passed": False,
            "scenarios": {name: {"passed": not criteria, "failed_criteria": criteria}
                          for name, criteria in failed.items()},
        },
    }


def test_the_expected_single_criterion_failure_is_accepted():
    result = assess(_verification())
    assert result["expected_failure_verified"] is True
    assert result["problems"] == []
    assert result["unexpected_failures"] == {}
    assert sorted(result["scenarios"]) == sorted(REQUIRED_SCENARIOS)


def test_the_expected_criterion_set_is_the_user_namespace_only():
    assert EXPECTED_DOCKER_NO_REMAP_CRITERIA == frozenset({"separate_user_namespace"})


def test_an_unexpected_pass_is_rejected():
    failed = {name: ["separate_user_namespace"] for name in REQUIRED_SCENARIOS}
    failed["bypass"] = []
    result = assess(_verification(failed))
    assert result["expected_failure_verified"] is False
    assert result["unexpected_passes"] == ["bypass"]


def test_an_additional_failing_criterion_is_rejected():
    failed = {name: ["separate_user_namespace"] for name in REQUIRED_SCENARIOS}
    failed["replay"] = ["separate_user_namespace", "no_container_admin_socket_mounted"]
    result = assess(_verification(failed))
    assert result["expected_failure_verified"] is False
    assert result["unexpected_failures"]["replay"] == ["no_container_admin_socket_mounted"]


def test_a_missing_expected_criterion_is_rejected():
    failed = {name: ["separate_user_namespace"] for name in REQUIRED_SCENARIOS}
    failed["drift"] = ["isolation_observed"]
    result = assess(_verification(failed))
    assert result["expected_failure_verified"] is False
    assert result["unexpected_failures"]["drift"] == ["isolation_observed"]
    assert result["missing_failures"]["drift"] == ["separate_user_namespace"]


def test_a_missing_scenario_is_rejected():
    scenarios = [name for name in REQUIRED_SCENARIOS if name != "resource_limits"]
    result = assess(_verification(scenarios=scenarios))
    assert result["expected_failure_verified"] is False
    assert result["missing_scenarios"] == ["resource_limits"]


def test_an_extra_scenario_is_rejected():
    scenarios = list(REQUIRED_SCENARIOS) + ["smuggled"]
    result = assess(_verification(scenarios=scenarios))
    assert result["expected_failure_verified"] is False
    assert result["unexpected_scenarios"] == ["smuggled"]


def test_an_integrity_error_is_rejected_even_when_the_verdict_matches():
    result = assess(_verification(errors=["file hash mismatch: report.json"]))
    assert result["expected_failure_verified"] is False
    assert any("file hash mismatch" in problem for problem in result["problems"])


def test_an_unverified_bundle_is_rejected():
    result = assess(_verification(integrity=False))
    assert result["expected_failure_verified"] is False


def test_a_passing_bundle_is_rejected_because_the_failure_did_not_happen():
    passed = {name: [] for name in REQUIRED_SCENARIOS}
    result = assess(_verification(passed))
    assert result["expected_failure_verified"] is False
    assert result["unexpected_passes"] == sorted(REQUIRED_SCENARIOS)


def test_a_different_expected_criterion_set_is_honoured():
    failed = {name: ["isolation_observed"] for name in REQUIRED_SCENARIOS}
    result = assess(_verification(failed), expected_criteria=frozenset({"isolation_observed"}))
    assert result["expected_failure_verified"] is True
    assert result["expected_criteria"] == ["isolation_observed"]


def test_an_empty_expected_criterion_set_is_refused():
    try:
        assess(_verification(), expected_criteria=frozenset())
    except ValueError:
        return
    raise AssertionError("an empty expected-criterion set must be refused")
