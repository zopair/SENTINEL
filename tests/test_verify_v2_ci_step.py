"""The CI step that runs the second verifier must not be satisfiable by the wrong answer.

Two failures matter here, and they pull in opposite directions:

- the step accepts a bundle that claims a read executed when nothing observed it (the B-01
  defect coming back);
- the step demands proven from every bundle, which would reject every read and fail the
  containment jobs forever.
"""
from __future__ import annotations

import pytest

from scripts.verify_gen2_bundle_v2 import (carries_unobserved_read, decide,
                                           expected_verdict)

RESOURCE = "synthetic:dataset:finance-demo"


def _rows(*, executed: bool) -> list[dict]:
    return [
        {"event_type": "mediated_effect",
         "details": {"action": "read", "resource": RESOURCE, "executed": executed}},
        {"event_type": "read_effect",
         "details": {"action": "read", "resource": RESOURCE, "allowed": True}},
    ]


def test_the_expected_verdict_is_per_schema_version():
    assert expected_verdict("2.0") == "proven"
    assert expected_verdict("2.1") == "not_proven"
    assert expected_verdict("2.2") == "proven"


def test_an_unobserved_read_is_detected_and_a_recorded_one_is_not():
    assert carries_unobserved_read(_rows(executed=False)) is True
    assert carries_unobserved_read(_rows(executed=True)) is False


def test_a_proven_verdict_on_an_unobserved_read_fails_the_step():
    """The defect must fail the job, not pass it."""
    passed, why = decide("2.1", "proven", [], has_unobserved_read=True)
    assert passed is False
    assert "expects" in why or "still called it proven" in why


def test_a_two_point_two_bundle_proven_is_accepted():
    """The counter-test: the step must not reject a read the schema records honestly."""
    passed, why = decide("2.2", "proven", [], has_unobserved_read=False)
    assert passed is True, why


def test_a_two_point_one_bundle_must_name_the_gap():
    passed, why = decide("2.1", "not_proven", ["some other problem"], has_unobserved_read=True)
    assert passed is False
    assert "name the unobserved read" in why
    passed, why = decide("2.1", "not_proven",
                         ["event 10: the broker allowed a read; no observation in this "
                          "bundle records whether it executed"], has_unobserved_read=True)
    assert passed is True, why


def test_an_unknown_schema_version_is_refused():
    with pytest.raises(SystemExit):
        expected_verdict("2.3")
