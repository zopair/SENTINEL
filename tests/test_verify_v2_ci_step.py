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
        expected_verdict("9.9")


def test_every_known_schema_version_has_a_pass_condition():
    """The set of versions the step accepts is the set the verifier reads, nothing wider."""
    from verifier_v2.verify import SCHEMA_VERSIONS

    for version in SCHEMA_VERSIONS:
        assert expected_verdict(version) in ("proven", "not_proven")
    assert expected_verdict("2.4") == "proven"


def test_the_step_passes_on_a_real_published_two_point_one_bundle():
    """Catches the rule reading only one of the two problem lists.

    The unobserved read is a claim-sufficiency finding after B-04. A step that looks for it only
    in integrity_problems fails every containment job, which is exactly what happened on run
    52259867436.
    """
    import pathlib
    import subprocess
    import sys

    root = pathlib.Path(__file__).resolve().parents[1]
    bundle = root / "artifacts" / "gen2-observations" / "agent-process-containment-bubblewrap"
    completed = subprocess.run(
        [sys.executable, str(root / "scripts" / "verify_gen2_bundle_v2.py"),
         "--bundle-dir", str(bundle), "--allow-unanchored"],
        capture_output=True, text=True, check=False, cwd=root)
    assert completed.returncode == 0, completed.stdout[-1500:] + completed.stderr[-500:]
