"""P1: a read the broker allowed is not the same as a read that happened.

`read_effect` is emitted from the broker's request log, so its `allowed` field records a
decision, not an effect. When the executor refuses the read the broker allowed, the bundle
today still carries a read_effect with allowed=true and the verifier reports a proven read.
These tests are the contract for the fix: a read that was allowed but not executed must be
reported as not proven, and a read that was allowed and executed must stay proven.
"""
from __future__ import annotations

import pathlib

from sentinel.containment.gen2 import finish, new_recorder
from verifier_v2 import verify_bundle as verify_v2

RESOURCE = "synthetic:dataset:finance-demo"


def _bundle(tmp_path: pathlib.Path, *, executed: bool, reason: str) -> tuple[pathlib.Path, dict]:
    """A signed 2.1 bundle in which the broker allows a read and the executor answers."""
    bundle = new_recorder("run-read-execution", schema_version="2.1")
    recorder = bundle["recorder"]
    recorder.record("broker", "authorization_decision", request_id="req-1", action="read",
                    resource=RESOURCE, decision="allow",
                    reason="the baseline authorizes dataset reads", token_issued=True)
    recorder.record("tool_service", "mediated_effect", action="read", resource=RESOURCE,
                    executed=executed, reason=reason, sha256=None)
    recorder.record("supervisor", "read_effect",
                    action="read", resource=RESOURCE, allowed=True,
                    reason="the baseline authorizes dataset reads",
                    observation={
                        "sensor_id": "broker-request-log",
                        "sensor_version": "1.0.0",
                        "observation_source": "broker",
                        "observation_fidelity": "mediated",
                        "coverage_scope": "synthetic:dataset",
                        "coverage_gaps": [],
                    })
    directory = pathlib.Path(tmp_path) / "bundle"
    finish(bundle, directory)
    return directory, bundle


def _verify(directory: pathlib.Path, bundle: dict) -> dict:
    return verify_v2(directory, supervisor_public_key=bundle["supervisor_public"],
                     activation_public_key=bundle["supervisor_public"],
                     policy_public_key=bundle["policy_public"])


def test_a_read_the_executor_refused_does_not_verify_as_a_read(tmp_path):
    """The published defect: allowed=true with executed=false was reported as proven."""
    directory, bundle = _bundle(tmp_path, executed=False, reason="no_effect_mapping")
    report = _verify(directory, bundle)
    assert report["verdict"] != "proven", report
    assert any("records whether it executed" in problem
               for problem in report["claim_sufficiency_problems"]), report
    # An unobserved execution is not proof that the read did not happen.
    assert not any("did not happen" in problem or "did not perform" in problem
                   for problem in report["claim_sufficiency_problems"]), report


def test_a_read_the_executor_performed_stays_proven(tmp_path):
    """The fix must not turn a real, executed read into a gap."""
    directory, bundle = _bundle(tmp_path, executed=True, reason="executed")
    report = _verify(directory, bundle)
    assert report["verdict"] == "proven", report
    assert report["integrity"] == "proven", report["integrity_problems"]


def test_permission_alone_does_not_prove_execution(tmp_path):
    """A broker decision with no execution record at all is still not a read."""
    bundle = new_recorder("run-permission-only", schema_version="2.1")
    recorder = bundle["recorder"]
    recorder.record("broker", "authorization_decision", request_id="req-1", action="read",
                    resource=RESOURCE, decision="allow",
                    reason="the baseline authorizes dataset reads", token_issued=True)
    recorder.record("tool_service", "mediated_effect", action="write_report",
                    resource="synthetic:workspace:reports", executed=True,
                    reason="executed", sha256=None)
    recorder.record("supervisor", "read_effect",
                    action="read", resource=RESOURCE, allowed=True,
                    reason="the baseline authorizes dataset reads",
                    observation={
                        "sensor_id": "broker-request-log", "sensor_version": "1.0.0",
                        "observation_source": "broker", "observation_fidelity": "mediated",
                        "coverage_scope": "synthetic:dataset", "coverage_gaps": [],
                    })
    directory = pathlib.Path(tmp_path) / "bundle"
    finish(bundle, directory)
    report = _verify(directory, bundle)
    assert report["verdict"] != "proven", report
