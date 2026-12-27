"""Schema 2.2: a read is recorded as an authorisation, not as an effect.

The 2.1 record (read_effect) asserts an effect, and the tool service observes no read
effect at all, so a 2.1 bundle cannot prove a read executed. 2.2 types the same record as
what the sensors actually saw: the request and the broker's decision. These tests pin that
shape, and pin that 2.2 refuses the retired type.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from sentinel.containment.gen2 import finish, new_recorder
from sentinel.containment.schema import SchemaError, validate_event
from verifier_v2 import verify_bundle
from verifier_v2.claims import build_claims

RESOURCE = "synthetic:dataset:finance-demo"


def _observation() -> dict:
    return {
        "sensor_id": "broker-request-log",
        "sensor_version": "1.0.0",
        "observation_source": "broker",
        "observation_fidelity": "mediated",
        "coverage_scope": "synthetic:dataset",
        "coverage_gaps": ["whether the read executed: no sensor in this run observes it"],
    }


def _bundle(tmp_path: pathlib.Path):
    bundle = new_recorder("run-read-authorization", schema_version="2.2")
    recorder = bundle["recorder"]
    recorder.record("broker", "authorization_decision", request_id="req-1", action="read",
                    resource=RESOURCE, decision="allow",
                    reason="the baseline authorizes dataset reads", token_issued=True)
    recorder.record("tool_service", "mediated_effect", action="write_report",
                    resource="synthetic:workspace:reports", executed=True,
                    reason="executed", sha256=None)
    recorder.record("supervisor", "read_authorization", observation=_observation(),
                    request_id="req-1", action="read", resource=RESOURCE,
                    decision="allow", reason="the baseline authorizes dataset reads")
    directory = pathlib.Path(tmp_path) / "bundle"
    finish(bundle, directory)
    return directory, bundle


def _verify(directory, bundle):
    return verify_bundle(directory, supervisor_public_key=bundle["supervisor_public"],
                         activation_public_key=bundle["supervisor_public"],
                         policy_public_key=bundle["policy_public"])


def test_a_two_point_two_bundle_records_a_read_as_an_authorisation(tmp_path):
    directory, _state = _bundle(tmp_path)
    events = [json.loads(line)
              for line in (directory / "events.jsonl").read_text().splitlines() if line.strip()]
    kinds = {event["event_type"] for event in events}
    assert "read_authorization" in kinds, kinds
    assert "read_effect" not in kinds, kinds


def test_a_two_point_two_bundle_proves_the_decision_and_claims_no_execution(tmp_path):
    directory, bundle = _bundle(tmp_path)
    report = _verify(directory, bundle)
    assert report["verdict"] == "proven", report["integrity_problems"]
    claims = build_claims(directory, report)
    reads = [claim for claim in claims if claim["id"].startswith("read-authorization-")]
    assert reads, [claim["id"] for claim in claims]
    for claim in reads:
        assert "says nothing about whether the read executed" in claim["statement"], claim


def test_two_point_two_refuses_the_retired_effect_type():
    event = {
        "schema_version": "2.2",
        "event_type": "read_effect",
        "source": "supervisor",
        "sequence": 1,
        "timestamp": "2026-12-27T00:00:00Z",
        "run_id": "run-1",
        "previous_event_hash": "0" * 64,
        "event_hash": "0" * 64,
        "details": {"action": "read", "resource": RESOURCE, "allowed": True,
                    "reason": "x", "sensor_id": "s", "sensor_version": "1",
                    "observation_source": "broker", "observation_fidelity": "mediated",
                    "coverage_scope": "synthetic:dataset", "coverage_gaps": []},
    }
    with pytest.raises(SchemaError) as excinfo:
        validate_event(event)
    assert "reserved" in str(excinfo.value)
