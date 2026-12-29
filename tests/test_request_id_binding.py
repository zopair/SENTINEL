"""Schema 2.5: the execution is bound to the decision that authorized it.

Until 2.5 an effect could only be matched to a broker decision by action and resource, which
two identical requests satisfy at once. 2.5 makes the tool service record the ``request_id``
the broker minted into the capability, so the join is on one identifier.

These fixtures are recorders, not sandbox runs, and say so: they exist to exercise the rule.
Each bundle below is written by the recorder and therefore correctly signed and chained. That
is the point: the verifier must reject a bundle whose bytes are intact but whose binding is
missing or wrong, rather than only catching a tampered log.
"""
from __future__ import annotations

import pathlib

from sentinel.containment.activation import build_manifest, sign_manifest
from sentinel.containment.keys import KeyRing, generate_keypair, key_id_for
from sentinel.containment.policy_engine import policy_body, sign_policy
from sentinel.containment.recorder import EvidenceRecorder, RunSpec
from sentinel.containment.schema import ACTIVATED_EVENT_TYPES, validate_event
from sentinel.containment.verifier import verify_bundle as verify_v1
from verifier_v2 import verify_bundle as verify_v2

ACTION = "write_report"
RESOURCE = "synthetic:workspace:reports"
SCHEMA = "2.5"


def _observation() -> dict:
    return {"sensor_id": "proc", "sensor_version": "1.0.0", "observation_source": "supervisor",
            "observation_fidelity": "direct", "coverage_scope": "the sandboxed child",
            "coverage_gaps": ["a process that exits before the sample is taken"]}


def _bundle(tmp_path, *, request_id="r1", executed=True, decision_action=ACTION,
            decision_decision="ALLOW", name="bundle"):
    supervisor_secret, supervisor_public = generate_keypair()
    policy_secret, policy_public = generate_keypair()
    policy = sign_policy(policy_body(containment={"memory_mb": 128},
                                     authorization={"default": "deny", "rules": []},
                                     version="1"),
                         secret=policy_secret, key_id=key_id_for(policy_public),
                         policy_ref="policy:dev-1")
    spec = RunSpec(sources=["supervisor", "broker", "tool_service"], policy_ref="policy:dev-1",
                   activation_ref="activation:1",
                   extra={"policy_fingerprint": policy["fingerprint"]})
    recorder = EvidenceRecorder("run-binding", supervisor_secret=supervisor_secret,
                                supervisor_key_id=key_id_for(supervisor_public),
                                run_spec=spec, schema_version=SCHEMA)
    for source in ("broker", "tool_service"):
        secret, public = generate_keypair()
        recorder.add_source(source, secret=secret, public=public, pid=8,
                            start_time="2026-12-29T17:00:00Z", exe_sha256="cd" * 32)
    recorder.record("supervisor", "identity_observation", observation=_observation(), pid=8,
                    start_time="2026-12-29T17:00:00Z", exe_sha256="cd" * 32, uid=1, gid=1)
    recorder.record("broker", "authorization_decision", request_id="r1",
                    action=decision_action, resource=RESOURCE, decision=decision_decision,
                    reason="granted_by_baseline", token_issued=decision_decision == "ALLOW")
    recorder.record("tool_service", "mediated_effect", action=ACTION, resource=RESOURCE,
                    executed=executed, reason="executed" if executed else "replayed",
                    sha256="ef" * 32 if executed else None, request_id=request_id)
    recorder.checkpoint("broker")
    recorder.checkpoint("tool_service")
    recorder.finalize()

    directory = pathlib.Path(tmp_path) / name
    entries = {n: {"version": "1", "acceptance_tests": ["a"], "rejection_tests": ["r"]}
               for n in ACTIVATED_EVENT_TYPES}
    activation = sign_manifest(build_manifest(schema_version=SCHEMA, activated=entries,
                                              reserved=[]),
                               supervisor_secret, key_id="activation-dev")
    recorder.write_bundle(directory, activation_manifest=activation, policy=policy)
    ring = KeyRing()
    ring.add(key_id_for(supervisor_public), supervisor_public, source="supervisor")
    return {"dir": directory, "ring": ring, "supervisor": supervisor_public,
            "policy": policy_public, "activation": activation}


def _v1(b):
    return verify_v1(b["dir"], keyring=b["ring"], supervisor_public_key=b["supervisor"],
                     activation_public_key=b["supervisor"], policy_public_key=b["policy"])


def _v2(b):
    return verify_v2(b["dir"], supervisor_public_key=b["supervisor"],
                     activation_public_key=b["supervisor"], policy_public_key=b["policy"])


def _rule(result, name):
    return next(check for check in result["checks"] if check["name"] == name)


def test_the_recorder_writes_the_request_id_into_a_two_point_five_effect(tmp_path):
    """The field is part of the 2.5 schema and is refused by the versions before it."""
    event = {"schema_version": SCHEMA, "run_id": "r", "sequence": 1,
             "timestamp": "2026-12-29T17:00:00Z", "source": "tool_service",
             "event_type": "mediated_effect",
             "details": {"action": ACTION, "resource": RESOURCE, "executed": True,
                         "reason": "executed", "sha256": "ef" * 32, "request_id": "r1"},
             "previous_event_hash": "0" * 64, "event_hash": "0" * 64,
             "source_counter": 1, "key_id": "k"}
    validate_event(dict(event, recorded_by="recorder", emitter_pid=1), schema_version=SCHEMA)
    old = {**event, "schema_version": "2.4",
           "details": {k: v for k, v in event["details"].items() if k != "request_id"}}
    validate_event(dict(old, recorded_by="recorder", emitter_pid=1), schema_version="2.4")


def test_a_bound_effect_verifies_in_both_verifiers(tmp_path):
    b = _bundle(tmp_path)
    first, second = _v1(b), _v2(b)
    assert first["verdict"] == "proven", first.get("integrity_problems")
    assert second["verdict"] == "proven", second.get("integrity_problems")
    assert _rule(second, "execution_bound_to_decision")["passed"] is True


def test_a_missing_request_id_on_an_executed_effect_fails_both_verifiers(tmp_path):
    b = _bundle(tmp_path, request_id=None)
    first, second = _v1(b), _v2(b)
    assert second["verdict"] == "not_proven"
    assert _rule(second, "execution_bound_to_decision")["passed"] is False
    assert "names no request_id" in _rule(second, "execution_bound_to_decision")["detail"]
    assert first["verdict"] == "not_proven"
    assert _rule(first, "execution_bound_to_decision")["passed"] is False


def test_a_request_id_with_no_decision_fails_both_verifiers(tmp_path):
    b = _bundle(tmp_path, request_id="r2")
    first, second = _v1(b), _v2(b)
    assert second["verdict"] == "not_proven"
    assert "matches no authorization_decision" in \
        _rule(second, "execution_bound_to_decision")["detail"]
    assert first["verdict"] == "not_proven"


def test_a_request_id_that_authorized_something_else_fails(tmp_path):
    b = _bundle(tmp_path, request_id="r1", decision_action="read")
    second = _v2(b)
    assert second["verdict"] == "not_proven"
    assert "authorized" in _rule(second, "execution_bound_to_decision")["detail"]


def test_an_effect_that_ran_against_a_refused_decision_fails(tmp_path):
    b = _bundle(tmp_path, request_id="r1", decision_decision="DENY")
    second = _v2(b)
    assert second["verdict"] == "not_proven"
    assert "ran anyway" in _rule(second, "execution_bound_to_decision")["detail"]


def test_a_refused_effect_may_name_no_request_id(tmp_path):
    """A refusal before the capability could be read has no id to name, and that is not a defect."""
    b = _bundle(tmp_path, request_id=None, executed=False)
    second = _v2(b)
    assert _rule(second, "execution_bound_to_decision")["passed"] is True


# -- the binding in a real run, not only in a fixture -------------------------------

def test_a_real_two_point_five_run_binds_every_effect(tmp_path):
    """The mechanism end to end: a sandboxed run at schema 2.5, verified by both verifiers.

    Skipped only when no sandbox backend is installed, and the skip names what was missing.
    """
    import json

    import pytest

    from sentinel.containment.harness import run_model_path
    from sentinel.containment.sandbox import choose_backend

    backend, candidates = choose_backend()
    if backend is None:
        pytest.skip(f"no sandbox backend is available: {candidates}")

    bundles = tmp_path / "bundles"
    run_model_path(backend=backend, base_dir=str(tmp_path / "runs"), gen2_dir=str(bundles),
                   max_steps=4, gen2_schema_version=SCHEMA)
    bundle = bundles / "model_broker"
    events = [json.loads(line) for line in (bundle / "events.jsonl").read_text().splitlines()
              if line.strip()]
    assert {event["schema_version"] for event in events} == {SCHEMA}

    effects = [event["details"] for event in events
               if event["event_type"] == "mediated_effect"]
    decisions = {event["details"]["request_id"] for event in events
                 if event["event_type"] == "authorization_decision"}
    executed = [details for details in effects if details.get("executed") is True]
    assert executed, "the run recorded no executed effect to check"
    for details in executed:
        assert details["request_id"] in decisions, details

    trust = json.loads((bundle / "provenance.json").read_text())["trust_anchors"]
    supervisor, policy = bytes.fromhex(trust["supervisor"]), bytes.fromhex(trust["policy"])
    second = verify_v2(bundle, supervisor_public_key=supervisor,
                       activation_public_key=supervisor, policy_public_key=policy)
    assert second["verdict"] == "proven", second.get("integrity_problems")
    assert _rule(second, "execution_bound_to_decision")["passed"] is True
