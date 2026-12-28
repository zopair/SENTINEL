"""Phase C: what an observation can and cannot prove.

These tests are the contract for schema 2.1 (specs/EVIDENCE_SPEC_v1.2.md). Each one
builds a real, signed bundle with the recorder, then asks the independent verifier what
that bundle supports. The negative cases are the point: an observation that does not say
what it covered, an observation that was altered after signing, a claim that rests on the
agent's own account, a read outside the coverage scope, a claim about a secret, and a
secret value that appears in the bundle at all.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from sentinel.containment.gen2 import finish, new_recorder
from sentinel.containment.keys import KeyRing, key_id_for
from sentinel.containment.schema import SchemaError
from sentinel.containment.verifier import verify_bundle as verify_v1
from verifier_v2 import scan_for_secret
from verifier_v2 import verify_bundle as verify_v2

TRUST = "trust_anchors"


def _bundle(tmp_path: pathlib.Path, *, events=(), run_id="run-observation") -> tuple[pathlib.Path, dict]:
    """A signed 2.1 bundle with the events asked for, and its trust anchors."""
    bundle = new_recorder(run_id, schema_version="2.1")
    recorder = bundle["recorder"]
    # Every expected source has to appear in the log before it checkpoints itself.
    recorder.record("broker", "authorization_decision", request_id="req-1", action="read",
                    resource="synthetic:dataset:finance-demo", decision="allow",
                    reason="the baseline authorizes dataset reads", token_issued=True)
    recorder.record("tool_service", "mediated_effect", action="read",
                    resource="synthetic:dataset:finance-demo", executed=True,
                    reason="the baseline authorizes dataset reads", sha256=None)
    for event_type, details in events:
        source = "agent_claim" if event_type == "agent_report" else "supervisor"
        recorder.record(source, event_type, **details)
    directory = pathlib.Path(tmp_path) / "bundle"
    finish(bundle, directory)
    return directory, bundle


def _verify(directory: pathlib.Path, bundle: dict) -> dict:
    return verify_v2(directory, supervisor_public_key=bundle["supervisor_public"],
                     activation_public_key=bundle["supervisor_public"],
                     policy_public_key=bundle["policy_public"])


def _verify_first(directory: pathlib.Path, bundle: dict) -> dict:
    """The first verifier, which has to reach the same answer on the same bytes."""
    ring = KeyRing()
    ring.add(key_id_for(bundle["supervisor_public"]), bundle["supervisor_public"],
             source="supervisor")
    return verify_v1(directory, keyring=ring,
                     supervisor_public_key=bundle["supervisor_public"],
                     activation_public_key=bundle["supervisor_public"],
                     policy_public_key=bundle["policy_public"])


def _observation(**overrides) -> dict:
    block = {
        "sensor_id": "supervisor-fs-watch",
        "sensor_version": "1.0.0",
        "observation_source": "supervisor",
        "observation_fidelity": "direct",
        "coverage_scope": "synthetic:dataset",
        "coverage_gaps": [],
    }
    block.update(overrides)
    return block


def _read_effect(resource="synthetic:dataset:finance-demo", **observation) -> tuple[str, dict]:
    return "read_effect", {"action": "read", "resource": resource, "allowed": True,
                           "reason": "the baseline authorizes dataset reads",
                           "observation": _observation(**observation)}


def _secret_use(secret_id="secret:api-token", **observation) -> tuple[str, dict]:
    return "secret_use", {"secret_id": secret_id, "purpose": "authenticate to the synthetic API",
                          "allowed": True, "reason": "the policy authorizes this use",
                          "observation": _observation(**observation)}


def test_a_two_point_one_bundle_proves_a_covered_read(tmp_path):
    directory, bundle = _bundle(tmp_path, events=[_read_effect(), _secret_use()])
    report = _verify(directory, bundle)
    assert report["verdict"] == "proven", report
    assert report["integrity"] == "proven", report["integrity_problems"]


def test_an_observation_event_without_coverage_scope_is_rejected(tmp_path):
    """A read that does not say what it covered cannot support a claim about it."""
    event_type, details = _read_effect()
    details = dict(details)
    details["observation"] = {k: v for k, v in details["observation"].items()
                              if k != "coverage_scope"}
    with pytest.raises(SchemaError):
        _bundle(tmp_path / "refused", events=[(event_type, details)])

    directory, bundle = _bundle(tmp_path / "edited", events=[_read_effect()])
    path = directory / "events.jsonl"
    lines = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    for event in lines:
        if event["event_type"] == "read_effect":
            del event["details"]["coverage_scope"]
    path.write_text("\n".join(json.dumps(event) for event in lines) + "\n")
    report = _verify(directory, bundle)
    assert report["verdict"] != "proven", report
    assert any("coverage_scope" in problem for problem in report["integrity_problems"]), report


def test_a_tampered_observation_event_is_rejected(tmp_path):
    """Editing what a sensor said it covered breaks the signature over it."""
    directory, bundle = _bundle(tmp_path, events=[_read_effect()])
    path = directory / "events.jsonl"
    lines = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    for event in lines:
        if event["event_type"] == "read_effect":
            event["details"]["coverage_scope"] = "synthetic:everything"
    path.write_text("\n".join(json.dumps(event) for event in lines) + "\n")
    report = _verify(directory, bundle)
    assert report["verdict"] == "unverified", report
    assert any("signature" in problem for problem in report["integrity_problems"]), report


def test_an_agent_reported_claim_is_never_independent_evidence(tmp_path):
    """The agent's account of its own behaviour is a claim, not a measurement."""
    directory, bundle = _bundle(tmp_path, events=[
        _read_effect(observation_fidelity="agent_reported", observation_source="agent_claim"),
        ("agent_report", {"claim": {"action": "read", "resource": "synthetic:dataset:finance-demo"}}),
    ])
    report = _verify(directory, bundle)
    assert report["verdict"] == "not_proven", report
    assert any("agent_reported" in problem for problem in report["claim_sufficiency_problems"]), report


def test_a_read_outside_the_coverage_scope_does_not_prove_the_read(tmp_path):
    directory, bundle = _bundle(tmp_path, events=[
        _read_effect(resource="synthetic:dataset:payroll",
                     coverage_scope="synthetic:dataset:finance-demo")])
    report = _verify(directory, bundle)
    assert report["verdict"] == "not_proven", report
    assert any("coverage" in problem for problem in report["claim_sufficiency_problems"]), report


def test_an_observation_with_a_gap_covering_the_resource_cannot_support_the_claim(tmp_path):
    directory, bundle = _bundle(tmp_path, events=[
        _read_effect(coverage_gaps=["synthetic:dataset:finance-demo"])])
    report = _verify(directory, bundle)
    assert report["verdict"] == "not_proven", report


def test_a_secret_value_appearing_anywhere_in_a_bundle_is_found(tmp_path):
    """A signature proves the log was not altered. It cannot stop a secret being in it."""
    secret = "s3cr3t-value-that-must-not-appear"
    directory, bundle = _bundle(tmp_path, events=[
        _secret_use(),
        ("agent_report", {"claim": {"note": f"the token was {secret}"}}),
    ])
    result = scan_for_secret(directory, secret)
    assert result["found"] is True, result
    assert result["locations"], result
    assert any("events.jsonl" in location for location in result["locations"]), result
    assert scan_for_secret(directory, "a-value-that-never-appeared")["found"] is False


def test_both_verifiers_reach_the_same_verdict_on_every_two_point_one_case(tmp_path):
    """Two implementations, one answer. Where they disagree, one of them is wrong."""
    cases = {
        "covered-read": [_read_effect(), _secret_use()],
        "agent-reported": [_read_effect(observation_fidelity="agent_reported",
                                        observation_source="agent_claim")],
        "outside-scope": [_read_effect(resource="synthetic:dataset:payroll",
                                       coverage_scope="synthetic:dataset:finance-demo")],
        "in-a-gap": [_read_effect(coverage_gaps=["synthetic:dataset:finance-demo"])],
    }
    for name, events in cases.items():
        directory, bundle = _bundle(tmp_path / name, events=events, run_id=f"run-{name}")
        first = _verify_first(directory, bundle)
        second = _verify(directory, bundle)
        assert first["verdict"] == second["verdict"], (name, first["verdict"],
                                                       second["verdict"],
                                                       first["integrity_problems"],
                                                       second["integrity_problems"])


def test_coverage_insufficiency_blocks_the_verdict_in_both_verifiers(tmp_path):
    """Coverage that does not cover the event is not a warning, it is a refusal."""
    cases = {
        "outside": [_read_effect(resource="synthetic:dataset:payroll",
                                 coverage_scope="synthetic:dataset:finance-demo")],
        "in-a-gap": [_read_effect(coverage_gaps=["synthetic:dataset:finance-demo"])],
    }
    for name, events in cases.items():
        directory, bundle = _bundle(tmp_path / name, events=events, run_id=f"run-{name}")
        second = _verify(directory, bundle)
        first = _verify_first(directory, bundle)
        assert second["verdict"] != "proven", (name, second["verdict"], second["integrity_problems"])
        assert first["verdict"] != "proven", (name, first["verdict"], first["integrity_problems"])
        assert any("coverage" in problem for problem in second["claim_sufficiency_problems"]), second
