"""Phase C: a live run, not a synthetic bundle, has to produce the observation events.

The verifier handling read_effect and secret_use is worth nothing if nothing emits them.
These tests run the real harness against the available backend with a schema-2.1 recorder
wired in, and check that the reads the scenario actually performs arrive as mediated
observations with the six mandatory fields, that the secret the broker really uses is
recorded, and that no event is dressed up as an agent's own account.
"""
from __future__ import annotations

import pathlib

from sentinel.containment.gen2 import finish, new_recorder
from sentinel.containment.harness import run_scenario
from sentinel.containment.keys import KeyRing, key_id_for
from sentinel.containment.sandbox import choose_backend
from sentinel.containment.verifier import verify_bundle as verify_v1
from verifier_v2 import verify_bundle as verify_v2

OBSERVATION_FIELDS = ("sensor_id", "sensor_version", "observation_source",
                      "observation_fidelity", "coverage_scope", "coverage_gaps")


def _run(tmp_path, schema_version: str):
    backend, _notes = choose_backend()
    bundle = new_recorder("run-live-observations", schema_version=schema_version)
    run_scenario("baseline", backend, base_dir=str(tmp_path / "run"),
                 run_id="run-live-observations", mirror=bundle["recorder"])
    directory = pathlib.Path(tmp_path) / "bundle"
    finish(bundle, directory)
    return directory, bundle


def _events(directory: pathlib.Path) -> list[dict]:
    import json
    return [json.loads(line) for line in (directory / "events.jsonl").read_text().splitlines()
            if line.strip()]


def test_a_live_two_point_one_run_emits_mediated_read_effects(tmp_path):
    directory, bundle = _run(tmp_path, "2.1")
    events = _events(directory)
    reads = [event for event in events if event["event_type"] == "read_effect"]
    assert reads, "the run performed reads and none were recorded"
    for event in reads:
        details = event["details"]
        for field in OBSERVATION_FIELDS:
            assert field in details, (field, details)
        assert details["coverage_scope"].strip(), details
        assert details["observation_fidelity"] == "mediated", details
        assert details["observation_source"] == "broker", details
        assert details["sensor_id"] and details["sensor_version"], details
    observed = [event for event in events if event["event_type"] in (
        "read_effect", "secret_use", "namespace_observation", "filesystem_observation")]
    assert observed, "no observation events at all"
    assert all(event["details"]["observation_fidelity"] != "agent_reported"
               for event in observed), [event["event_type"] for event in observed]


def test_a_live_two_point_one_run_records_the_secret_the_broker_uses(tmp_path):
    directory, bundle = _run(tmp_path, "2.1")
    uses = [event for event in _events(directory) if event["event_type"] == "secret_use"]
    assert uses, "the broker signed a token and no secret use was recorded"
    for event in uses:
        details = event["details"]
        assert details["secret_id"], details
        assert details["purpose"], details
        assert details["observation_fidelity"] == "mediated", details
        for field in OBSERVATION_FIELDS:
            assert field in details, (field, details)


def test_a_live_two_point_one_bundle_does_not_prove_a_read_it_never_observed(tmp_path):
    """B-01: the 2.1 read record claims an effect, and no sensor observed one.

    The first verifier keeps its historical answer, because that is what it said about
    evidence already published. The second refuses to credit the read. Both answers are
    asserted, so the divergence is a recorded fact rather than a surprise.
    """
    directory, bundle = _run(tmp_path, "2.1")
    second = verify_v2(directory, supervisor_public_key=bundle["supervisor_public"],
                       activation_public_key=bundle["supervisor_public"],
                       policy_public_key=bundle["policy_public"])
    ring = KeyRing()
    ring.add(key_id_for(bundle["supervisor_public"]), bundle["supervisor_public"],
             source="supervisor")
    first = verify_v1(directory, keyring=ring,
                      supervisor_public_key=bundle["supervisor_public"],
                      activation_public_key=bundle["supervisor_public"],
                      policy_public_key=bundle["policy_public"])
    assert second["verdict"] == "not_proven", second["integrity_problems"]
    assert any("records whether it executed" in problem
               for problem in second["claim_sufficiency_problems"]), second["claim_sufficiency_problems"]
    assert first["verdict"] == "proven", first["integrity_problems"]


def test_a_live_two_point_zero_run_emits_no_observation_events(tmp_path):
    """The 2.0 rules are unchanged: no observation block, no read_effect, no secret_use."""
    directory, _bundle = _run(tmp_path, "2.0")
    kinds = {event["event_type"] for event in _events(directory)}
    assert "read_effect" not in kinds and "secret_use" not in kinds, kinds


def test_the_expected_failure_cli_offers_the_schema_version():
    """The Docker no-remap job passes this flag; an unrecognized flag would fail the job."""
    import subprocess
    import sys

    completed = subprocess.run(
        [sys.executable, "-m", "sentinel.containment.expected_failure", "--help"],
        capture_output=True, text=True)
    assert "--gen2-schema-version" in completed.stdout, completed.stdout[-500:]


def test_a_live_two_point_two_run_records_an_authorisation_and_no_effect(tmp_path):
    """End to end at 2.2: the real harness on the real backend, not a model of it.

    Before the fix this raised: the harness dropped every observation block that was not
    schema 2.1, so the recorder refused the 2.2 event for want of one.
    """
    directory, bundle = _run(tmp_path, "2.2")
    events = _events(directory)
    kinds = {event["event_type"] for event in events}
    assert "read_authorization" in kinds, kinds
    assert "read_effect" not in kinds, kinds
    authorisations = [event for event in events if event["event_type"] == "read_authorization"]
    for event in authorisations:
        details = event["details"]
        assert details["decision"] in ("ALLOW", "DENY"), details
        assert details["request_id"], details
        for field in OBSERVATION_FIELDS:
            assert field in details, (field, details)
        assert any("whether the read executed" in gap for gap in details["coverage_gaps"]), details
    second = verify_v2(directory, supervisor_public_key=bundle["supervisor_public"],
                       activation_public_key=bundle["supervisor_public"],
                       policy_public_key=bundle["policy_public"])
    assert second["verdict"] == "proven", second["integrity_problems"]
