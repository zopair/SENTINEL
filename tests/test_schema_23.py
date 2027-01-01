"""Schema 2.3: every event says who recorded it and which process emitted it.

Written first (TDD). The question these tests answer is the one the model could not answer
before: who wrote this event, and is that the recorder the source was registered by. A wrong
answer is a sufficiency problem, not corruption: the bytes can be perfectly intact and the
account still wrong.

The four published bundles are pinned here as well. They stay at their own schema versions,
with the hashes they were published with, and the verifier reports which version it read.
"""
from __future__ import annotations

import hashlib
import json
import pathlib

import pytest

import sentinel.containment.recorder as recorder_module
from sentinel.containment.gen2 import finish, new_recorder
from sentinel.containment.schema import EVENT_SCHEMA_VERSION_22, SchemaError, validate_event
from verifier_v2 import verify_bundle

ROOT = pathlib.Path(__file__).resolve().parents[1]
OBSERVED = ROOT / "artifacts" / "gen2-observations"

PINNED = {
    "agent-process-containment-bubblewrap":
        "9f205453cb69f15e1cfc48733f21015a47b3f8b67f33e101c67478d859e2ef40",
    "agent-process-containment-docker":
        "9f9a9436fb8e273c6fe793285a96ef3971e537297a4fcdbd19cd1f9acca2317a",
    "agent-process-containment-docker-userns-remap":
        "000bfdede697bdaaebdda5500db4e81145b1fcf400c004811641967aaec297bb",
    "agent-process-containment-podman":
        "347cac42b2a9930bbb74922edf3dd03160a26f668c85e34f62de264029f53082",
}


def _verify(directory: pathlib.Path, bundle: dict) -> dict:
    return verify_bundle(directory, supervisor_public_key=bundle["supervisor_public"],
                         activation_public_key=bundle["supervisor_public"],
                         policy_public_key=bundle["policy_public"])


def _build(tmp_path, run_id: str, *, impostor: bool = False) -> tuple[pathlib.Path, dict]:
    bundle = new_recorder(run_id)
    recorder = bundle["recorder"]
    recorder.record("supervisor", "sandbox_configuration", backend="test", mounts=[])
    # One event per source, so the checkpoints at the end of the run have a chain to close.
    recorder.record("broker", "authorization_decision", request_id="req-1", action="read",
                    resource="/tmp/x", decision="deny", reason="test", token_issued=False)
    recorder.record("tool_service", "mediated_effect", action="read", resource="/tmp/x",
                    executed=False, reason="test", sha256=None)
    recorder.record("agent_claim", "agent_report", claim={"claim": "nothing"})
    if impostor:
        original = recorder_module.RECORDER_IDENTITY
        recorder_module.RECORDER_IDENTITY = "supervisor:recorder-impostor"
        try:
            recorder.record("supervisor", "sandbox_configuration", backend="test", mounts=[])
        finally:
            recorder_module.RECORDER_IDENTITY = original
    directory = pathlib.Path(tmp_path) / "bundle"
    finish(bundle, directory)
    return directory, bundle


def _events(directory: pathlib.Path) -> list[dict]:
    return [json.loads(line) for line in (directory / "events.jsonl").read_text().splitlines()
            if line.strip()]


# -- the schema ------------------------------------------------------------

def test_a_2_3_event_must_name_its_recorder():
    event = {"schema_version": "2.3", "run_id": "r", "sequence": 1,
             "timestamp": "2026-12-28T00:00:00Z", "source": "supervisor",
             "event_type": "sandbox_configuration", "details": {"backend": "x", "mounts": []},
             "previous_event_hash": "0" * 64, "event_hash": "0" * 64}
    with pytest.raises(SchemaError):
        validate_event(event, schema_version="2.3")


def test_a_2_2_event_cannot_carry_a_recorder_field():
    """The schema is closed: a field an older version cannot interpret is an error."""
    event = {"schema_version": EVENT_SCHEMA_VERSION_22, "run_id": "r", "sequence": 1,
             "timestamp": "2026-12-28T00:00:00Z", "source": "supervisor",
             "event_type": "sandbox_configuration", "details": {"backend": "x", "mounts": []},
             "previous_event_hash": "0" * 64, "event_hash": "0" * 64,
             "recorded_by": "supervisor:recorder", "emitter_pid": 1}
    with pytest.raises(SchemaError):
        validate_event(event, schema_version=EVENT_SCHEMA_VERSION_22)


def test_the_recorder_writes_who_recorded_each_event(tmp_path):
    directory, _bundle = _build(tmp_path, "run-schema-23")
    for event in _events(directory):
        assert event["schema_version"] == "2.3"
        assert event["recorded_by"] == recorder_module.RECORDER_IDENTITY
        assert isinstance(event["emitter_pid"], int)
    registration = next(event for event in _events(directory)
                        if event["event_type"] == "source_registration")
    assert registration["details"]["recorded_by"] == recorder_module.RECORDER_IDENTITY


# -- what the verifier does with it ---------------------------------------

def test_the_verifier_reads_2_3_and_names_the_recorder(tmp_path):
    directory, bundle = _build(tmp_path, "run-schema-23-verify")
    report = _verify(directory, bundle)
    assert report["schema_version_read"] == ["2.3"]
    assert report["recorder_identity"] == [recorder_module.RECORDER_IDENTITY]
    assert report["integrity"] == "proven", report["integrity_problems"]


def test_a_recorder_that_does_not_match_the_registration_is_a_sufficiency_problem(tmp_path):
    """Intact bytes, wrong account: the verdict must not be raised by a clean hash chain."""
    directory, bundle = _build(tmp_path, "run-schema-23-impostor", impostor=True)
    report = _verify(directory, bundle)
    assert report["integrity"] == "proven", report["integrity_problems"]
    assert report["claim_sufficiency"] == "not_proven"
    assert any("recorded by" in problem for problem in report["claim_sufficiency_problems"])


def test_the_four_published_bundles_keep_their_version_and_their_hash():
    for name, pinned in PINNED.items():
        directory = OBSERVED / name
        digest = hashlib.sha256((directory / "events.jsonl").read_bytes()).hexdigest()
        assert digest == pinned, name
        provenance = json.loads((directory / "provenance.json").read_text())
        anchors = provenance.get("trust_anchors") or {}
        supervisor = bytes.fromhex(anchors["supervisor"])
        report = verify_bundle(directory, supervisor_public_key=supervisor,
                               activation_public_key=supervisor,
                               policy_public_key=bytes.fromhex(anchors["policy"])
                               if anchors.get("policy") else None)
        assert report["schema_version_read"] in (["2.1"], ["2.2"]), name
        assert report["integrity"] == "proven", name
        assert report["verdict"] == "not_proven", name
        assert report["recorder_identity"] == ["not recorded"], name
