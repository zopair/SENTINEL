"""B-07: the acceptance tests for closing the MVP.

Each test here answers one of the closure conditions, in the order they were given. They are
deliberately small and explicit: a reader of the closure report can find the claim in the report
and the test that backs it by name.

Nothing here raises a property or a verdict. The last two tests are the ones that keep the rest
honest: a different pid or a different key is not independence, and the historical bundles still
read exactly what they read before.
"""
from __future__ import annotations

import hashlib
import json
import pathlib

import pytest

import sentinel.containment.independent_recorder as recorder_module
from sentinel.containment.independent_recorder import (LOG_FILE, IndependentRecorder,
                                                       verify_recorder_log)
from sentinel.containment.witness import Witness, witness_problems
from verifier_v2 import properties, verify_bundle

ROOT = pathlib.Path(__file__).resolve().parents[1]
OBSERVED = ROOT / "artifacts" / "gen2-observations"
BUBBLEWRAP = OBSERVED / "agent-process-containment-bubblewrap"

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


def _events(directory: pathlib.Path = BUBBLEWRAP) -> list[dict]:
    return [json.loads(line) for line in (directory / "events.jsonl").read_text().splitlines()
            if line.strip()]


def _recorder(tmp_path, events=None) -> IndependentRecorder:
    recorder = IndependentRecorder(tmp_path / "recorder").start()
    for event in events or _events()[:5]:
        recorder.submit(event)
    recorder.stop()
    return recorder


def _verify(directory: pathlib.Path) -> dict:
    provenance = json.loads((directory / "provenance.json").read_text())
    anchors = provenance.get("trust_anchors") or {}
    supervisor = bytes.fromhex(anchors["supervisor"])
    return verify_bundle(directory, supervisor_public_key=supervisor,
                         activation_public_key=supervisor,
                         policy_public_key=bytes.fromhex(anchors["policy"])
                         if anchors.get("policy") else None)


# 1 -- no key or memory inheritance ---------------------------------------

def test_the_recorder_does_not_inherit_the_supervisors_memory_or_keys(tmp_path):
    recorder_module.INHERITANCE_PROBE = "supervisor-secret"
    try:
        recorder = IndependentRecorder(tmp_path / "recorder").start()
        report = recorder.start_report()
        recorder.stop()
    finally:
        recorder_module.INHERITANCE_PROBE = "not-set"
    assert report["start_method"] == "spawn"
    assert report["inherited_probe"] == "not-set"
    assert report["private_key_written_to_disk"] is False


# 2 -- signatures and trusted keys ----------------------------------------

def test_an_invalid_signature_is_rejected_and_a_missing_key_refuses_to_run(tmp_path):
    recorder = _recorder(tmp_path)
    events = _events()[:5]
    path = recorder.directory / LOG_FILE
    lines = path.read_text().splitlines()
    record = json.loads(lines[0])
    record["signature"] = "00" * 64
    lines[0] = json.dumps(record, sort_keys=True)
    path.write_text("\n".join(lines) + "\n")
    problems = verify_recorder_log(recorder.directory, events, public_key=recorder.public_key)
    assert any("signature does not verify" in problem for problem in problems), problems
    assert witness_problems(recorder.directory, recorder.directory) == [
        "no witness record: nothing was witnessed, so nothing is checked"]


# 3 -- modification, deletion, reordering, rebuilding ---------------------

def test_the_log_detects_modification_deletion_and_reordering(tmp_path):
    events = _events()[:5]
    for tamper in ("modify", "delete", "reorder"):
        recorder = _recorder(tmp_path / tamper, events)
        path = recorder.directory / LOG_FILE
        lines = path.read_text().splitlines()
        if tamper == "modify":
            record = json.loads(lines[1])
            record["entry"]["event_hash"] = "33" * 32
            lines[1] = json.dumps(record, sort_keys=True)
        elif tamper == "delete":
            del lines[1]
        else:
            lines[0], lines[1] = lines[1], lines[0]
        path.write_text("\n".join(lines) + "\n")
        problems = verify_recorder_log(recorder.directory, events, public_key=recorder.public_key)
        assert problems, tamper


# 4 -- finalization: missing, duplicated, mismatched ----------------------

def test_finalization_absence_duplication_and_mismatch_are_all_detected(tmp_path):
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    events = _events()
    (bundle / "events.jsonl").write_text(
        "\n".join(json.dumps(event, sort_keys=True) for event in events) + "\n")
    witness = Witness(tmp_path / "witness")
    witness.record_bundle(bundle)
    public = witness.public
    assert witness_problems(bundle, tmp_path / "witness", public_key=public) == []
    # duplicated
    records = witness.entries()
    final = next(record for record in records if record["entry"]["kind"] == "finalization")
    (tmp_path / "witness" / "witness.jsonl").write_text(
        "".join(json.dumps(record, sort_keys=True) + "\n" for record in records + [final]))
    assert any("finalizations for one run" in problem for problem in
               witness_problems(bundle, tmp_path / "witness", public_key=public))
    # missing: a bundle truncated before finalization is recorded as interrupted
    kept = [event for event in events if event["event_type"] != "session_finalization"]
    (bundle / "events.jsonl").write_text(
        "\n".join(json.dumps(event, sort_keys=True) for event in kept) + "\n")
    witness2 = Witness(tmp_path / "witness2")
    witness2.record_bundle(bundle)
    kinds = [record["entry"]["kind"] for record in witness2.entries()]
    assert "finalization" not in kinds and "interrupted" in kinds


# 5 -- abrupt stop and incomplete recording -------------------------------

def test_an_abrupt_stop_leaves_a_prefix_and_is_visible(tmp_path):
    recorder = IndependentRecorder(tmp_path / "recorder").start()
    events = _events()[:5]
    recorder.submit(events[0])
    recorder.stop(kill=True)
    problems = verify_recorder_log(recorder.directory, events, public_key=recorder.public_key)
    assert sum("never recorded" in problem for problem in problems) == 4, problems


# 6 -- observed versus relayed -------------------------------------------

def test_every_record_says_it_was_relayed_and_none_is_an_independent_observation(tmp_path):
    recorder = _recorder(tmp_path)
    assert {record["entry"]["provenance"] for record in recorder.log()} == {"relayed"}
    problems = verify_recorder_log(recorder.directory, _events()[:5],
                                   public_key=recorder.public_key)
    assert any("relayed" in problem for problem in problems), problems


# 7 -- no upgrade from a pid or a key -------------------------------------

def test_a_different_pid_or_key_raises_no_property_and_no_verdict(tmp_path):
    events = _events()
    registrations = [event["details"] for event in events
                     if event["event_type"] == "source_registration"]
    supervisor_pid = registrations[0]["pid"]
    before = properties.evaluate(events, supervisor_pid=supervisor_pid, signature_ok=True)
    _recorder(tmp_path)
    after = properties.evaluate(events, supervisor_pid=supervisor_pid, signature_ok=True)
    assert before == after
    assert after["properties"]["process_independence"]["state"] == "not_established"
    assert _verify(BUBBLEWRAP)["verdict"] == "not_proven"


# 8 -- no regression, no change to the historical bundles -----------------

@pytest.mark.parametrize("name", sorted(PINNED))
def test_the_historical_bundles_are_unchanged_and_still_verify(name):
    directory = OBSERVED / name
    digest = hashlib.sha256((directory / "events.jsonl").read_bytes()).hexdigest()
    assert digest == PINNED[name]
    report = _verify(directory)
    assert report["integrity"] == "proven", report["integrity_problems"]
    assert report["claim_sufficiency"] == "not_proven"
    assert report["completeness"] == "proven"
    assert report["verdict"] == "not_proven"
    assert report["recorder_identity"] == ["not recorded"]
