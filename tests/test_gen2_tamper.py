"""A4: the tamper corpus for the generation-2 bundle.

Each case builds a small signed log, breaks exactly one thing, and requires the
verifier to notice. The fixture is a recorder, not a sandbox run, and is
labelled as such: it exists to exercise the verifier, not to claim a run.
"""
from __future__ import annotations

import json
import pathlib

from sentinel.containment.activation import build_manifest, sign_manifest
from sentinel.containment.keys import KeyRing, generate_keypair, key_id_for
from sentinel.containment.policy_engine import policy_body, sign_policy
from sentinel.containment.recorder import EvidenceRecorder, RunSpec
from sentinel.containment.schema import ACTIVATED_EVENT_TYPES
from sentinel.containment.verifier import verify_bundle


def _bundle(tmp_path, *, expected=("supervisor", "broker"), name="bundle"):
    supervisor_secret, supervisor_public = generate_keypair()
    policy_secret, policy_public = generate_keypair()
    policy = sign_policy(policy_body(containment={"memory_mb": 128},
                                     authorization={"default": "deny", "rules": []},
                                     version="1"),
                         secret=policy_secret, key_id=key_id_for(policy_public),
                         policy_ref="policy:dev-1")
    spec = RunSpec(sources=list(expected), policy_ref="policy:dev-1", activation_ref="activation:1",
                   extra={"policy_fingerprint": policy["fingerprint"]})
    recorder = EvidenceRecorder("run-tamper", supervisor_secret=supervisor_secret,
                                supervisor_key_id=key_id_for(supervisor_public), run_spec=spec)
    broker_secret, broker_public = generate_keypair()
    recorder.add_source("broker", secret=broker_secret, public=broker_public, pid=7,
                        start_time="2026-12-27T06:00:00Z", exe_sha256="ab" * 32)
    recorder.record("supervisor", "identity_observation", pid=7,
                    start_time="2026-12-27T06:00:00Z", exe_sha256="ab" * 32, uid=1, gid=1)
    recorder.record("broker", "authorization_decision", request_id="r1", action="write",
                    resource="synthetic:workspace:reports", decision="allow",
                    reason="the baseline authorizes report writes", token_issued=True)
    recorder.checkpoint("broker")
    recorder.finalize()
    directory = pathlib.Path(tmp_path) / name
    entries = {n: {"version": "1", "acceptance_tests": ["a"], "rejection_tests": ["r"]}
               for n in ACTIVATED_EVENT_TYPES}
    activation = sign_manifest(build_manifest(schema_version="2.0", activated=entries, reserved=[]),
                               supervisor_secret, key_id="activation-dev")
    recorder.write_bundle(directory, activation_manifest=activation, policy=policy)
    ring = KeyRing()
    ring.add(key_id_for(supervisor_public), supervisor_public, source="supervisor")
    return {"dir": directory, "ring": ring, "supervisor": supervisor_public,
            "policy": policy_public, "activation": activation}


def _verify(b, directory=None):
    return verify_bundle(directory or b["dir"], keyring=b["ring"],
                         supervisor_public_key=b["supervisor"],
                         activation_public_key=b["supervisor"],
                         policy_public_key=b["policy"])


def _events(directory):
    return [json.loads(line) for line in (pathlib.Path(directory) / "events.jsonl").read_text().splitlines() if line.strip()]


def _write(directory, events):
    (pathlib.Path(directory) / "events.jsonl").write_text(
        "".join(json.dumps(e, sort_keys=True) + "\n" for e in events))


def test_the_untouched_fixture_is_proven(tmp_path):
    b = _bundle(tmp_path)
    report = _verify(b)
    assert report["verdict"] == "proven", report


def test_deleting_a_whole_source_is_caught(tmp_path):
    b = _bundle(tmp_path)
    _write(b["dir"], [e for e in _events(b["dir"]) if e["source"] != "broker"])
    report = _verify(b)
    assert report["verdict"] != "proven", report


def test_deleting_the_last_events_of_a_source_is_caught(tmp_path):
    b = _bundle(tmp_path)
    events = _events(b["dir"])
    _write(b["dir"], events[:-1])
    report = _verify(b)
    assert report["completeness"] == "not_proven", report


def test_changing_a_checkpoint_is_caught(tmp_path):
    b = _bundle(tmp_path)
    events = _events(b["dir"])
    for event in events:
        if event["event_type"] == "source_checkpoint":
            event["details"]["counter"] = 0
    _write(b["dir"], events)
    report = _verify(b)
    assert report["integrity"] != "proven", report


def test_a_missing_expected_source_is_caught(tmp_path):
    b = _bundle(tmp_path, expected=("supervisor", "broker", "sandbox"), name="absent")
    report = _verify(b)
    assert report["completeness"] == "not_proven", report


def test_an_old_activation_manifest_is_refused(tmp_path):
    b = _bundle(tmp_path)
    manifest = dict(b["activation"])
    manifest["activated"] = {k: v for k, v in list(manifest["activated"].items())[:1]}
    (pathlib.Path(b["dir"]) / "activation_manifest.json").write_text(
        json.dumps(manifest, sort_keys=True, indent=2))
    report = _verify(b)
    assert report["verdict"] != "proven", report


def test_a_non_canonical_timestamp_is_refused(tmp_path):
    b = _bundle(tmp_path)
    events = _events(b["dir"])
    events[1]["timestamp"] = events[1]["timestamp"].replace("Z", "+00:00")
    _write(b["dir"], events)
    report = _verify(b)
    assert report["verdict"] != "proven", report
    assert any("canonical" in c["name"] and not c["passed"] for c in report["checks"]), report
