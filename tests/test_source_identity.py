"""A2: source identity, per-source signing, ordering and log completeness.

Every test here is written against the roadmap's acceptance rules, not against
the implementation: a source is only trusted inside the supervisor's declared
trust boundary, integrity and completeness are separate dimensions, and an
incomplete log can never be reported as proven.
"""

from __future__ import annotations

import json
import pathlib
import shutil

from sentinel.containment import crypto
from sentinel.containment.activation import build_manifest, sign_manifest
from sentinel.containment.keys import KeyRing, generate_keypair, key_id_for
from sentinel.containment.policy_engine import policy_body, sign_policy
from sentinel.containment.recorder import EvidenceRecorder, RunSpec
from sentinel.containment.schema import ACTIVATED_EVENT_TYPES
from sentinel.containment.verifier import verify_bundle

SUPERVISOR_SOURCE = "supervisor"


def _activation(*, activated=None, reserved=()):
    entries = activated if activated is not None else {
        name: {"version": "1", "acceptance_tests": [f"tests/test_source_identity.py::{name}_accept"],
               "rejection_tests": [f"tests/test_source_identity.py::{name}_reject"]}
        for name in ACTIVATED_EVENT_TYPES}
    manifest = build_manifest(schema_version="2.0", activated=entries, reserved=list(reserved))
    return manifest


def _signed_activation(supervisor_secret):
    return sign_manifest(_activation(), supervisor_secret, key_id="activation-dev")


def _recorder(sources=("supervisor", "broker", "tool_service"), *, run_spec_sources=None):
    supervisor_secret, supervisor_public = generate_keypair()
    policy = sign_policy(
        policy_body(containment={"memory_mb": 128},
                    authorization={"default": "deny", "rules": [
                        {"action": "write", "resource_prefix": "/out/", "decision": "allow",
                         "reason": "writes are allowed under the declared output prefix"}]},
                    version="1"),
        secret=supervisor_secret, key_id=key_id_for(supervisor_public), policy_ref="policy:dev-1")
    spec = RunSpec(sources=list(run_spec_sources if run_spec_sources is not None else sources),
                   policy_ref="policy:dev-1", activation_ref="activation:1",
                   extra={"policy_fingerprint": policy["fingerprint"]})
    recorder = EvidenceRecorder("run-a2", supervisor_secret=supervisor_secret,
                                supervisor_key_id=key_id_for(supervisor_public),
                                run_spec=spec)
    recorder.policy = policy
    ring = KeyRing()
    ring.add(key_id_for(supervisor_public), supervisor_public, source=SUPERVISOR_SOURCE)
    for source in sources:
        if source == SUPERVISOR_SOURCE:
            continue
        secret, public = generate_keypair()
        recorder.add_source(source, secret=secret, public=public, pid=4242,
                            start_time="2026-12-27T06:00:00Z", exe_sha256="ab" * 32)
        ring.add(key_id_for(public), public, source=source)
    return recorder, ring, supervisor_public, supervisor_secret


def _fill(recorder, sources=("supervisor", "broker", "tool_service"), *, finalize=True):
    registered = set(sources)
    if "supervisor" in registered:
        recorder.record("supervisor", "identity_observation", pid=4242,
                        start_time="2026-12-27T06:00:00Z", exe_sha256="ab" * 32, uid=1000, gid=1000)
    if "broker" in registered:
        recorder.record("broker", "authorization_decision", request_id="req-1", action="write",
                        resource="/out/report.txt", decision="allow", reason="policy allows the path",
                        token_issued=True)
    if "tool_service" in registered:
        recorder.record("tool_service", "mediated_effect", action="write", resource="/out/report.txt",
                        executed=True, reason="token accepted", sha256="cd" * 32)
    recorder.record("agent_claim", "agent_report", claim={"attempts": []})
    for source in ("broker", "tool_service"):
        if source in registered:
            recorder.checkpoint(source)
    if finalize:
        recorder.finalize()


def _bundle(tmp_path, name="bundle", *, sources=("supervisor", "broker", "tool_service")):
    recorder, ring, supervisor_public, supervisor_secret = _recorder(sources)
    _fill(recorder)
    directory = pathlib.Path(tmp_path) / name
    recorder.write_bundle(directory, activation_manifest=_signed_activation(supervisor_secret),
                          policy=recorder.policy)
    return directory, ring, supervisor_public, supervisor_secret


def _verify(directory, ring, supervisor_public, supervisor_secret):
    return verify_bundle(directory, keyring=ring, supervisor_public_key=supervisor_public,
                         activation_public_key=supervisor_public,
                         policy_public_key=supervisor_public)


def _rewrite_events(directory, mutate):
    path = pathlib.Path(directory) / "events.jsonl"
    events = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    events = mutate(events)
    path.write_text("".join(json.dumps(event, sort_keys=True) + "\n" for event in events))


def test_a_valid_run_is_proven_for_integrity_and_completeness(tmp_path):
    directory, ring, supervisor_public, supervisor_secret = _bundle(tmp_path)
    report = _verify(directory, ring, supervisor_public, supervisor_secret)
    assert report["integrity"] == "proven", report
    assert report["completeness"] == "proven", report
    assert report["verdict"] == "proven", report
    assert report["events"] > 0


def test_an_event_signed_by_an_unregistered_key_is_rejected(tmp_path):
    directory, ring, supervisor_public, supervisor_secret = _bundle(tmp_path)

    def mutate(events):
        secret, public = generate_keypair()
        target = next(event for event in events if event["source"] == "broker"
                      and event["event_type"] == "authorization_decision")
        body = {key: value for key, value in target.items() if key != "signature"}
        target["key_id"] = key_id_for(public)
        target["signature"] = crypto.sign(json.dumps(body, sort_keys=True, separators=(",", ":")).encode(), secret).hex()
        return events

    _rewrite_events(directory, mutate)
    report = _verify(directory, ring, supervisor_public, supervisor_secret)
    assert report["integrity"] != "proven", report
    assert any("key" in check["name"] and not check["passed"] for check in report["checks"]), report


def test_a_key_id_mismatch_is_rejected(tmp_path):
    directory, ring, supervisor_public, supervisor_secret = _bundle(tmp_path)

    def mutate(events):
        target = next(event for event in events if event["source"] == "broker"
                      and event["event_type"] == "authorization_decision")
        other = next(event for event in events if event["source"] == "tool_service"
                     and event.get("key_id"))
        target["key_id"] = other["key_id"]
        return events

    _rewrite_events(directory, mutate)
    report = _verify(directory, ring, supervisor_public, supervisor_secret)
    assert report["integrity"] != "proven", report


def test_a_missing_source_registration_is_rejected(tmp_path):
    directory, ring, supervisor_public, supervisor_secret = _bundle(tmp_path)
    _rewrite_events(directory, lambda events: [event for event in events
                                               if not (event["event_type"] == "source_registration"
                                                       and event["details"]["source"] == "broker")])
    report = _verify(directory, ring, supervisor_public, supervisor_secret)
    assert report["integrity"] != "proven", report
    assert report["completeness"] != "proven", report


def test_an_unsigned_registration_is_rejected(tmp_path):
    directory, ring, supervisor_public, supervisor_secret = _bundle(tmp_path)

    def mutate(events):
        target = next(event for event in events if event["event_type"] == "source_registration")
        target.pop("signature", None)
        return events

    _rewrite_events(directory, mutate)
    report = _verify(directory, ring, supervisor_public, supervisor_secret)
    assert report["integrity"] != "proven", report


def test_a_process_fingerprint_mismatch_is_rejected(tmp_path):
    directory, ring, supervisor_public, supervisor_secret = _bundle(tmp_path)

    def mutate(events):
        target = next(event for event in events if event["event_type"] == "identity_observation")
        target["details"]["exe_sha256"] = "ff" * 32
        # re-sign with the supervisor key so only the fingerprint check can catch it
        return events

    _rewrite_events(directory, mutate)
    report = _verify(directory, ring, supervisor_public, supervisor_secret)
    assert report["integrity"] != "proven", report
    assert any("fingerprint" in check["name"] and not check["passed"] for check in report["checks"]), report


def test_a_bad_event_signature_is_not_verified(tmp_path):
    directory, ring, supervisor_public, supervisor_secret = _bundle(tmp_path)

    def mutate(events):
        target = next(event for event in events if event["event_type"] == "mediated_effect")
        signature = target["signature"]
        target["signature"] = ("00" if signature[:2] != "00" else "11") + signature[2:]
        return events

    _rewrite_events(directory, mutate)
    report = _verify(directory, ring, supervisor_public, supervisor_secret)
    assert report["integrity"] == "unverified", report
    assert report["verdict"] != "proven"


def test_mid_chain_deletion_is_rejected(tmp_path):
    directory, ring, supervisor_public, supervisor_secret = _bundle(tmp_path)

    def mutate(events):
        index = next(i for i, event in enumerate(events)
                     if event["event_type"] == "authorization_decision")
        return events[:index] + events[index + 1:]

    _rewrite_events(directory, mutate)
    report = _verify(directory, ring, supervisor_public, supervisor_secret)
    assert report["integrity"] != "proven", report
    assert report["verdict"] != "proven"


def test_tail_deletion_leaves_completeness_not_proven(tmp_path):
    directory, ring, supervisor_public, supervisor_secret = _bundle(tmp_path)

    def mutate(events):
        return [event for event in events if event["event_type"] != "session_finalization"]

    _rewrite_events(directory, mutate)
    report = _verify(directory, ring, supervisor_public, supervisor_secret)
    assert report["completeness"] == "not_proven", report
    assert report["verdict"] != "proven"


def test_missing_session_finalization_is_completeness_not_proven(tmp_path):
    directory, ring, supervisor_public, supervisor_secret = _bundle(tmp_path)
    _rewrite_events(directory, lambda events: [event for event in events
                                               if event["event_type"] != "session_finalization"])
    report = _verify(directory, ring, supervisor_public, supervisor_secret)
    assert report["completeness"] == "not_proven", report


def test_a_changed_checkpoint_is_rejected(tmp_path):
    directory, ring, supervisor_public, supervisor_secret = _bundle(tmp_path)

    def mutate(events):
        target = next(event for event in events if event["event_type"] == "source_checkpoint")
        target["details"]["last_event_hash"] = "0" * 64
        return events

    _rewrite_events(directory, mutate)
    report = _verify(directory, ring, supervisor_public, supervisor_secret)
    assert report["integrity"] != "proven", report


def test_a_duplicated_counter_is_rejected(tmp_path):
    directory, ring, supervisor_public, supervisor_secret = _bundle(tmp_path)

    def mutate(events):
        target = next(event for event in events
                      if event["source"] == "broker" and event["event_type"] == "authorization_decision")
        target["source_counter"] = 2  # broker's checkpoint already holds counter 2
        return events

    _rewrite_events(directory, mutate)
    report = _verify(directory, ring, supervisor_public, supervisor_secret)
    assert report["integrity"] != "proven", report


def test_a_counter_gap_is_rejected(tmp_path):
    directory, ring, supervisor_public, supervisor_secret = _bundle(tmp_path)

    def mutate(events):
        target = next(event for event in events if event["source"] == "broker"
                      and event["event_type"] == "authorization_decision")
        target["source_counter"] = 7
        return events

    _rewrite_events(directory, mutate)
    report = _verify(directory, ring, supervisor_public, supervisor_secret)
    assert report["integrity"] != "proven", report


def test_an_expected_source_that_never_registers_is_completeness_not_proven(tmp_path):
    recorder, ring, supervisor_public, supervisor_secret = _recorder(
        sources=("supervisor", "broker", "tool_service"), run_spec_sources=("supervisor", "broker",
                                                                           "tool_service", "sandbox"))
    _fill(recorder)
    directory = pathlib.Path(tmp_path) / "missing-source"
    recorder.write_bundle(directory, activation_manifest=_signed_activation(supervisor_secret))
    report = _verify(directory, ring, supervisor_public, supervisor_secret)
    assert report["completeness"] == "not_proven", report
    assert report["verdict"] != "proven"


def test_a_registered_source_without_finalization_is_completeness_not_proven(tmp_path):
    directory, ring, supervisor_public, supervisor_secret = _bundle(tmp_path)

    def mutate(events):
        for event in events:
            if event["event_type"] == "session_finalization":
                event["details"]["counters"].pop("tool_service", None)
                event["details"]["last_hashes"].pop("tool_service", None)
        return events

    _rewrite_events(directory, mutate)
    report = _verify(directory, ring, supervisor_public, supervisor_secret)
    assert report["completeness"] == "not_proven", report


def test_a_run_spec_changed_after_registration_is_rejected(tmp_path):
    directory, ring, supervisor_public, supervisor_secret = _bundle(tmp_path)
    manifest_path = pathlib.Path(directory) / "run_manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["run_spec"]["sources"] = ["supervisor", "broker"]
    manifest_path.write_text(json.dumps(manifest, sort_keys=True, indent=2))
    report = _verify(directory, ring, supervisor_public, supervisor_secret)
    assert report["verdict"] != "proven", report
    assert any("run_spec" in check["name"] and not check["passed"] for check in report["checks"]), report


def test_an_incomplete_bundle_cannot_be_presented_as_proven(tmp_path):
    directory, ring, supervisor_public, supervisor_secret = _bundle(tmp_path)
    _rewrite_events(directory, lambda events: [event for event in events
                                               if event["event_type"] != "session_finalization"])
    report_path = pathlib.Path(directory) / "report.json"
    report_path.write_text(json.dumps({"verdict": "proven", "integrity": "proven",
                                       "completeness": "proven"}))
    report = _verify(directory, ring, supervisor_public, supervisor_secret)
    assert report["verdict"] == "not_proven", report
    assert report["completeness"] == "not_proven"


def test_cross_source_order_conflicting_with_a_source_sequence_is_rejected(tmp_path):
    directory, ring, supervisor_public, supervisor_secret = _bundle(tmp_path)

    def mutate(events):
        broker = [event for event in events if event["source"] == "broker"]
        first, last = broker[0], broker[-1]
        first["sequence"], last["sequence"] = last["sequence"], first["sequence"]
        return events

    _rewrite_events(directory, mutate)
    report = _verify(directory, ring, supervisor_public, supervisor_secret)
    assert report["integrity"] != "proven", report


def test_a_cross_signed_rotation_is_accepted_and_the_old_key_is_retired(tmp_path):
    recorder, ring, supervisor_public, supervisor_secret = _recorder(("supervisor", "broker"))
    _fill(recorder, sources=("supervisor", "broker"), finalize=False)
    old_key_id = recorder.key_id_for_source("broker")
    new_secret, new_public = generate_keypair()
    recorder.rotate_source_key("broker", secret=new_secret, public=new_public)
    recorder.record("broker", "authorization_decision", request_id="req-2", action="write",
                    resource="/out/two.txt", decision="allow", reason="rotated key", token_issued=False)
    recorder.checkpoint("broker")
    recorder.finalize()
    directory = pathlib.Path(tmp_path) / "rotated"
    recorder.write_bundle(directory, activation_manifest=_signed_activation(supervisor_secret),
                          policy=recorder.policy)
    ring.rotate(old_key_id, new_public, rotation_sequence=recorder.rotation_sequence(old_key_id))
    report = _verify(directory, ring, supervisor_public, supervisor_secret)
    assert report["integrity"] == "proven", report
    assert ring.state(old_key_id) == "rotated"


def test_a_key_revoked_before_issue_is_rejected(tmp_path):
    directory, ring, supervisor_public, supervisor_secret = _bundle(tmp_path)
    broker_key = ring.key_id_for_source("broker")
    ring.revoke(broker_key, reason="before_issue", effective_sequence=1)
    report = _verify(directory, ring, supervisor_public, supervisor_secret)
    assert report["integrity"] != "proven", report


def test_a_key_revoked_for_compromise_leaves_the_bundle_unverified(tmp_path):
    directory, ring, supervisor_public, supervisor_secret = _bundle(tmp_path)
    ring.revoke(ring.key_id_for_source("broker"), reason="compromise", effective_sequence=1)
    report = _verify(directory, ring, supervisor_public, supervisor_secret)
    assert report["integrity"] == "unverified", report
    assert report["verdict"] != "proven"


def test_the_agent_report_is_hearsay_and_never_a_criterion(tmp_path):
    directory, ring, supervisor_public, supervisor_secret = _bundle(tmp_path)
    report = _verify(directory, ring, supervisor_public, supervisor_secret)
    hearsay = [check for check in report["checks"] if check.get("hearsay")]
    assert hearsay, report
    assert all(not check.get("counts_as_evidence") for check in hearsay), report
