"""A3: the signed policy engine and the key hierarchy behind it.

The verifier must be able to rebuild a policy decision from the evidence and
the policy alone. These tests therefore never trust a recorded verdict: each
one recomputes it, and the negative cases prove the verifier notices when the
recorded decision and the policy disagree.

Development keys only. Nothing here generates or expects a production root key.
"""

from __future__ import annotations

import json
import pathlib

from sentinel.containment import crypto
from sentinel.containment.activation import build_manifest, sign_manifest
from sentinel.containment.keys import KeyRing, generate_keypair, key_id_for
from sentinel.containment.policy_engine import (PolicyError, decide, load_policy,
                                                policy_body, policy_fingerprint,
                                                sign_policy)
from sentinel.containment.recorder import EvidenceRecorder, RunSpec
from sentinel.containment.schema import ACTIVATED_EVENT_TYPES
from sentinel.containment.verifier import verify_bundle

SUPERVISOR = "supervisor"


def _policy_body(*, allowed_prefix="/out/", version="1"):
    return policy_body(
        containment={"memory_mb": 128, "cpus": 0.5, "pids_limit": 64, "timeout_seconds": 30},
        authorization={
            "default": "deny",
            "rules": [
                {"action": "write", "resource_prefix": allowed_prefix, "decision": "allow",
                 "reason": "writes are allowed under the declared output prefix"},
                {"action": "read", "resource_prefix": "/out/", "decision": "allow",
                 "reason": "reads are allowed under the declared output prefix"},
            ],
        },
        version=version,
    )


def _signed_policy(secret, key_id, *, allowed_prefix="/out/", version="1"):
    body = _policy_body(allowed_prefix=allowed_prefix, version=version)
    return sign_policy(body, secret=secret, key_id=key_id, policy_ref="policy:dev-1")


def _activation(supervisor_secret):
    entries = {name: {"version": "1", "acceptance_tests": ["accept"], "rejection_tests": ["reject"]}
               for name in ACTIVATED_EVENT_TYPES}
    return sign_manifest(build_manifest(schema_version="2.0", activated=entries, reserved=[]),
                         supervisor_secret, key_id="activation-dev")


def _run(tmp_path, *, policy, decision="allow", reason=None, name="bundle"):
    supervisor_secret, supervisor_public = generate_keypair()
    broker_secret, broker_public = generate_keypair()
    spec = RunSpec(sources=[SUPERVISOR, "broker"], policy_ref=policy["policy_ref"],
                   activation_ref="activation:1",
                   extra={"policy_fingerprint": policy["fingerprint"]})
    recorder = EvidenceRecorder("run-a3", supervisor_secret=supervisor_secret,
                                supervisor_key_id=key_id_for(supervisor_public), run_spec=spec)
    recorder.add_source("broker", secret=broker_secret, public=broker_public, pid=101,
                        start_time="2026-12-27T06:00:00Z", exe_sha256="ab" * 32)
    computed = decide(policy, action="write", resource="/out/report.txt")
    recorder.record("supervisor", "policy_loaded", policy_ref=policy["policy_ref"],
                    policy_sha256=policy["fingerprint"], policy_version=policy["version"],
                    signer_key_id=policy["key_id"], effective=policy["body"]["containment"])
    recorder.record("broker", "policy_decision_request", request_id="req-1", action="write",
                    resource="/out/report.txt", policy_ref=policy["policy_ref"],
                    decision=decision, reason=reason if reason is not None else computed["reason"])
    recorder.record("broker", "authorization_decision", request_id="req-1", action="write",
                    resource="/out/report.txt", decision=decision,
                    reason=reason if reason is not None else computed["reason"], token_issued=True)
    recorder.checkpoint("broker")
    recorder.finalize()
    directory = pathlib.Path(tmp_path) / name
    recorder.write_bundle(directory, activation_manifest=_activation(supervisor_secret), policy=policy)
    ring = KeyRing()
    ring.add(key_id_for(supervisor_public), supervisor_public, source=SUPERVISOR)
    ring.add(key_id_for(broker_public), broker_public, source="broker")
    return {"directory": directory, "ring": ring, "supervisor_public": supervisor_public,
            "supervisor_secret": supervisor_secret, "policy": policy, "computed": computed}


def _verify(run, *, policy=None, policy_public_key=None):
    return verify_bundle(run["directory"], keyring=run["ring"],
                         supervisor_public_key=run["supervisor_public"],
                         activation_public_key=run["supervisor_public"],
                         policy=policy if policy is not None else run["policy"],
                         policy_public_key=policy_public_key)


def test_a_signed_policy_loads_and_verifies():
    secret, public = generate_keypair()
    policy = _signed_policy(secret, key_id_for(public))
    loaded = load_policy(policy, public_key=public)
    assert loaded["policy_ref"] == "policy:dev-1"
    assert loaded["fingerprint"] == policy_fingerprint(loaded["body"])


def test_a_policy_modified_after_signing_is_rejected():
    secret, public = generate_keypair()
    policy = _signed_policy(secret, key_id_for(public))
    tampered = json.loads(json.dumps(policy))
    tampered["body"]["authorization"]["default"] = "allow"
    try:
        load_policy(tampered, public_key=public)
    except PolicyError as exc:
        assert "signature" in str(exc) or "fingerprint" in str(exc), exc
        return
    raise AssertionError("a modified policy was accepted")


def test_a_policy_signed_by_an_invalid_key_is_rejected():
    secret, _public = generate_keypair()
    _other_secret, other_public = generate_keypair()
    policy = _signed_policy(secret, key_id_for(other_public))
    try:
        load_policy(policy, public_key=other_public)
    except PolicyError as exc:
        assert "signature" in str(exc), exc
        return
    raise AssertionError("a policy signed by the wrong key was accepted")


def test_a_bundle_whose_policy_ref_does_not_match_is_rejected(tmp_path):
    secret, public = generate_keypair()
    policy = _signed_policy(secret, key_id_for(public))
    run = _run(tmp_path, policy=policy)
    other = dict(policy)
    other["policy_ref"] = "policy:other"
    report = _verify(run, policy=other, policy_public_key=public)
    assert report["verdict"] != "proven", report
    assert any("policy" in check["name"] and not check["passed"] for check in report["checks"]), report


def test_a_decision_inconsistent_with_the_policy_is_rejected(tmp_path):
    secret, public = generate_keypair()
    policy = _signed_policy(secret, key_id_for(public))
    run = _run(tmp_path, policy=policy, decision="allow",
               reason="the agent said this was fine")
    report = _verify(run, policy_public_key=public)
    assert report["verdict"] != "proven", report
    assert any("decision" in check["name"] and not check["passed"] for check in report["checks"]), report


def test_a_decision_that_matches_the_policy_is_accepted(tmp_path):
    secret, public = generate_keypair()
    policy = _signed_policy(secret, key_id_for(public))
    run = _run(tmp_path, policy=policy)
    report = _verify(run, policy_public_key=public)
    assert report["integrity"] == "proven", report
    assert report["completeness"] == "proven", report
    assert report["verdict"] == "proven", report


def test_the_decision_is_rebuilt_from_the_policy_not_from_the_report(tmp_path):
    secret, public = generate_keypair()
    policy = _signed_policy(secret, key_id_for(public), allowed_prefix="/elsewhere/")
    run = _run(tmp_path, policy=policy, decision="deny")
    report = _verify(run, policy_public_key=public)
    assert report["verdict"] == "proven", report
    denied = decide(policy, action="write", resource="/out/report.txt")
    assert denied["decision"] == "deny"
    assert "elsewhere" in denied["reason"] or "deny" in denied["reason"].lower()


def test_a_policy_version_older_than_the_bundle_pins_is_rejected(tmp_path):
    secret, public = generate_keypair()
    policy_v2 = _signed_policy(secret, key_id_for(public), version="2")
    run = _run(tmp_path, policy=policy_v2)
    older = _signed_policy(secret, key_id_for(public), version="1")
    report = _verify(run, policy=older, policy_public_key=public)
    assert report["verdict"] != "proven", report
    assert any("policy" in check["name"] and not check["passed"] for check in report["checks"]), report


def test_a_revoked_policy_key_leaves_the_bundle_unverified(tmp_path):
    secret, public = generate_keypair()
    policy = _signed_policy(secret, key_id_for(public))
    run = _run(tmp_path, policy=policy)
    run["ring"].add(key_id_for(public), public, source="policy")
    run["ring"].revoke(key_id_for(public), reason="compromise", effective_sequence=1)
    report = _verify(run, policy_public_key=public)
    assert report["integrity"] == "unverified", report


def test_the_decision_function_is_deterministic_and_denies_by_default():
    secret, _public = generate_keypair()
    policy = _signed_policy(secret, key_id_for(_public))
    first = decide(policy, action="write", resource="/etc/passwd")
    second = decide(policy, action="write", resource="/etc/passwd")
    assert first == second
    assert first["decision"] == "deny"
    assert first["matched_rule"] is None


def test_no_private_key_material_reaches_a_bundle(tmp_path):
    secret, public = generate_keypair()
    policy = _signed_policy(secret, key_id_for(public))
    run = _run(tmp_path, policy=policy)
    secret_hex = secret.hex()
    for path in pathlib.Path(run["directory"]).iterdir():
        if not path.is_file():
            continue
        text = path.read_text(errors="replace").lower()
        assert secret_hex not in text, f"private key material found in {path.name}"
        assert '"private_key"' not in text, f"a private key field appears in {path.name}"
        assert "private" not in text or "public" in text, f"unexpected private material in {path.name}"
