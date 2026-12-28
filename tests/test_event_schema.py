"""Phase A1: a frozen event schema, a strict validator, and an activation manifest.

Written first (TDD). These tests pin the four checks the roadmap requires of the
verifier, plus the schema strictness that makes a third-party implementation
possible:

* an event must conform to the frozen schema version, with no extra fields;
* an event type must be activated, with its own activation version, in a manifest
  that is itself versioned and signed;
* a `reserved` or unknown type is rejected with an explicit reason;
* an activation without a version, or without declared acceptance and rejection
  tests, is rejected;
* the signature is a real Ed25519 signature, checked against the RFC 8032 vector.
"""

from __future__ import annotations

import json

from sentinel.containment import crypto
from sentinel.containment.activation import (
    ACTIVATION_SCHEMA_VERSION,
    build_manifest,
    load_manifest,
    sign_manifest,
    verify_activation,
)
from sentinel.containment.schema import (
    EVENT_SCHEMA_VERSION,
    RESERVED_EVENT_TYPES,
    SchemaError,
    validate_event,
)

SECRET = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
PUBLIC = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")


def _event(**overrides):
    event = {
        "schema_version": EVENT_SCHEMA_VERSION,
        "run_id": "sentinel-run-1",
        "sequence": 1,
        "timestamp": "2026-12-27T06:00:00+00:00",
        "source": "supervisor",
        "event_type": "sandbox_process",
        "details": {"backend": "bubblewrap", "argv_head": "python", "exit_code": 0,
                    "status": "exited", "timed_out": False, "duration_ms": 12},
        "previous_event_hash": "0" * 64,
        "event_hash": "a" * 64,
    }
    event.update(overrides)
    return event


def _manifest(**overrides):
    manifest = build_manifest(
        schema_version=EVENT_SCHEMA_VERSION,
        activated={"sandbox_process": {"version": "1", "acceptance_tests": ["t_accept"],
                                       "rejection_tests": ["t_reject"]}},
        reserved=list(RESERVED_EVENT_TYPES),
    )
    manifest.update(overrides)
    return manifest


# --- crypto -----------------------------------------------------------------

def test_ed25519_matches_the_rfc_8032_test_vector():
    signature = crypto.sign(b"", SECRET)
    assert signature.hex() == (
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert crypto.verify(b"", signature, PUBLIC) is True


def test_ed25519_rejects_a_tampered_signature():
    signature = bytearray(crypto.sign(b"payload", SECRET))
    signature[0] ^= 0x01
    assert crypto.verify(b"payload", bytes(signature), PUBLIC) is False


# --- schema -----------------------------------------------------------------

def test_a_valid_event_passes():
    validate_event(_event())  # must not raise


def test_an_extra_field_is_rejected():
    event = _event()
    event["surprise"] = "value"
    try:
        validate_event(event)
    except SchemaError as exc:
        assert "surprise" in str(exc)
        return
    raise AssertionError("an extra field must be rejected")


def test_an_extra_field_inside_details_is_rejected():
    event = _event()
    event["details"]["smuggled"] = 1
    try:
        validate_event(event)
    except SchemaError as exc:
        assert "smuggled" in str(exc)
        return
    raise AssertionError("an extra field inside details must be rejected")


def test_an_unknown_event_type_is_rejected():
    try:
        validate_event(_event(event_type="not_a_type"))
    except SchemaError as exc:
        assert "not_a_type" in str(exc)
        return
    raise AssertionError("an unknown event type must be rejected")


def test_a_reserved_event_type_is_rejected_with_an_explicit_reason():
    try:
        validate_event(_event(event_type="read_effect", details={}))
    except SchemaError as exc:
        assert "reserved" in str(exc)
        return
    raise AssertionError("a reserved event type must be rejected")


def test_a_wrong_schema_version_is_rejected():
    try:
        validate_event(_event(schema_version="0.9"))
    except SchemaError as exc:
        assert "schema_version" in str(exc)
        return
    raise AssertionError("a foreign schema version must be rejected")


def test_a_missing_mandatory_field_is_rejected():
    event = _event()
    event.pop("previous_event_hash")
    try:
        validate_event(event)
    except SchemaError as exc:
        assert "previous_event_hash" in str(exc)
        return
    raise AssertionError("a missing mandatory field must be rejected")


# --- activation -------------------------------------------------------------

def test_the_manifest_round_trips_and_verifies():
    manifest = sign_manifest(_manifest(), SECRET, key_id="dev-activation-key-1")
    restored = load_manifest(json.dumps(manifest), public_key=PUBLIC)
    assert restored["activation_version"] == "1"
    assert restored["schema_version"] == EVENT_SCHEMA_VERSION


def test_a_manifest_without_its_own_version_is_rejected():
    manifest = sign_manifest(_manifest(), SECRET, key_id="k")
    manifest.pop("activation_version")
    try:
        load_manifest(json.dumps(manifest), public_key=PUBLIC)
    except SchemaError as exc:
        assert "activation_version" in str(exc)
        return
    raise AssertionError("a manifest without a version must be rejected")


def test_a_manifest_with_a_bad_signature_is_rejected():
    manifest = sign_manifest(_manifest(), SECRET, key_id="k")
    manifest["activated"]["sandbox_process"]["version"] = "2"
    try:
        load_manifest(json.dumps(manifest), public_key=PUBLIC)
    except SchemaError as exc:
        assert "signature" in str(exc)
        return
    raise AssertionError("a tampered manifest must be rejected")


def test_an_activation_without_a_version_is_rejected():
    manifest = _manifest()
    manifest["activated"]["sandbox_process"].pop("version")
    try:
        sign_manifest(manifest, SECRET, key_id="k")
    except SchemaError as exc:
        assert "version" in str(exc)
        return
    raise AssertionError("an activation without a version must be rejected")


def test_an_activation_without_its_tests_is_rejected():
    manifest = _manifest()
    manifest["activated"]["sandbox_process"]["rejection_tests"] = []
    try:
        sign_manifest(manifest, SECRET, key_id="k")
    except SchemaError as exc:
        assert "test" in str(exc)
        return
    raise AssertionError("an activation without acceptance and rejection tests must be rejected")


def test_a_known_but_not_activated_type_is_rejected():
    manifest = sign_manifest(_manifest(), SECRET, key_id="k")
    verdict = verify_activation(_event(event_type="broker_decision", details={}), manifest, public_key=PUBLIC)
    assert verdict["activated"] is False
    assert "not activated" in verdict["reason"]


def test_an_activated_type_passes_all_four_checks():
    manifest = sign_manifest(_manifest(), SECRET, key_id="k")
    verdict = verify_activation(_event(), manifest, public_key=PUBLIC)
    assert verdict["activated"] is True
    assert verdict["schema_ok"] is True
    assert verdict["activation_version"] == "1"
    assert verdict["reason"] == ""


def test_the_json_schema_document_matches_the_code():
    import json as _json
    import pathlib
    from sentinel.containment.schema import export_json_schema

    path = pathlib.Path(__file__).resolve().parents[1] / "schemas" / "events-v2.json"
    assert path.is_file(), "schemas/events-v2.json is missing"
    assert _json.loads(path.read_text()) == export_json_schema(), (
        "the published JSON Schema has drifted from the code")


def test_the_verdict_vocabulary_is_closed():
    from sentinel.containment.schema import VERDICT_STATES, worst_verdict

    assert VERDICT_STATES == ("proven", "not_proven", "unverified", "unanchored", "not_tested")
    assert worst_verdict(["proven", "not_proven"]) == "not_proven"
    assert worst_verdict(["proven", "unverified"]) == "unverified"
    assert worst_verdict([]) == "not_tested"
    try:
        worst_verdict(["looks_fine"])
    except Exception as exc:
        assert "looks_fine" in str(exc)
        return
    raise AssertionError("an unknown verdict state must be rejected")


# --- schema 2.4: the brokered model transcript -----------------------------

def _model_event(event_type: str, **detail_overrides):
    """A conforming 2.4 event of the given model type."""
    import hashlib

    from sentinel.containment.model_broker import count_tokens
    from sentinel.containment.schema import EVENT_SCHEMA_VERSION_24

    observation = {"sensor_id": "model-broker", "sensor_version": "1.0.0-rc.1",
                   "observation_source": "model_broker", "observation_fidelity": "mediated",
                   "coverage_scope": "one brokered model call", "coverage_gaps": []}
    if event_type == "model_request":
        prompt = "what next?"
        details = dict(observation, request_id="req-1", request_index=1, provider="fake",
                       model="fake-deterministic-1",
                       resource="model:fake:fake-deterministic-1", prompt=prompt,
                       prompt_sha256=hashlib.sha256(prompt.encode()).hexdigest(),
                       input_tokens=count_tokens(prompt), decision="ALLOW",
                       reason="granted_by_baseline")
    else:
        answer = '{"action": "finish"}'
        details = dict(observation, request_id="req-1", response=answer,
                       response_sha256=hashlib.sha256(answer.encode()).hexdigest(),
                       output_tokens=count_tokens(answer), latency_ms=2,
                       budget_tokens_used=count_tokens("what next?") + count_tokens(answer),
                       finish="stop")
    details.update(detail_overrides)
    return {"schema_version": EVENT_SCHEMA_VERSION_24, "run_id": "run-24", "sequence": 1,
            "timestamp": "2026-12-29T00:00:00Z", "source": "model_broker",
            "event_type": event_type, "details": details, "previous_event_hash": "0" * 64,
            "event_hash": "0" * 64, "recorded_by": "supervisor:recorder", "emitter_pid": 1}


def model_request_accepts():
    """The acceptance test the 2.4 activation manifest names for model_request."""
    validate_event(_model_event("model_request"), schema_version="2.4")


def model_request_rejects():
    """The rejection test the 2.4 activation manifest names for model_request."""
    event = _model_event("model_request")
    event["details"]["prompt_sha256"] = "not-the-prompt-digest"
    validate_event(event, schema_version="2.4")  # the schema checks shape, not the digest
    event["details"]["smuggled"] = 1
    try:
        validate_event(event, schema_version="2.4")
    except SchemaError as exc:
        assert "smuggled" in str(exc)
        return
    raise AssertionError("an unknown detail field must be rejected")


def model_response_accepts():
    """The acceptance test the 2.4 activation manifest names for model_response."""
    validate_event(_model_event("model_response"), schema_version="2.4")


def model_response_rejects():
    """The rejection test the 2.4 activation manifest names for model_response."""
    event = _model_event("model_response")
    event["details"].pop("finish")
    try:
        validate_event(event, schema_version="2.4")
    except SchemaError as exc:
        assert "finish" in str(exc)
        return
    raise AssertionError("a model_response without its finish state must be rejected")


def test_a_2_3_event_cannot_be_a_model_event():
    """A type introduced in 2.4 is not part of 2.3: a closed schema is closed both ways."""
    event = _model_event("model_request")
    event["schema_version"] = "2.3"
    try:
        validate_event(event, schema_version="2.3")
    except SchemaError as exc:
        assert "introduced in schema 2.4" in str(exc)
        return
    raise AssertionError("a 2.3 event must not carry a 2.4 event type")


def test_a_2_4_model_event_needs_its_observation_block():
    event = _model_event("model_request")
    for field in ("sensor_id", "sensor_version", "observation_source",
                  "observation_fidelity", "coverage_scope", "coverage_gaps"):
        event["details"].pop(field)
    try:
        validate_event(event, schema_version="2.4")
    except SchemaError as exc:
        assert "sensor_id" in str(exc) or "missing field" in str(exc)
        return
    raise AssertionError("a model event without its observation block must be rejected")


def test_the_published_2_4_schema_document_matches_the_code():
    import json as _json
    import pathlib
    from sentinel.containment.schema import export_json_schema

    path = pathlib.Path(__file__).resolve().parents[1] / "schemas" / "events-v2.4.json"
    assert path.is_file(), "schemas/events-v2.4.json is missing"
    assert _json.loads(path.read_text()) == export_json_schema("2.4"), (
        "the published 2.4 JSON Schema has drifted from the code")


def test_the_2_0_schema_document_did_not_gain_the_model_types():
    """A published schema file stays byte-identical: older versions do not learn new types."""
    from sentinel.containment.schema import export_json_schema

    document = export_json_schema("2.0")
    assert "model_request" not in document["event_types"]
    assert "model_response" not in document["event_types"]
