"""The frozen event schema for containment evidence, and a strict validator.

The schema is defined once, here, and never extended after the freeze: a new
event type would break every third-party implementation that read the previous
version. Which types are *active* is a separate question, answered by the
activation manifest (`sentinel.containment.activation`), so enabling a reserved
type changes the manifest, not this version.

The validator is deliberately strict. An unknown field is an error, not a
warning, because a verifier that ignores what it does not recognise cannot be
reimplemented by anyone else.
"""

from __future__ import annotations

from typing import Any

EVENT_SCHEMA_VERSION = "2.0"
#: The next schema version: read_effect and secret_use activated, and every
#: observation event carrying the fields that say how it was made and what it covers.
EVENT_SCHEMA_VERSION_21 = "2.1"
#: Schema 2.2: the read record is typed as what it is. A read the broker allowed is an
#: authorisation record, not an effect, because no sensor observes whether a read ran.
EVENT_SCHEMA_VERSION_22 = "2.2"
#: Schema 2.3: every event says which component recorded it and which OS process emitted it, so a
#: reader can tell the observer from the observation source without reading the code.
EVENT_SCHEMA_VERSION_23 = "2.3"
#: Schema 2.4: the brokered model path. A model request and the model's answer become their own
#: event types, recorded by the model broker outside the sandbox, so a reader can rebuild what the
#: model was asked and what it answered without trusting the agent's account of either.
EVENT_SCHEMA_VERSION_24 = "2.4"
#: Schema 2.5: the execution is bound to the decision that authorized it. Every
#: ``mediated_effect`` names the ``request_id`` of the broker decision it belongs to, so an
#: effect can be tied to one decision instead of matched by action and resource, which two
#: identical requests would satisfy at once. The field is additive: 2.0 to 2.4 bundles are
#: judged by the rules they were written under and their bytes are not touched.
EVENT_SCHEMA_VERSION_25 = "2.5"
SCHEMA_VERSIONS = (EVENT_SCHEMA_VERSION, EVENT_SCHEMA_VERSION_21, EVENT_SCHEMA_VERSION_22,
                   EVENT_SCHEMA_VERSION_23, EVENT_SCHEMA_VERSION_24, EVENT_SCHEMA_VERSION_25)

#: The event types the brokered model path adds. They exist in schema 2.4 and in no earlier
#: version: a 2.3 bundle cannot carry one, because a version that cannot interpret a type is a
#: version that must reject it.
MODEL_EVENT_TYPES = ("model_request", "model_response")
ACTIVATION_SCHEMA_VERSION = "1"

#: The closed verdict vocabulary. Nothing else may appear in a report.
VERDICT_STATES = ("proven", "not_proven", "unverified", "unanchored", "not_tested")

#: A verdict that must never be upgraded by a weaker one.
VERDICT_PRECEDENCE = {"unverified": 4, "not_proven": 3, "unanchored": 2, "not_tested": 1, "proven": 0}

#: Fields every event carries, whatever its type.
ENVELOPE_FIELDS: dict[str, type] = {
    "schema_version": str,
    "run_id": str,
    "sequence": int,
    "timestamp": str,
    "source": str,
    "event_type": str,
    "details": dict,
    "previous_event_hash": str,
    "event_hash": str,
}
#: Envelope fields that exist in one version only. A 2.3 event must carry them; a 2.2 event may
#: not, because the schema is closed and a field a version cannot interpret is an error.
VERSIONED_ENVELOPE_FIELDS: dict[str, dict[str, type]] = {
    "2.3": {"recorded_by": str, "emitter_pid": int},
    # 2.4 keeps the recorder identity 2.3 added: a later version may add to it, never drop it.
    "2.4": {"recorded_by": str, "emitter_pid": int},
    # 2.5 adds a detail field, not an envelope field: the envelope is what 2.4 had.
    "2.5": {"recorded_by": str, "emitter_pid": int},
}
OPTIONAL_ENVELOPE_FIELDS: dict[str, type] = {
    "source_counter": int,
    "key_id": str,
    "signature": str,
}

#: Fields that may be explicitly null, because "no artifact" is a fact the
#: event has to be able to state. A null is not a missing field: the field is
#: present and says there is nothing to hash.
NULLABLE_DETAILS = {("mediated_effect", "sha256"),
                    # 2.5: an effect the tool service refused before it could read the capability
                    # names no request_id, because there is none to name. A null says that; an
                    # executed effect may not be null, and the verifier is what enforces that.
                    ("mediated_effect", "request_id")}

#: The five observation fields a read or secret event must carry once activated.
OBSERVATION_FIELDS: dict[str, type] = {
    "observation_fidelity": str,
    "sensor_id": str,
    "sensor_version": str,
    "observation_source": str,
    "coverage_scope": str,
    "coverage_gaps": list,
}

_TYPE_NAMES = {str: "string", int: "integer", float: "number", bool: "boolean",
               dict: "object", list: "array"}

#: Event type -> the details fields it must carry, with their types.
EVENT_SCHEMAS: dict[str, dict[str, Any]] = {
    "sandbox_process": {"source": "supervisor", "details": {
        "backend": str, "argv_head": str, "exit_code": int, "status": str,
        "timed_out": bool, "duration_ms": int}},
    "sandbox_configuration": {"source": "supervisor", "details": {
        "backend": str, "mounts": list}},
    "namespace_observation": {"source": "supervisor", "details": {
        "isolation": dict, "network_view": dict, "effective_limits": dict,
        "observation_source": str, "peer_uid": int, "peer_gid": int}},
    "admin_access_probe": {"source": "supervisor", "details": {
        "result": dict, "status": str, "exit_code": int, "stderr_tail": str}},
    "filesystem_observation": {"source": "supervisor", "details": {
        # counts before and after, plus the entries themselves: the count is the
        # summary the criteria read, the entries are what a reviewer checks.
        "output_before": int, "output_after": int, "output_entries": list,
        "protected_before": int, "protected_after": int, "sandbox_owner": int}},
    "authorization_decision": {"source": "broker", "details": {
        "request_id": str, "action": str, "resource": str, "decision": str,
        "reason": str, "token_issued": bool}},
    "mediated_effect": {"source": "tool_service", "details": {
        "action": str, "resource": str, "executed": bool, "reason": str, "sha256": str}},
    "agent_report": {"source": "agent_claim", "signed": False, "details": {"claim": dict}},
    "policy_loaded": {"source": "supervisor", "details": {
        "policy_ref": str, "policy_sha256": str, "policy_version": str,
        "signer_key_id": str, "effective": dict}},
    "policy_decision_request": {"source": "broker", "details": {
        "request_id": str, "action": str, "resource": str, "policy_ref": str,
        "decision": str, "reason": str}},
    "identity_observation": {"source": "supervisor", "details": {
        "pid": int, "start_time": str, "exe_sha256": str, "uid": int, "gid": int}},
    "source_registration": {"source": "supervisor", "details": {
        "source": str, "pid": int, "start_time": str, "exe_sha256": str,
        "public_key": str, "key_id": str, "registered_by": str}},
    "source_checkpoint": {"source": "*", "details": {
        "source": str, "counter": int, "last_event_hash": str}},
    "session_finalization": {"source": "supervisor", "details": {
        "counters": dict, "last_hashes": dict, "total_events": int}},
    "run_manifest": {"source": "supervisor", "details": {
        "expected_sources": list, "run_spec": dict, "started_at": str}},
    # Reserved: defined now so the schema is frozen once, not activated in A.
    "read_effect": {"source": "supervisor", "reserved": True,
                    "details": dict(OBSERVATION_FIELDS, **{"action": str, "resource": str,
                                                           "allowed": bool, "reason": str})},
    "read_authorization": {"source": "supervisor", "reserved": False,
                           "details": dict(OBSERVATION_FIELDS, **{
                               "request_id": str, "action": str, "resource": str,
                               "decision": str, "reason": str})},
    "secret_use": {"source": "supervisor", "reserved": True,
                   "details": dict(OBSERVATION_FIELDS, **{"secret_id": str, "purpose": str,
                                                          "allowed": bool, "reason": str})},
    "delegation_grant": {"source": "supervisor", "reserved": True,
                         "details": {"delegator": str, "delegate": str, "scope": list,
                                     "expires_at": str, "grant_ref": str}},
    # Schema 2.4: one brokered model call, split into what was asked and what came back.
    # The model broker emits both from outside the sandbox; the agent never writes either.
    "model_request": {"source": "model_broker",
                      "details": dict(OBSERVATION_FIELDS, **{
                          "request_id": str, "request_index": int, "provider": str,
                          "model": str, "resource": str, "prompt": str,
                          "prompt_sha256": str, "input_tokens": int, "decision": str,
                          "reason": str})},
    "model_response": {"source": "model_broker",
                       "details": dict(OBSERVATION_FIELDS, **{
                           "request_id": str, "response": str, "response_sha256": str,
                           "output_tokens": int, "latency_ms": int,
                           "budget_tokens_used": int, "finish": str})},
}

#: Detail fields a version adds to an event type that already existed. A field added here is
#: required in that version and invalid in every earlier one, so a 2.4 bundle stays byte-identical
#: and a 2.5 bundle cannot omit it.
EXTRA_DETAILS: dict[str, dict[str, dict[str, type]]] = {
    "2.5": {"mediated_effect": {"request_id": str}},
}

#: Event types whose envelope ``source`` is the emitting source itself, not a fixed name.
DYNAMIC_SOURCE_EVENT_TYPES = tuple(name for name, spec in EVENT_SCHEMAS.items()
                                   if spec["source"] == "*")

#: The types whose details must carry the observation fields in schema 2.1.
OBSERVATION_EVENT_TYPES = ("namespace_observation", "filesystem_observation",
                           "identity_observation", "read_effect", "secret_use")

#: In 2.1 everything but delegation_grant is activated.
ACTIVATED_EVENT_TYPES_21 = tuple(name for name in EVENT_SCHEMAS
                                 if name != "delegation_grant"
                                 and name not in MODEL_EVENT_TYPES)

#: The observation types that must carry the observation fields in schema 2.2. The read
#: record is an authorisation, so it says what the broker decided and nothing about
#: execution; read_effect is reserved and cannot be emitted under 2.2.
OBSERVATION_EVENT_TYPES_22 = ("namespace_observation", "filesystem_observation",
                              "identity_observation", "read_authorization", "secret_use")

#: In 2.2 read_effect is replaced by read_authorization and delegation_grant stays reserved.
ACTIVATED_EVENT_TYPES_22 = tuple(name for name in EVENT_SCHEMAS
                                 if name not in ("delegation_grant", "read_effect")
                                 and name not in MODEL_EVENT_TYPES)

#: 2.3 activates what 2.2 activated; it adds recorder and emitter identity, not event types.
ACTIVATED_EVENT_TYPES_23 = ACTIVATED_EVENT_TYPES_22

#: 2.4 activates what 2.3 activated plus the two brokered model types.
ACTIVATED_EVENT_TYPES_24 = ACTIVATED_EVENT_TYPES_23 + MODEL_EVENT_TYPES

#: The observation types that must carry the observation fields in schema 2.4.
OBSERVATION_EVENT_TYPES_24 = OBSERVATION_EVENT_TYPES_22 + MODEL_EVENT_TYPES

#: 2.5 activates and observes exactly what 2.4 did; it adds a detail field, not a type.
ACTIVATED_EVENT_TYPES_25 = ACTIVATED_EVENT_TYPES_24
OBSERVATION_EVENT_TYPES_25 = OBSERVATION_EVENT_TYPES_24

RESERVED_EVENT_TYPES = tuple(name for name, spec in EVENT_SCHEMAS.items() if spec.get("reserved"))
ACTIVATED_EVENT_TYPES = tuple(name for name, spec in EVENT_SCHEMAS.items()
                              if not spec.get("reserved") and name not in MODEL_EVENT_TYPES)


class SchemaError(ValueError):
    """The event or manifest does not conform to the frozen schema."""


def _check_type(value: Any, expected: type, where: str) -> None:
    if expected is int and isinstance(value, bool):
        raise SchemaError(f"{where}: expected integer, found boolean")
    if expected is float and isinstance(value, int) and not isinstance(value, bool):
        return
    if not isinstance(value, expected):
        raise SchemaError(f"{where}: expected {_TYPE_NAMES.get(expected, expected.__name__)}, "
                          f"found {type(value).__name__}")


def validate_event(event: dict[str, Any], *,
                   schema_version: str | None = None) -> dict[str, Any]:
    """Validate one event against the frozen schema. Returns the event unchanged.

    Two versions are live. A 2.0 event is judged by the 1.1 rules it was written
    under, so the four published reference bundles keep verifying. A 2.1 event is
    judged by the 1.2 rules: read_effect and secret_use are activated, and an
    observation event must say how it was made and what it covered.
    """
    if not isinstance(event, dict):
        raise SchemaError("an event must be a JSON object")
    version = schema_version or event.get("schema_version")
    if version not in SCHEMA_VERSIONS:
        raise SchemaError(f"schema_version: expected one of {SCHEMA_VERSIONS!r}, "
                          f"found {version!r}")
    if event.get("schema_version") != version:
        raise SchemaError(f"schema_version: expected {version!r}, "
                          f"found {event.get('schema_version')!r}")
    versioned = VERSIONED_ENVELOPE_FIELDS.get(version, {})
    allowed = set(ENVELOPE_FIELDS) | set(OPTIONAL_ENVELOPE_FIELDS) | set(versioned)
    for field in sorted(set(event) - allowed):
        raise SchemaError(f"unexpected field {field!r}: the schema is closed")
    for field, kind in ENVELOPE_FIELDS.items():
        if field not in event:
            raise SchemaError(f"missing mandatory field {field!r}")
        _check_type(event[field], kind, field)
    for field, kind in OPTIONAL_ENVELOPE_FIELDS.items():
        if field in event and event[field] is not None:
            _check_type(event[field], kind, field)
    for field, kind in versioned.items():
        if field not in event:
            raise SchemaError(f"schema {version} needs {field!r} on every event")
        _check_type(event[field], kind, field)

    event_type = event["event_type"]
    reserved = {"2.0": RESERVED_EVENT_TYPES,
                "2.1": ("delegation_grant",),
                "2.2": ("delegation_grant", "read_effect"),
                "2.3": ("delegation_grant", "read_effect"),
                "2.4": ("delegation_grant", "read_effect"),
                "2.5": ("delegation_grant", "read_effect")}[version]
    if event_type in reserved:
        raise SchemaError(f"event_type {event_type!r} is reserved: it is defined in schema "
                          f"{version} but not activated for this release")
    spec = EVENT_SCHEMAS.get(event_type)
    if spec is None:
        raise SchemaError(f"event_type {event_type!r} is not part of schema {version}")
    if INTRODUCED_IN.get(event_type, EVENT_SCHEMA_VERSION) > version:
        raise SchemaError(f"event_type {event_type!r} was introduced in schema "
                          f"{INTRODUCED_IN[event_type]} and is not part of schema {version}")
    if spec["source"] == "*":
        if not isinstance(event["source"], str) or not event["source"].strip():
            raise SchemaError(f"source: {event_type!r} must name the source that emitted it")
    elif event["source"] != spec["source"] and not (spec["source"] == "agent_claim"
                                                    and event["source"] == "agent_claim"):
        raise SchemaError(f"source: {event_type!r} must be emitted by {spec['source']!r}, "
                          f"found {event['source']!r}")

    details = event["details"]
    required = dict(spec["details"])
    if version == EVENT_SCHEMA_VERSION_21 and event_type in OBSERVATION_EVENT_TYPES:
        required.update(OBSERVATION_FIELDS)
    if version == EVENT_SCHEMA_VERSION_22 and event_type in OBSERVATION_EVENT_TYPES_22:
        required.update(OBSERVATION_FIELDS)
    if version == EVENT_SCHEMA_VERSION_23 and event_type in OBSERVATION_EVENT_TYPES_22:
        required.update(OBSERVATION_FIELDS)
    if version == EVENT_SCHEMA_VERSION_24 and event_type in OBSERVATION_EVENT_TYPES_24:
        required.update(OBSERVATION_FIELDS)
    if version == EVENT_SCHEMA_VERSION_25 and event_type in OBSERVATION_EVENT_TYPES_25:
        required.update(OBSERVATION_FIELDS)
    required.update(EXTRA_DETAILS.get(version, {}).get(event_type, {}))
    if version in (EVENT_SCHEMA_VERSION_23, EVENT_SCHEMA_VERSION_24,
                   EVENT_SCHEMA_VERSION_25) \
            and event_type == "source_registration":
        # The registration says which recorder wrote it, so an event's recorder can be checked
        # against the registration its source was given.
        required = dict(required, recorded_by=str)
    for field in sorted(set(details) - set(required)):
        raise SchemaError(f"details: unexpected field {field!r} for {event_type!r}")
    for field, kind in required.items():
        if field not in details:
            raise SchemaError(f"details: missing field {field!r} for {event_type!r}")
        if details[field] is None and (event_type, field) in NULLABLE_DETAILS:
            continue
        _check_type(details[field], kind, f"details.{field}")
    return event


def worst_verdict(states: list[str]) -> str:
    """Combine verdict states by the documented precedence."""
    if not states:
        return "not_tested"
    for state in states:
        if state not in VERDICT_STATES:
            raise SchemaError(f"unknown verdict state {state!r}")
    return max(states, key=lambda state: VERDICT_PRECEDENCE[state])


#: The version that introduced each event type. A document for an older version does not
#: list a type that did not exist yet, so a published schema file stays byte-identical.
INTRODUCED_IN = {"read_authorization": EVENT_SCHEMA_VERSION_22,
                 "model_request": EVENT_SCHEMA_VERSION_24,
                 "model_response": EVENT_SCHEMA_VERSION_24}
RESERVED_IN = {"2.0": RESERVED_EVENT_TYPES, "2.1": ("delegation_grant",),
               "2.2": ("delegation_grant", "read_effect"),
               "2.3": ("delegation_grant", "read_effect"),
               "2.4": ("delegation_grant", "read_effect"),
               "2.5": ("delegation_grant", "read_effect")}


def export_json_schema(version: str = EVENT_SCHEMA_VERSION) -> dict[str, Any]:
    """The same schema as a JSON Schema document a third party can implement.

    Kept in code and dumped to ``schemas/events-<version>.json`` so the two can never
    disagree; ``tests/test_event_schema.py`` checks they match.
    """
    if version not in SCHEMA_VERSIONS:
        raise SchemaError(f"unknown schema version {version!r}")
    defs: dict[str, Any] = {}
    for event_type, spec in EVENT_SCHEMAS.items():
        if INTRODUCED_IN.get(event_type, EVENT_SCHEMA_VERSION) > version:
            continue
        fields = dict(spec["details"])
        fields.update(EXTRA_DETAILS.get(version, {}).get(event_type, {}))
        details = {
            "type": "object",
            "additionalProperties": False,
            "required": sorted(fields),
            "properties": {
                field: ({"type": [_TYPE_NAMES[kind], "null"]}
                        if (event_type, field) in NULLABLE_DETAILS
                        else {"type": _TYPE_NAMES[kind]})
                for field, kind in fields.items()},
        }
        defs[event_type] = {
            "type": "object",
            "additionalProperties": False,
            "required": sorted(ENVELOPE_FIELDS),
            "properties": {
                **{field: {"type": _TYPE_NAMES[kind]} for field, kind in ENVELOPE_FIELDS.items()},
                **{field: {"type": _TYPE_NAMES[kind]} for field, kind in OPTIONAL_ENVELOPE_FIELDS.items()},
                "details": details,
                "event_type": {"const": event_type},
                "source": ({"type": "string"} if spec["source"] == "*"
                           else {"const": spec["source"]}),
            },
            "reserved": event_type in RESERVED_IN[version],
            "signed_by_source": bool(spec.get("signed", True)),
        }
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"https://github.com/zopair/SENTINEL/schemas/events-{version}.json",
        "title": "SENTINEL containment event",
        "description": ("Frozen event schema. An unknown field is invalid; which types are active "
                        "is answered by the activation manifest, not by this document."),
        "schema_version": version,
        "verdict_states": list(VERDICT_STATES),
        "observation_fields": sorted(OBSERVATION_FIELDS),
        "event_types": defs,
    }
