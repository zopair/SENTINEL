# Evidence schema specification, generation 2

The schema answers one question: what shape may an event have. It is defined in
`sentinel/containment/schema.py`, published as a JSON Schema document in
`schemas/events-v2.json`, and checked by `tests/test_event_schema.py`, which fails if
the two drift apart.

## Version and fingerprint

`EVENT_SCHEMA_VERSION = "2.0"`. The fingerprint a bundle records is the sha256 of the
published JSON Schema document, and the verifier recomputes it from the file it read.
A schema is frozen once, at the end of Phase A; after that, a new event type means a
new schema version, never an addition to this one.

## Envelope

Every event carries: `schema_version`, `run_id`, `sequence`, `timestamp`, `source`,
`event_type`, `details`, `previous_event_hash`, `event_hash`. Optional: `source_counter`,
`key_id`, `signature`.

The envelope is closed. An unknown field is an error, not a warning: a verifier that
ignores what it does not recognise cannot be reimplemented by anyone else.

## Event types

Activated in this generation (15): `sandbox_process`, `sandbox_configuration`,
`namespace_observation`, `admin_access_probe`, `filesystem_observation`,
`authorization_decision`, `mediated_effect`, `agent_report`, `policy_loaded`,
`policy_decision_request`, `identity_observation`, `source_registration`,
`source_checkpoint`, `session_finalization`, `run_manifest`.

Defined but reserved (3): `read_effect`, `secret_use`, `delegation_grant`. A reserved
type is refused twice — by the schema validator and again by the activation manifest —
so no single edit can activate it early.

`source_checkpoint` is the one type whose envelope `source` is the emitting source
itself, because the roadmap has each source sign its own checkpoints. `agent_report`
carries the agent's own account; it is recorded as documented hearsay and is never a
criterion.

## Validation and rejection rules

Rejected: an unknown field; a missing mandatory field; a wrong type; a boolean where an
integer is required; a reserved type; a type the activation manifest does not activate;
an event whose `source` is not the one the schema fixes for that type; an event whose
details carry a field the type does not define.

Explicitly nullable: `mediated_effect.sha256` may be null, because a refused effect has
no artifact and the event must be able to say so. Null is a value; a missing field is an
error.

## Canonical serialization

One encoding, used for every hash and every signature:

* keys sorted, no insignificant whitespace, `,` and `:` separators
  (`sentinel.containment.broker.canonical`);
* text as UTF-8, not ASCII-escaped, so the same string hashes the same everywhere;
* integers only — a float in a field that means a count is a type error;
* one time representation: `YYYY-MM-DDTHH:MM:SSZ` (optional fractional seconds). The
  verifier rejects any other form, because two encoders that disagree about a timestamp
  produce two different hashes for the same moment.

The verifier checks canonical form before it checks any security claim, so a bundle that
cannot be read the same way twice never reaches the criteria.

## Hashing and signing

For each event: the body is the envelope without `event_hash` and `signature`;
`event_hash` is the sha256 of the canonical body; the signature is Ed25519 over the
canonical body including `event_hash`. A verifier recomputes both.

## Schema versions after 2.0

This document defines the 2.0 shapes. Two additive versions follow it, and neither changes
what is written here:

- **2.1** activates `read_effect` and `secret_use`, and requires every observation event to
  carry the observation block: `sensor_id`, `sensor_version`, `observation_source`,
  `observation_fidelity`, `coverage_scope`, `coverage_gaps`.
- **2.2** retires `read_effect` and adds `read_authorization`, which records the request and
  the broker's decision and makes no claim about execution. See
  [EVIDENCE_SCHEMA_2_2.md](EVIDENCE_SCHEMA_2_2.md).

Each version's machine-readable document is generated from `sentinel/containment/schema.py`
and checked against it by `tests/test_event_schema.py`.
