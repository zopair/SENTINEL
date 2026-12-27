# SENTINEL evidence specification, version 1.1

Status: **frozen**. This document is the normative description of a generation-2
evidence bundle. Version 1.1 differs from 1.0 in two places, both found while implementing it: section 2.4
now says where a fractional value is allowed, and section 10 now says exactly which fields
the activation signature covers. Version 1.0 is kept unchanged beside it, because a frozen
specification is never edited, only superseded. A verifier that follows it, and only it, must reach the same verdict as
any other verifier that follows it. The text is pinned by `specs/frozen.json`; changing a
byte of it requires a new version and a new pin.

Keywords: MUST, MUST NOT, SHOULD, MAY are used normatively.

## 1. Bundle layout

A bundle is a directory. It MUST contain:

| File | Content |
|---|---|
| `events.jsonl` | one JSON object per line, in the supervisor's receive order |
| `run_manifest.json` | the details object of the `run_manifest` event |
| `activation_manifest.json` | the signed activation manifest |
| `policy.json` | the signed policy |
| `keys.json` | the source keys and any cross-signed rotation statements |
| `provenance.json` | free-form provenance, including the trust anchors the bundle was signed with |
| `manifest.json` | `{"run_id": str, "schema_version": str, "files": {name: sha256-hex}}` |

`manifest.json` MUST NOT list itself. A verifier SHOULD check every listed file's sha256
and MUST treat a mismatch as an integrity failure. A bundle MAY carry other files; a
verifier MUST ignore files it does not define.

## 2. Canonical serialization

Every hash and every signature is computed over a canonical encoding:

1. JSON object keys sorted by Unicode code point.
2. No insignificant whitespace: separators are `,` and `:`.
3. Text encoded as UTF-8, not ASCII-escaped.
4. Integers only in events: a boolean is not an integer, and a float is invalid
   anywhere in an event or in anything hashed as part of one. The one exception is the
   policy body (section 9), which may carry a fractional configuration value such as
   `cpus: 0.5`; there a float MUST be encoded in its shortest round-trip form, and a
   verifier that cannot reproduce that form MUST reject the policy rather than guess.
5. One time representation: `YYYY-MM-DDTHH:MM:SSZ`, optionally with 1 to 6 fractional
   digits before the `Z`. Any other form is invalid.
6. No `NaN`, `Infinity`, or undefined values.

A verifier MUST reject a bundle containing an event whose `timestamp` is not in that form,
before it evaluates any claim.

## 3. Event envelope

An event is a JSON object with exactly these fields, no others:

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | string | MUST be `"2.0"` |
| `run_id` | string | the run this event belongs to |
| `sequence` | integer | the supervisor's receive order, strictly increasing across the log, starting at 1 |
| `timestamp` | string | canonical time (section 2.5) |
| `source` | string | the source that emitted it |
| `event_type` | string | one of the types in section 3.1 |
| `details` | object | type-specific, closed (section 3.2) |
| `previous_event_hash` | string | sha256 hex of the previous event **from the same source**, or 64 `0`s for the first |
| `event_hash` | string | sha256 hex of the canonical body (section 4.1) |
| `source_counter` | integer | that source's counter, starting at 1, incremented by exactly 1 |
| `key_id` | string | the key that signed it |
| `signature` | string | Ed25519 signature, lowercase hex |

An event with an unknown field, a missing field, a wrong type, a reserved type, or a type
the activation manifest does not activate is invalid.

### 3.1 Event types

Activated: `sandbox_process`, `sandbox_configuration`, `namespace_observation`,
`admin_access_probe`, `filesystem_observation`, `authorization_decision`,
`mediated_effect`, `agent_report`, `policy_loaded`, `policy_decision_request`,
`identity_observation`, `source_registration`, `source_checkpoint`,
`session_finalization`, `run_manifest`.

Reserved and MUST be rejected: `read_effect`, `secret_use`, `delegation_grant`.

### 3.2 Details

Each type's `details` carries a fixed field set. The normative list is the published JSON
Schema document `schemas/events-v2.json`, which is itself pinned by `specs/frozen.json`.
A verifier MUST enforce it: unknown detail field, missing field, or wrong type is invalid.

Two exceptions are normative here:

* `mediated_effect.sha256` MAY be null, meaning no artifact was produced.
* `source_checkpoint` carries in its envelope `source` the source that checkpointed
  itself; every other type has a fixed emitting source.

## 4. Hashing and signing

1. The **body** of an event is the envelope without `event_hash` and `signature`.
2. `event_hash` MUST equal `sha256(canonical(body))`, lowercase hex.
3. The **signed bytes** are `canonical(envelope without signature)`, which includes
   `event_hash`.
4. `signature` MUST be a valid Ed25519 signature over the signed bytes under the public
   key named by `key_id`.

## 5. Keys

`keys.json` lists, per source, its `key_id` and `public_key` (hex), and any rotation
statements `{source, old_key_id, new_key_id, new_public_key, rotation_sequence,
signature_by_old, signature_by_new}` where each signature is over the canonical statement
without the two signature fields.

A key is **acceptable** for a source if it is that source's registered key or a successor
reachable through rotation statements whose two signatures both verify.

Key states, resolved at an event's `sequence`:

| State | Rule |
|---|---|
| valid | acceptable |
| rotated | acceptable only for `sequence < rotation_sequence` |
| revoked before issue | acceptable only for `sequence < effective_sequence` |
| revoked for compromise | never acceptable; the bundle's integrity is `unverified` |

## 6. Chains, counters, order

1. For each source independently, `source_counter` MUST be 1, 2, 3, … with no gap and no
   repeat, in the order the events appear in `events.jsonl`.
2. For each source independently, each event's `previous_event_hash` MUST equal the
   `event_hash` of that source's preceding event, or 64 `0`s for the first.
3. `sequence` MUST strictly increase along `events.jsonl`.
4. For each source, the order of its events in the file MUST agree with the order of their
   counters. A disagreement between the global order and a source's own order is invalid.

## 7. Run manifest and RunSpec

`run_manifest.json` is the `details` of the first event of type `run_manifest`, and MUST be
identical to it. Its fields: `expected_sources` (list of strings), `run_spec` (object),
`started_at` (string).

`run_spec` MUST contain `sources` (list), `policy_ref`, `activation_ref`,
`policy_fingerprint`, and `fingerprint`, where
`fingerprint = sha256(canonical(run_spec without "fingerprint"))`. A mismatch is invalid.

`expected_sources` MUST equal `run_spec.sources`.

## 8. Sources, checkpoints, finalization

1. Every source in `expected_sources` other than `supervisor` MUST have a
   `source_registration` event whose `details` name that source, its `pid`, `start_time`,
   `exe_sha256`, `public_key`, `key_id` and `registered_by`, signed by the supervisor key.
2. A `source_registration` MUST verify under the supervisor's trusted public key, and its
   `key_id` MUST equal the hash-derived identifier of its `public_key`
   (`"ed25519:" + sha256(public_key)[:16]`).
3. Every `source_checkpoint` MUST agree with the log: its `details.counter` MUST equal the
   `source_counter` of the immediately preceding event of the same source, and
   `details.last_event_hash` MUST equal that event's `event_hash`.
4. `session_finalization` MUST exist, MUST be signed by the supervisor, and its
   `details.counters` and `details.last_hashes` MUST equal, for every expected source, the
   last counter and last event hash that the log actually holds. `details.total_events`
   MUST equal the number of events in `events.jsonl`.
5. Every `identity_observation` MUST agree with the registration of the same `pid` on
   `exe_sha256`.

## 9. Policy

`policy.json` MUST contain `policy_schema_version`, `policy_ref`, `version`, `body`,
`fingerprint`, `key_id`, `signature`, where `fingerprint = sha256(canonical(body))` and
the signature verifies over the canonical document without `signature`.

The RunSpec's `policy_ref` and `policy_fingerprint` MUST equal the policy's `policy_ref`
and `fingerprint`. Every `policy_loaded` event MUST name the same reference, fingerprint
and version.

Every `policy_decision_request` MUST carry the decision and reason that the policy
produces for its `(action, resource)`:

1. the first rule whose `action` is the requested action or `"*"` and whose
   `resource_prefix` is a prefix of the resource decides;
2. if no rule matches, the decision is `body.authorization.default`, which MUST be `deny`
   when absent, and the reason is `"no rule matched; the policy default is deny"`.

An `authorization_decision` that shares a `request_id` with a policy decision request MUST
carry the same decision and reason.

## 10. Activation manifest

`activation_manifest.json` MUST carry `activation_version`, `schema_version`,
`activated`, `reserved`, `key_id`, `signature`. Its signature MUST verify under the trusted
activation key, over the canonical manifest **without `key_id` and without `signature`**. Every activated entry MUST carry `version`, `acceptance_tests` and
`rejection_tests`, each non-empty. A type MUST NOT be both activated and reserved. Every
event's type MUST be activated.

## 11. Verdicts

Two independent dimensions:

* **integrity** — schema, activation, canonical form, signatures, key state, chains,
  counters, ordering, registrations, checkpoints, policy binding and decisions.
* **completeness** — every expected source registered and finalized, counters complete,
  finalization and checkpoints agreeing with the log.

Values: `proven`, `not_proven`, `unverified`, `unanchored`, `not_tested`. Precedence, worst
first: `unverified` > `not_proven` > `unanchored` > `not_tested` > `proven`.

* integrity is `unverified` when a signature does not verify or a key was revoked for
  compromise; otherwise `not_proven` when any integrity rule fails; otherwise `proven`.
* completeness is `not_proven` when any completeness rule fails; otherwise `proven`.
* the bundle's verdict is the worse of the two.

A verifier MUST NOT read `report.json` or any other claim file to decide a verdict.

## 12. Outside this specification

This specification says nothing about whether the supervisor was honest, whether the
process was authentic, whether event content is true, or whether the evidence is anchored
outside the repository. It describes what a bundle proves about its own construction.
