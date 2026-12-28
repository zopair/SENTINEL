# SENTINEL evidence specification, version 1.2

Status: **frozen**. This document is the normative description of a generation-2 evidence
bundle at schema version `2.1`. Version 1.2 supersedes 1.1 and differs from it in what it
adds rather than what it corrects: `read_effect` and `secret_use` stop being reserved and
become activated types, and every observation event carries the fields that say how the
observation was made and what it covers. Versions 1.0 and 1.1 are kept unchanged beside
it, because a frozen specification is never edited, only superseded.

A bundle whose events say `"schema_version": "2.0"` is judged by version 1.1, exactly as
before. A bundle whose events say `"schema_version": "2.1"` is judged by this document. A
verifier MUST NOT apply a 2.1 rule to a 2.0 bundle: the four published reference bundles
are 2.0 and they do not change.

Keywords: MUST, MUST NOT, SHOULD, MAY are used normatively.

## 1. Bundle layout

Unchanged from version 1.1.

## 2. Canonical serialization

Unchanged from version 1.1.

## 3. Event envelope

Unchanged from version 1.1, except that `schema_version` MUST be `"2.1"` in a 2.1 bundle.
The envelope keeps its twelve fields and stays closed: the observation fields of section
3.3 live in `details`, beside the type's own fields.

### 3.1 Event types

Activated: `sandbox_process`, `sandbox_configuration`, `namespace_observation`,
`admin_access_probe`, `filesystem_observation`, `authorization_decision`,
`mediated_effect`, `agent_report`, `policy_loaded`, `policy_decision_request`,
`identity_observation`, `source_registration`, `source_checkpoint`,
`session_finalization`, `run_manifest`, `read_effect`, `secret_use`.

Reserved and MUST be rejected: `delegation_grant`.

### 3.2 Details

Unchanged from version 1.1 for every type it already defines, with these additions:

* `read_effect.details` carries `action`, `resource`, `allowed`, `reason` and no other
  field. It is emitted by `supervisor`.
* `secret_use.details` carries `secret_id`, `purpose`, `allowed`, `reason` and no other
  field. It is emitted by `supervisor`.

The normative field list for every type is the published JSON Schema document
`schemas/events-v2.1.json`, which is itself pinned by `specs/frozen.json`.

## 3.3 The observation block

The types `namespace_observation`, `filesystem_observation`, `identity_observation`,
`read_effect` and `secret_use` are observation events. In addition to its own fields,
every observation event's `details` MUST carry exactly these fields:

| Field | Type | Meaning |
|---|---|---|
| `sensor_id` | string | the component that observed, not the component that was observed |
| `sensor_version` | string | that component's version, so a changed sensor is visible |
| `observation_source` | string | where the observation came from: `supervisor`, `broker`, `tool_service` or `agent_claim` |
| `observation_fidelity` | string | `direct`, `mediated` or `agent_reported` |
| `coverage_scope` | string | what the sensor could see, in one line, non-empty |
| `coverage_gaps` | array of strings | what it could not see, each entry non-empty |

A 2.1 observation event that lacks any of these fields, that carries an empty
`coverage_scope`, or whose `observation_fidelity` is not one of the three values, is
invalid. In particular an event without `coverage_scope` is invalid: a read that does not
say what it covered cannot support a claim about what it covered.

`observation_fidelity` is a statement about the path the fact travelled, not about
whether the fact is true:

* `direct` — a sensor the supervisor controls observed the effect itself;
* `mediated` — the effect passed through a component that reports on itself, such as the
  broker or the tool service;
* `agent_reported` — the fact comes from the agent under observation.

## 3.4 What an observation can and cannot support

1. A claim MUST NOT be treated as independent evidence when any event it rests on has
   `observation_fidelity` of `agent_reported`. Such a claim is `not_proven` automatically,
   whatever else the bundle contains. An agent's account of its own behaviour is a claim,
   not a measurement.
2. A `read_effect` supports "the agent read this resource at this time" only when the
   resource is inside that event's `coverage_scope` and the read is not listed in
   `coverage_gaps`. A read outside the scope is not evidence about that resource; it is
   evidence that the sensor was not looking there.
3. A `secret_use` supports "this secret was used, at this time, for this purpose" when
   `allowed` is true. It does not support "this secret was not disclosed". A secret handed
   to the agent is inside the agent's reach from the moment it is handed over, and no
   signature over the log changes that.
4. A read that never passes the observation path is invisible to this specification. The
   absence of a `read_effect` event is not evidence that no read happened.

These four limits are normative. A verifier MUST NOT reach a verdict that contradicts
them, and a document that describes this format MUST NOT claim more than they allow.

## 4. Hashing and signing

Unchanged from version 1.1. The signed bytes are the canonical envelope without
`signature`, which includes `observation` when it is present.

## 5. Keys

Unchanged from version 1.1.

## 6. Chains, counters, order

Unchanged from version 1.1.

## 7. Run manifest and RunSpec

Unchanged from version 1.1.

## 8. Sources, checkpoints, finalization

Unchanged from version 1.1.

## 9. Policy

Unchanged from version 1.1.

## 10. Activation manifest

Unchanged from version 1.1, except that `read_effect` and `secret_use` MUST be activated,
with a version and non-empty acceptance and rejection tests, in any 2.1 bundle that uses
them.

## 11. Verdicts

Unchanged from version 1.1, with one addition: a claim that section 3.4 says cannot be
independent evidence contributes `not_proven` to the bundle's verdict even when every
integrity rule passes. Integrity and completeness still describe the construction of the
bundle; this addition describes what the bundle's own content can support.

## 12. Outside this specification

Unchanged from version 1.1, and extended by section 3.4: this specification says nothing
about whether a secret handed to the agent stayed inside it, whether a read happened
outside the observation path, or whether an agent's report about itself is true.
