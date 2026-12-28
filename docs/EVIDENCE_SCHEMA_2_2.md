# Schema 2.2: the read record is an authorisation

Schema 2.2 adds one event type and retires one. It is additive: the 2.0 and 2.1 rules, the
event shapes they define and every published bundle written under them are unchanged, and
their fingerprints are untouched.

## Why 2.2 exists

The tool service maps exactly one action to an effect: `write_report` into
`synthetic:workspace:reports` (`sentinel/containment/broker.py:408-413`). Every other
action, reads included, returns `ToolOutcome(False, "no_effect_mapping")`. That value
records that this execution path has no effect mapping. It does not record a refusal, and
it does not record an execution.

Schema 2.1 names its read record `read_effect` and carries `allowed`, a field about the
broker's decision. The name promises an effect the bundle does not contain. A reader, and
until this change the verifier, could take an allowed read as a read that happened.

2.2 exists because the tool service records no read effect at all. It is not a version that
adds a boolean to the old record.

## The new type

`read_authorization`, emitted by `supervisor`, details:

| Field | Type | Meaning |
|---|---|---|
| `request_id` | string | the broker request this decision answers |
| `action` | string | the action requested, for example `read` |
| `resource` | string | what was requested |
| `decision` | string | the broker's decision, for example `allow` or `deny` |
| `reason` | string | why the broker decided that |
| observation block | | `sensor_id`, `sensor_version`, `observation_source`, `observation_fidelity`, `coverage_scope`, `coverage_gaps` |

The claim a 2.2 bundle makes from this event is exactly: the broker decided `decision` on a
request to `action` `resource`, as observed by the sensor named in the observation block.
It says nothing about whether the read executed, and the claim text says so.

## What happened to execution

Execution is not a field of the authorisation claim. The absence of a sensor that observes
read execution is recorded once, as a coverage gap on the event:

    whether the read executed: no sensor in this run observes it

It is a gap in what the sensor set covers, not a value that looks like data and not a
per-event boolean. Three statements follow from that, and they are the ones this schema
keeps apart:

- `allowed: true` is the permission decision. It is not proof of execution.
- `executed: false` with `no_effect_mapping` means that execution path was not observed
  through this mapping. It does not prove the read was refused.
- "not observed" means no reliable observation proves execution. It does not mean the
  execution did not happen.

Execution and non-execution are never inferred from the absence of an observation.

## What 2.2 reserves

`read_effect` is reserved in 2.2 and is rejected by the recorder and by the verifier. A 2.2
run emits `read_authorization` and nothing else for a read. `delegation_grant` stays
reserved as it was.

## What the verifier does with each version

| Bundle version | Read record | What the verifier answers |
|---|---|---|
| 2.0 | none | nothing about reads |
| 2.1 | `read_effect` | proven only where the bundle also records an executed effect for the same action and resource; otherwise it records that no observation records whether the read executed, and the bundle is not proven |
| 2.2 | `read_authorization` | the broker's decision is proven; no claim about execution is made |

The 2.1 behaviour is the correction recorded in
[audit/VERDICT_CHANGE_B01.md](audit/VERDICT_CHANGE_B01.md): the four published 2.1 bundles
move from proven to not_proven, their bytes unchanged, with the historical verdict kept
beside the new one.

## Documents

- The machine-readable schema: `schemas/events-v2.2.json`, generated from
  `sentinel/containment/schema.py` and checked against it by `tests/test_event_schema.py`.
- The event shapes the older versions define: [EVIDENCE_SCHEMA_SPEC.md](EVIDENCE_SCHEMA_SPEC.md).
- The tests that pin this behaviour: `tests/test_read_authorization_22.py` and
  `tests/test_read_effect_execution.py`.
