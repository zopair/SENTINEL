# What this evidence can and cannot prove

A generation-2 bundle is a record of what a supervised run did, written as it happened,
signed by the components that wrote it. This page states the boundary plainly. The
normative version is `specs/EVIDENCE_SPEC_v1.2.md`; where the two disagree, the
specification wins and this page is wrong.

## What a bundle proves

1. **Who said what, and when.** Every event is signed by the source that emitted it, each
   source has its own counter and its own hash chain, and the supervisor's receive order is
   the global sequence.
2. **That the log was not altered afterwards.** A changed event breaks its hash, its
   signature, or the chain of the source that wrote it. A deleted tail is visible through
   the checkpoints and the session finalization. A bundle whose files no longer match
   `manifest.json` is refused.
3. **That the run started and ended where it says.** The RunSpec fingerprint fixes the
   expected-source list before the run begins; the finalization records each source's last
   counter and hash.
4. **What the observation path saw.** A `read_effect` says a read happened, of which
   resource, under which policy decision, and inside what coverage. A `secret_use` says a
   secret was used, for what purpose, and whether the policy allowed it.

Two independent verifiers rebuild these conclusions from the events. Neither reads
`report.json`; if they disagree, at least one of them is wrong and the bundle is not
trusted until that is settled.

## What a bundle cannot prove

1. **That a secret handed to the agent stayed inside it.** This is the open
   Implementation Finding. A signature proves the log was not changed after the fact. It
   cannot stop a secret being written into an event at the moment of emission, and no
   amount of signing makes an agent's copy of a secret disappear. `scan_for_secret` can
   tell you that a value appears in a bundle; it cannot tell you that the value never left
   the sandbox. A `secret_use` event with `allowed: true` proves a use was authorised. It
   does not prove the secret was not disclosed.
2. **That a read happened at all, if it stayed outside the observation path.** A sensor
   sees what it is pointed at. The absence of a `read_effect` event is not evidence that no
   read occurred; it is evidence that the sensor did not see one. Section 3.4 of the
   specification says so normatively.
3. **That the agent's own account is true.** An event whose `observation_fidelity` is
   `agent_reported` comes from the component under observation. It is recorded, and it is
   never treated as independent evidence: any claim resting on it is `not_proven`
   automatically, whatever else the bundle contains.
4. **That the supervisor was honest, that the process was authentic, or that the content of
   an event is true.** The bundle describes its own construction. A run whose supervisor
   lies produces a perfectly verifiable bundle of lies.
5. **That an observation was correct, only that it was made and not altered.** `sensor_id`,
   `sensor_version`, `observation_source`, `observation_fidelity`, `coverage_scope` and
   `coverage_gaps` say how the fact was obtained and what the sensor could see. They do not
   audit the sensor.

## The observation block

Every observation event in schema 2.1 carries:

| Field | What it settles |
|---|---|
| `sensor_id`, `sensor_version` | which component observed, and which version of it |
| `observation_source` | where the fact came from: `supervisor`, `broker`, `tool_service`, `agent_claim` |
| `observation_fidelity` | `direct`, `mediated` or `agent_reported` — the path, not the truth |
| `coverage_scope` | what the sensor could see, in one line |
| `coverage_gaps` | what it could not see |

An observation event without `coverage_scope` is invalid. A read whose resource falls
outside its own `coverage_scope`, or inside a recorded `coverage_gaps` entry, supports
nothing and is reported as `not_proven`.

## Version 2.0 and version 2.1

Schema 2.0 bundles, including the four published reference bundles, are judged by
specification version 1.1 and do not carry the observation block. Version 1.2 adds the
block and activates `read_effect` and `secret_use`. A verifier applies the rules of the
version the bundle declares, and a 2.0 bundle is never retrofitted with 2.1 requirements.

## The one sentence to carry away

This evidence proves what the supervisor recorded, that nobody changed it afterwards, and
that the two verifiers agree on it. It does not prove that nothing happened off the record,
and it cannot take a secret back out of an agent that was given one.
