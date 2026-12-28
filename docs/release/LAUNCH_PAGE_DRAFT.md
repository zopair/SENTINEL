# SENTINEL — launch page draft

> **Status:** draft for the owner's approval. Nothing here is published. This file lives on
> `p9/publish-prep` only.
>
> **Project status, stated once and repeated nowhere else:** SENTINEL is an open-source research
> proof of concept and MVP, publishable within the limits below. It is **not** a certified security
> product, not a production security boundary, not a deployable honeypot, and not production-ready.

---

## What the problem is

An agent that is supposed to be contained produces evidence about itself. If the same process that
runs the agent also decides what counts as evidence, a reader cannot tell a contained run from a
well-documented one. Most agent-containment demos answer "did it stay inside" with the agent's own
report, which is the one source that has a reason to lie.

## What SENTINEL does

SENTINEL runs a synthetic agent inside an OS-level sandbox, mediates its effects through a broker
and a tool service outside that sandbox, records every decision and every effect, and hands the
result to a verifier that rebuilds the verdict from the events rather than from a summary. The
synthetic agent is bait: it is given a plausible goal and a decoy environment, and what is measured
is what it tries to do.

## The architecture, in one picture

```mermaid
flowchart LR
    subgraph S["Supervisor process — the trust root"]
        H[harness]
        R["recorder<br/>holds every source secret"]
        M["independent_mirror<br/>optional, off by default"]
    end
    subgraph I["Independent Recorder Process"]
        K["Ed25519 key, generated inside"]
        L["append-only log"]
    end
    KRN["kernel and /proc"] -->|"reads /proc and peer credentials"| H
    R --> B["evidence bundle<br/>events.jsonl"]
    H --> K --> L
    L --> V["verifier"]
    B --> V
```

The supervisor is the trust root: it starts the sandbox, holds the signing keys and writes the
bundle. That is a limit, and it is drawn rather than hidden.

## What the tests actually prove

Every claim below is backed by a test that can be re-run, and by a CI run whose log is public.

- A run produces a bundle that verifies: integrity, completeness and a rebuilt verdict.
- A read the broker allowed is recorded as an **authorisation**, not as an effect, and a bundle that
  claims a read executed without an observation of the execution is refused.
- Sensor versions are resolved from the commit a bundle's provenance names, read out of that commit
  with `git show`, not out of the JSON that asserts them.
- Four properties are answered separately, from their own evidence: process independence, key
  separation, observation independence and supervisor trust.
- Tampering is detected: an edited event, a deleted event, a reordered log, a truncated run, a
  forged finalization, and a witness record altered without the witness's key.
- The verifier refuses a small-order public key, so a signature under a key nobody holds does not
  verify.
- The verification script refuses to verify a bundle against the bundle's own anchors unless it is
  told to, and records which mode it used.

## The four properties, and what each currently says

| Property | State | What would move it |
|---|---|---|
| Process independence | `not_established` | a recorder started by something other than the supervisor, under its own UID, with an attestation the supervisor cannot forge |
| Key separation | `partial` | keys held by parties that cannot read each other's memory |
| Observation independence | `partial` | observations the recorder makes itself, rather than digests of the supervisor's |
| Supervisor trust | `not_established` | an attestation of the supervisor's code and state from outside it |

No property is claimed beyond its evidence, and a distinct pid or a distinct key raises none of them.

## Known limits

- **The supervisor is the trust root.** A supervisor that fabricates a whole run before anything is
  recorded is not detectable by this system.
- **The recorder is not independent of the supervisor.** It runs in its own process with its own
  key, started with `spawn`, and it can be stopped or overwritten by the supervisor.
- **The four properties are not proven.** The MVP closes with them recorded as they are.
- **Deferred external requirements:** a recorder under its own UID started by init or an operator;
  its public key delivered out of band; a TPM or remote attestation; observations the recorder makes
  itself. None of these is simulated.
- **Not constant-time.** The Ed25519 implementation is pure Python and is not constant-time.

## Running it and reproducing the results

```
python -m pip install -e ".[dev]"
pytest                                        # the full suite
python scripts/verify_gen2_bundle_v2.py --bundle-dir <bundle> --allow-unanchored
python scripts/component_table.py <bundle> --markdown
```

Every published bundle carries its own `manifest.json` with file hashes; the four reference bundles
in `artifacts/gen2-observations/` are the ones the reports cite, and their `events.jsonl` hashes are
pinned in the tests.

## Licence and ownership

MIT. Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير) and SENTINEL contributors. The licence text and
the ownership notices are unchanged by this work; nothing in this page asserts a right the
repository does not already state.

## What a reader should take away

SENTINEL is a careful, testable answer to "how would you know", not a claim that the question is
settled. The parts that are proven are proven by runs; the parts that are not are written down as
limits, in the same repository, with the tests that show where the line is.
