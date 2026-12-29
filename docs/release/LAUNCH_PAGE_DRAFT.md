# SENTINEL — launch page draft

> **Status:** draft for the owner's approval. It is on `main` with the rest of the repository and
> is not published as a launch page; publishing it is the owner's decision, not a side effect of
> the merge.
>
> **Project status, stated once and repeated nowhere else:** SENTINEL is an open-source research
> proof of concept and MVP, publishable within the limits below. It is **not** a certified security
> product, not a production security boundary, not a deployable honeypot, and not production-ready.

## 1. Why verifiable evidence matters

An agent that is supposed to be contained produces evidence about itself. If the same process that
runs the agent also decides what counts as evidence, a reader cannot tell a contained run from a
well-documented one. Most agent-containment demos answer "did it stay inside" with the agent's own
report, which is the one source that has a reason to lie.

SENTINEL takes the question seriously enough to make the answer checkable. It runs a synthetic
agent inside an OS-level sandbox, mediates its effects through a broker and a tool service outside
that sandbox, records every decision and every effect, and hands the result to a verifier that
rebuilds the verdict from the events rather than from a summary. The synthetic agent is bait: it is
given a plausible goal and a decoy environment, and what is measured is what it tries to do.

The value is not a stronger wall. It is a record an outside party can re-derive, disagree with, and
test, instead of a claim they have to take on trust.

## 2. What was achieved

**The architecture, in one picture.** The supervisor is the trust root: it starts the sandbox, holds
the signing keys and writes the bundle. That is a limit, and it is drawn rather than hidden.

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

**Signing and verification.** Each evidence source signs under a key bound to its process, with
per-source counters and chains, signed checkpoints and a signed policy whose decisions the verifier
rebuilds. A second verifier is written from the specification's text and shares no module with the
first, so the two can be shown to disagree.

**Log integrity and completeness.** A run produces a bundle that verifies: integrity, completeness
and a rebuilt verdict. A read the broker allowed is recorded as an **authorisation**, not as an
effect, and a bundle that claims a read executed without an observation of the execution is refused.
Sensor versions are resolved from the commit a bundle's provenance names, read out of that commit
with `git show`, not out of the JSON that asserts them.

**Tampering is detected, not assumed.** An edited event, a deleted event, a reordered log, a
truncated run, a forged finalization, and a witness record altered without the witness's key are
each a named case that a test exercises. The verifier refuses a small-order public key, so a
signature under a key nobody holds does not verify. The verification script refuses to verify a
bundle against the bundle's own anchors unless it is told to, and records which mode it used.

**The verifier is independent of the recording path.** It reads the events, not the supervisor's
summary of them, and rebuilds the verdict. What that does not buy is independence from the machine:
see section 4.

**Tests and actual results.** The suite runs in CI on every commit: 521 tests on the code head this
page describes, 8 of 9 jobs passing and the ninth skipped by design, with the run and its log public
in the repository's Actions tab. Every claim in this section is backed by a test that can be
re-run, not by a demonstration that was recorded once.

## 3. What distinguishes it

This is a working research framework, not a concept paper and not a slide deck. The parts that are
claimed are the parts that run: the harness, the broker, the recorder, two verifiers, the tamper
cases, the published bundles and the tests that pin them. Anyone can clone it, run the suite, and
re-derive the results, or break them and watch the tests say so.

That is the distinction worth making. A presentation about containment cannot be re-tested; this
can, and it states where its own answers stop.

## 4. Current limitations

**The supervisor is the trust root.** A supervisor that fabricates a whole run before anything is
recorded is not detectable by this system. The recorder runs in its own process with its own key,
started with `spawn`, and it can be stopped or overwritten by the supervisor.

**The four properties are answered separately, and none is claimed beyond its evidence.** A
distinct pid or a distinct key raises none of them.

| Property | State | What would move it |
|---|---|---|
| Process independence | `not_established` | a recorder started by something other than the supervisor, under its own UID, with an attestation the supervisor cannot forge |
| Key separation | `partial` | keys held by parties that cannot read each other's memory |
| Observation independence | `partial` | observations the recorder makes itself, rather than digests of the supervisor's |
| Supervisor trust | `not_established` | an attestation of the supervisor's code and state from outside it |

**Deferred external requirements:** a recorder under its own UID started by init or an operator; its
public key delivered out of band; a TPM or remote attestation; observations the recorder makes
itself. None of these is simulated, and none is claimed.

**The cryptography is research-grade.** The Ed25519 implementation is pure Python and is not
constant-time. It is kept for research and reproducibility, not offered as a production
cryptographic boundary.

## 5. Roadmap

The gaps above are the development plan: separate process ownership and privileges for the recorder,
witnessing and trust anchoring outside the supervisor's control, external timestamping, hardware
attestation where it is available, and a vetted cryptographic backend beside the reference
implementation. Each turns a stated limit into a testable next step rather than a promise.

The full statement is [Current Limitations and Research Roadmap](../../docs/LIMITATIONS_AND_ROADMAP.md):
five numbered limits, the direction each would take, and the closing note that the improvements are
a staged roadmap. It is a research roadmap, not a funded or scheduled plan, and a listed direction
is not a claim that it is being built.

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

Proprietary — all rights reserved. Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير).
The current version requires separate written permission. Historical MIT permissions remain
valid for copies and versions published during the MIT period; see [LICENSING_HISTORY.md](../legal/LICENSING_HISTORY.md).
