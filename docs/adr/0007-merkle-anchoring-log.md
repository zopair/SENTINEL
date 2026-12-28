# ADR 0007: anchoring in a Merkle log, outside the bundle

Status: accepted for Phase D. Specification: `specs/EVIDENCE_SPEC_v1.3.md`, section 13.

## The decision

A bundle is anchored by recording its `manifest.json` digest as a leaf in an append-only
Merkle log in the shape RFC 9162 describes. The log publishes a signed head, and for each
anchored bundle an anchor artifact carrying that head and the bundle's inclusion path. The
artifact lives **outside** the bundle, under `anchors/`, and the verifier takes it as an
argument.

## Why this shape

**Why a log and not a timestamp.** A timestamp proves a bundle existed at a time. A log
proves the same thing and adds order: an entry's position, and the fact that everything
before it was already there. Order is what makes a later deletion or insertion visible, and
that is the attack a signed file cannot answer on its own.

**Why RFC 9162 and not a bespoke tree.** The leaf and node hashing rules, the inclusion path
and the consistency check are already written down, with test vectors, and third-party
verifiers exist. Inventing a variant would mean every reviewer has to audit arithmetic that
nobody asked us to invent.

**Why the anchor stays outside the bundle.** A bundle is a record of a run; its `manifest.json`
lists its own files and every one of them is signed. Adding an anchor to it would change the
thing it describes, and would mean an anchored bundle is a different bundle from the same
bundle unanchored. Keeping the anchor outside means the bundle format is stable across every
generation, and an anchor can be produced, re-published or lost without touching the evidence.

**Why the verifier is given the key.** The anchor's key is supplied out of band, exactly like
the supervisor's key. A bundle that carried its own anchoring key would be self-certifying,
which proves nothing.

## What an anchor proves

* The bundle whose manifest digest is this one was recorded at this position in this log.
* The log's head covering that position was signed by the anchoring authority at that time.
* The bundle cannot be quietly replaced or reordered afterwards without contradicting a head
  that someone else may already hold.

## What an anchor does not prove

* It does not prove the bundle's content was true when it was recorded. It proves the
  fingerprint and the ordering, after anchoring.
* It does not prove the anchoring authority is honest or independent, or that its timestamp
  is the true time. A party holding the authority's key can sign any head it likes.
* It does not prove there is no other log. A log that shows one history to one observer and
  another to another is a **split view**, and the only defence is that observers compare
  heads. `scripts/monitor_log.py` is that comparison, and it is only as strong as the number
  of independent observers who keep old heads.
* It does not make an unobserved read visible, or take a secret back out of an agent that was
  given one.

## Consequences

* An anchor costs one artifact per bundle plus a growing log file; nothing in the bundle
  changes, and the four published reference bundles remain unanchored and proven on their own
  terms.
* A verifier that is given no anchoring key behaves exactly as before and reports
  `anchored: false`, so silence is never mistaken for an anchor.
* A compromised anchoring key invalidates every anchor at or after the position where the
  compromise is declared, and leaves earlier ones standing.
