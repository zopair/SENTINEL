# Copyright and authorship

> **Document control:** version 1.0 · 2026-12-27 · [change log](OWNER_RIGHTS_CHANGELOG.md) · owner: ALY HUSSEIN ZOPAIR (علي حسين زبير)

This document records who owns what in this repository. It is written for review by a lawyer
specialising in intellectual property and software licensing. It is not legal advice, and it
does not create or transfer any right.

## Holder

**Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير).**

The same holder is named in [LICENSE](../../LICENSE) and in [CITATION.cff](../../CITATION.cff),
and the documentation test in `tests/test_documentation.py` fails if either file stops naming
the holder.

## What the copyright covers

The work in this repository is original to the holder unless a file says otherwise. In
particular:

| Material | Where it lives | Notes |
|---|---|---|
| Source code | `sentinel/`, `verifier_v2/`, `scripts/` | Written for this project. No file carries a third-party copyright header, and no vendored third-party module is present |
| The two verifiers | `sentinel/containment/verifier.py`, `sentinel/legacy/verifier_v1.py`, `verifier_v2/` | The second verifier was written from the specification's text; the frozen first verifier is kept as published |
| Cryptographic code | `verifier_v2/ed25519.py`, `verifier_v2/canonical.py` | Ed25519 is implemented in this repository from RFC 8032, which is a published standard. The standard's text is not copied; only its arithmetic and test vectors are used |
| Specifications | `specs/` | Original documents, versioned, with earlier versions kept unchanged |
| Documents | `docs/` | Original, including the architecture, threat model, reports and decision records |
| Tests | `tests/` | Original |
| Original evidence | `artifacts/` | Produced by runs of this code on this project's own infrastructure. The bundles are the record of those runs |
| Design and architecture | The diagrams, the layering, the evidence model, the claims model, the delegation model | Original design work, expressed in the documents and the code |

## What the copyright does not cover

* **Third-party components.** Dependencies, CI actions and container base images belong to
  their authors and are listed with their licences in
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). None of them is attributed to the holder.
* **Published standards.** RFC 8032 (Ed25519), RFC 9162 (certificate transparency style
  Merkle logs) and the other standards named in the documents are published specifications.
  Naming a standard and implementing it is not a claim of ownership over the standard.
* **Names and marks.** The name SENTINEL as a trademark is addressed separately in
  [TRADEMARK_NOTICE.md](TRADEMARK_NOTICE.md). Copyright in the code and rights in the name are
  different rights with different requirements.
* **Ideas and methods as such.** Copyright protects the expression in these files. Whether any
  method described here is separately protectable is a patent question, addressed in
  [LICENSING.md](LICENSING.md) section 6.

## Contributions

On the record available in this repository, the work was authored by the holder. No
third-party contribution is recorded. Before any change of licence, this must be confirmed
against the full contribution history, because a contribution accepted under the current
licence cannot be relicensed without the contributor's agreement. The mechanism that would
prevent the problem in future, a contributor licence agreement or a developer certificate of
origin, is described in [LICENSING.md](LICENSING.md) section 7 and is not yet in place.

## Moral rights and attribution

Moral rights differ by jurisdiction and may not be assignable. Where they apply, the holder
should be attributed as the author. A commercial licence, if one is granted later, should
require that attribution is preserved in the source files and in the documentation that
accompanies a redistribution, as
[COMMERCIAL_LICENSE_DRAFT.md](COMMERCIAL_LICENSE_DRAFT.md) proposes.

## Registration and record-keeping

Copyright arises on creation in most jurisdictions and does not depend on registration. This
document claims no registration, deposit or recordation anywhere. If formal registration is
available and commercially useful in the holder's jurisdiction, it is a step to consider, not
a right this document asserts.

## Evidence of authorship in the repository

Authorship is evidenced inside the repository itself: the commit history, the versioned
specifications with their earlier versions kept unchanged, the reports that record each
phase, and the CI runs those reports cite. That record is the practical answer to the
question "who wrote this, and when", and it is preserved rather than rewritten.
