# Owner intellectual property declaration

> **Document control:** version 1.1 · 2026-12-30 · [change log](OWNER_RIGHTS_CHANGELOG.md) · owner: ALY HUSSEIN ZOPAIR (علي حسين زبير)

> ## PROPRIETARY OWNERSHIP AND AUTHORIZED USE NOTICE
>
> SENTINEL is an original intellectual property project owned by and attributed to:
>
> **ALY HUSSEIN ZOPAIR (علي حسين زبير)**
>
> No person or organization may claim ownership of the project's original intellectual
> property or represent itself as its owner without documented legal authorization.
>
> Any use, commercial deployment, redistribution, licensing, or incorporation of the project
> must comply with the applicable license and any additional permissions legally required.
>
> For commercial licensing, partnership, or any use requiring separate authorization, contact
> and obtain written authorization from the original rights holder.
>
> **Commercial licensing and authorisation contact: alyzopairaly@gmail.com**
>
> The licence in force is the proprietary licence in LICENSE, all rights reserved.

The notice above is a statement of ownership and of the route to authorization. It is not a
withdrawal of anything already granted: the repository is licensed under the proprietary
licence in [LICENSE](../../LICENSE), all rights reserved, and that licence grants what it
grants. See section 10.

## 1. Ownership

The project owner and the original claimant of the intellectual property rights in SENTINEL
is **ALY HUSSEIN ZOPAIR (علي حسين زبير)**.

* The rights claimed here are those of the creator of the work: the code, the design, the
  models, the specifications, the tests, the documents, the visual material and the original
  evidence, each of which is listed with the paths that actually exist in section 3.
* The absence of a separate registration, deposit or certificate does not waive authorship or
  ownership. Copyright arises from creation; this declaration records the claim, and claims no
  registration that does not exist.
* No ownership, authorship or exclusive licence is attributed to any other party, except
  where a specific document in this repository says so. None does, as the record stands.
* No contributor, co-owner or other rights holder is assumed. Section 8 addresses the one
  place where the word "contributors" appears, and says exactly what the record shows.

This declaration does not reduce the claim to authorship of a few source files. The project is
an integrated body of work: the architecture, the evidence model, the verification design, the
specifications, the tests, the published evidence and the documents that state their own limits
are all part of it, and each is tied below to the paths that carry it.

## 2. What the declaration covers

Seventeen asset groups, each mapped to files and directories that exist in this repository.

The register is the CSV, [OWNER_ASSET_REGISTER.csv](OWNER_ASSET_REGISTER.csv): one row per
asset, with the identifiers, the paths, the claimant, the authorship evidence, the first
recorded commit and its date, the current status and the supporting evidence. For each group
it records the **first appearance**: the first commit that recorded that path in this
repository, with its date. That is the precedence-of-authorship record, and anyone can check
it with the repository and `git log`.

Beside it: a machine-readable form for tooling,
[OWNER_ASSET_REGISTER.json](OWNER_ASSET_REGISTER.json), holding the same rows; and a
fingerprint of this document, [OWNER_DECLARATION_FINGERPRINT.txt](OWNER_DECLARATION_FINGERPRINT.txt),
with its OpenTimestamps proof in
[OWNER_INTELLECTUAL_PROPERTY_DECLARATION.md.ots](OWNER_INTELLECTUAL_PROPERTY_DECLARATION.md.ots).

| ID | Asset | Paths | First recorded commit | Files |
|---|---|---|---|---|
| IP-01 | SENTINEL Source Code | `sentinel`<br>`verifier_v2`<br>`scripts` | `768a0d1` (2026-11-04) | 58 |
| IP-02 | Architecture and System Design | `docs/ARCHITECTURE.md`<br>`docs/CONTAINMENT_GATEWAY.md`<br>`docs/AGENT_RUNTIME.md`<br>`docs/COMPUTING_AND_ISOLATION_OPTIONS.md`<br>`docs/adr` | `53f9fa5` (2026-11-04) | 11 |
| IP-03 | Evidence Generation and Verification Framework | `sentinel/containment`<br>`sentinel/legacy/verifier_v1.py`<br>`scripts/verify_gen2_bundle.py` | `804f962` (2026-11-04) | 22 |
| IP-04 | Evidence Schema and Data Models | `specs`<br>`schemas` | `5c9837a` (2026-12-27) | 8 |
| IP-05 | Independent Verification Design | `verifier_v2`<br>`docs/PHASE_B_REPORT.md`<br>`docs/adr/0001-verifier-rebuilds-from-events.md` | `50aaea6` (2026-12-26) | 10 |
| IP-06 | Source Identity and Event Integrity Model | `sentinel/containment/keys.py`<br>`sentinel/containment/crypto.py`<br>`sentinel/containment/recorder.py`<br>`docs/KEY_MANAGEMENT.md`<br>`docs/RUNSPEC_AND_POLICY.md` | `30aa0e2` (2026-12-27) | 5 |
| IP-07 | Completeness and Observation Fidelity Model | `verifier_v2/claims.py`<br>`docs/EVIDENCE_LIMITATIONS.md`<br>`tests/test_observation_limits.py`<br>`specs/EVIDENCE_SPEC_v1.2.md` | `cdcd3e5` (2026-12-27) | 4 |
| IP-08 | Delegation and Authority Verification Model | `verifier_v2/delegation.py`<br>`docs/DELEGATION.md`<br>`tests/test_delegation.py`<br>`sentinel/containment/policy_engine.py` | `2f12efa` (2026-12-27) | 4 |
| IP-09 | Evidence Anchoring and Provenance Design | `verifier_v2/anchor.py`<br>`verifier_v2/merkle.py`<br>`scripts/anchor_log.py`<br>`scripts/monitor_log.py`<br>`docs/adr/0007-merkle-anchoring-log.md` | `695df0b` (2026-12-27) | 5 |
| IP-10 | Specifications and Technical Documentation | `specs`<br>`docs` | `53f9fa5` (2026-11-04) | 85 |
| IP-11 | Test Suites and Validation Framework | `tests`<br>`docs/VALIDATION_PROTOCOL.md` | `c1732c7` (2026-11-04) | 42 |
| IP-12 | Research Lab and Execution Tooling | `sentinel/deception.py`<br>`sentinel/deception_lab.py`<br>`sentinel/engine.py`<br>`sentinel/experiments.py`<br>`sentinel/agent_lab.py`<br>`sentinel/behavior.py`<br>`sentinel/bait_assets.py`<br>`sentinel/adapters`<br>`sentinel/agents`<br>`lab`<br>`results`<br>`docs/RESEARCH_GUIDE.md` | `437cdce` (2026-11-04) | 26 |
| IP-13 | Original Evidence Bundles and Project Reports | `artifacts`<br>`docs/PHASE_A_REPORT.md`<br>`docs/PHASE_B_REPORT.md`<br>`docs/EVIDENCE_V2_REPORT.md` | `51a8601` (2026-12-26) | 83 |
| IP-14 | Original Diagrams and Visual Materials | `docs/assets`<br>`docs/history/screenshots` | `3f7d452` (2026-12-26) | 20 |
| IP-15 | Documentation, Website and Presentation Materials | `README.md`<br>`index.html`<br>`lab.html`<br>`docs` | `4d85bd2` (2026-11-04) | 82 |
| IP-16 | Project Name and Brand Identity | `README.md`<br>`docs/legal/TRADEMARK_NOTICE.md`<br>`docs/assets/badges` | `4d85bd2` (2026-11-04) | 9 |
| IP-17 | Original Commercial Product Concepts and Licensing Framework | `docs/legal/LICENSING.md`<br>`docs/legal/COMMERCIAL_LICENSE_DRAFT.md`<br>`docs/legal/LICENSING_HISTORY.md`<br>`docs/legal/COPYRIGHT.md` | `0acc82c` (2026-12-27) | 4 |

What each group is, in one line, so the list is not just names:

1. **SENTINEL Source Code** — the package that runs the lab and the verifiers, and the scripts
   that operate them.
2. **Architecture and System Design** — the component map, the mediation design, the runtime
   design, the isolation options considered, and the decision records that explain each choice.
3. **Evidence Generation and Verification Framework** — the recorder, the supervisor, the
   broker, the tool service, the two-generation evidence model, the frozen first verifier and
   the generation-2 verification script.
4. **Evidence Schema and Data Models** — the versioned specifications 1.0 to 1.3, the frozen
   pin, and the machine-readable schemas `schemas/events-v2.json` and
   `schemas/events-v2.1.json`.
5. **Independent Verification Design** — the second verifier, written from the specification
   text and sharing no module with the first, with the differential and mutation results that
   show the two can disagree.
6. **Source Identity and Event Integrity Model** — per-source keys bound to their process,
   the crypto and recorder that enforce it, and the documents that state the trust boundary.
7. **Completeness and Observation Fidelity Model** — coverage scope and coverage gaps as
   first-class evidence, the five-state verdict vocabulary, and the tests that hold the line.
8. **Delegation and Authority Verification Model** — attenuation proof, with a widening scope,
   a missing link, an unsigned link and an extended expiry each refused and each tested.
9. **Evidence Anchoring and Provenance Design** — the external Merkle log, signed tree heads,
   inclusion and consistency proofs, the split-view monitor and the decision record.
10. **Specifications and Technical Documentation** — the normative documents and the
    engineering documents that accompany them.
11. **Test Suites and Validation Framework** — the suite CI runs, and the protocol that says
    what counts as validated.
12. **Research Lab and Execution Tooling** — the synthetic labyrinth, the scripted policies,
    the comparison harness, the container fixtures and the published comparison result.
13. **Original Evidence Bundles and Project Reports** — the published bundles, pinned byte for
    byte, and the phase reports that record how they were produced.
14. **Original Diagrams and Visual Materials** — the diagrams, the badges and the captured
    screenshots, with their provenance manifest.
15. **Documentation, Website and Presentation Materials** — the README, the published pages
    and the documentation set.
16. **Project Name and Brand Identity** — the name as used, recorded in the trademark notice,
    with no registration claimed.
17. **Original Commercial Product Concepts and Licensing Framework** — the licence comparison,
    the draft commercial framework, the licensing history and the copyright record.

## 3. Authorship evidence, and how to check it

The evidence is inside the repository, and anyone can reproduce it:

```bash
# the full history of a group, oldest first
git log --reverse --oneline -- sentinel/containment

# every author recorded in the history
git shortlog -sne --all

# no third-party copyright header anywhere in the source
grep -rniE "copyright|SPDX-License" sentinel/ verifier_v2/ scripts/ tests/

# the published evidence, pinned byte for byte
python -m pytest tests/test_reference_bundles.py
```

The last command fails if a single byte of a published evidence file changes, which is what
makes the claim in group 13 checkable rather than asserted.

**Assets that could not be tied to a specific path, and why.** None of the seventeen groups is
unsupported: every one resolves to files that exist, and the register records the first commit
for each. Two honest qualifications:

* **The design work behind the code** is evidenced by the documents and decision records that
  describe it, not by a separate artefact. There is no design file that exists outside the
  repository, so the evidence is the documentation set, which is why IP-02 and IP-10 point at
  it rather than at something separate.
* **The brand identity** exists as a name and a colour scheme in use, not as a registered
  mark and not as a logo file adopted formally. The trademark notice says so; nothing here
  claims more.

## 4. What is claimed, and what is not

**Claimed:** authorship and ownership of the seventeen groups above, as the creator of the
work.

**Not claimed, because no document supports it:** any trademark registration; any patent or
patent application; any certification, accreditation or regulatory approval; any ownership of
a third-party component, standard or platform; any exclusive licence granted to anyone.

**Not done here:** this declaration creates no waiver, no assignment and no transfer. It
withdraws nothing. It is a record of ownership, published with the project.

## 5. Rights reserved, silence, and severability

**All rights not expressly granted are reserved.** The repository is licensed under the
proprietary licence in [LICENSE](../../LICENSE), all rights reserved, and that licence grants
what it grants. Everything it does not expressly grant remains with the owner.

**Silence is not a waiver.** The fact that the owner has not exercised a right, has not
objected to a particular use, or has not mentioned a right in this document is not a waiver of
that right. A waiver would have to be specific, in writing, and signed by the owner.

**Severability.** If any part of this declaration is found invalid or unenforceable, the rest
of it stands, and the invalid part is read down to the narrowest form that remains valid and
closest to what it says. No finding against one clause weakens the ownership statement in
section 1 or the notice at the top of this document.

## 6. Development tooling

The project was developed by **ALY HUSSEIN ZOPAIR** using AI assistants as tools. The direction
of the work, the specifications, the architecture decisions, the acceptance of each result and
the selection of what was kept were his. Tools do not take authorship; the creative and
editorial decisions recorded in this repository, and the responsibility for what it contains,
are the owner's. This is stated because a reviewer will ask, and because leaving it out would
imply a working arrangement the record does not support either way.

## 7. Commercial licensing contact

For commercial licensing, partnership, or any use requiring separate authorization, contact
the rights holder.

> **Contact for commercial licensing and authorisation: alyzopairaly@gmail.com**

This is the address the rights holder publishes for licensing and authorisation enquiries. It
is the same address in the notice below, in the README, and on the project page.

## 8. The contributors phrase in LICENSE, addressed directly

`LICENSE` currently reads:

> Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير) and SENTINEL contributors

That phrase is addressed here rather than edited, because editing a licence file is a legal
act and this task does not perform one.

What the record actually shows:

* The contribution history in this repository records **no third-party contribution**. The
  commits are the owner's, together with automated commits made by the project's own CI when
  it publishes an evidence bundle, which act for the repository owner.
* The phrase is a customary form. On its own it names no contributor, grants nothing to any
  contributor, and transfers no right. It is not a licence, an assignment or a contract.
* No contributor licence agreement, assignment or separate grant exists in this repository,
  and no document names a contributor.
* If a contribution is ever accepted, it will be recorded at that time, with its terms. Until
  then there is nothing for the phrase to attach to.

So the two documents do not contradict each other: the licence file carries a customary
formula, and this declaration states what the record contains. If the owner later wants the
formula narrowed, that is a deliberate licensing decision for him, taken with advice, recorded
in [LICENSING_HISTORY.md](LICENSING_HISTORY.md) — not a side effect of this declaration.

## 9. Third-party rights

Four categories are kept apart, deliberately, because conflating them is how a project either
over-claims or under-claims:

1. **External components with published licences.** Python packages used only for development,
   the CI actions, the container base image. Each is listed with its licence in
   [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Their authors own their work; this
   project does not.
2. **Public standards and specifications.** RFC 8032, RFC 9162 and the other standards named
   in the documents are published specifications. Implementing a standard is not owning it,
   and naming one is not a claim over it.
3. **The project's own original contributions.** The seventeen groups above, created for this
   project, owned by the owner as set out in section 1.
4. **A specific ownership claim supported by an official document.** None exists in this
   repository for any third party. If one is ever produced, it belongs here, quoted and dated.

Using a tool, a library, a platform or a standard does not make its maker an owner of this
project's code, and it does not dilute the owner's rights in what he wrote. The presence of a
name such as Docker, Podman, bubblewrap, GitHub, Python or Alpine in a document is a factual
reference to the technology a result was obtained on; it is not evidence of any ownership of
this project's original work.

## 10. Relationship with the licence in force

The repository is licensed under the **proprietary licence** in [LICENSE](../../LICENSE), all
rights reserved. This declaration does not change that, does not add a licence, and does not
impose a condition on anyone beyond the licence in force.

The notice at the top of this document says that use, commercial deployment, redistribution,
licensing or incorporation must comply with the applicable licence and any additional
permissions legally required. Under the licence in force, the applicable licence grants no
general permission: a separate written agreement signed by the rights holder is required. The
notice is therefore a statement of ownership and of the route to a separate commercial
authorization; it is not a retroactive restriction.

A change of licensing position, including any dual-licensing or commercial track, is a
decision for the owner, taken after the comparison in [LICENSING.md](LICENSING.md) and
recorded in [LICENSING_HISTORY.md](LICENSING_HISTORY.md). Nothing in this declaration makes
that decision.

## 11. Steps that would strengthen the position later

These are steps to consider, not rights this declaration asserts, and nothing here claims they
have been taken:

1. **Copyright deposit or registration in Egypt.** Protection does not depend on registration,
   but a deposit or registration with the competent authority creates a dated public record
   that is easier to produce in a dispute than a repository history. Worth pricing if
   commercial licensing becomes real.
2. **A dated, independent timestamp of each release.** The OpenTimestamps proof beside this
   declaration is a start; extending it to every published release makes precedence easy to
   demonstrate.
3. **A contributor agreement before accepting any outside contribution**, so the dual-track
   option in [LICENSING.md](LICENSING.md) stays open.
4. **A trademark clearance search and, if it comes back clean, a filing** in the classes that
   matter, as [TRADEMARK_NOTICE.md](TRADEMARK_NOTICE.md) sets out.
5. **A written record of the development tooling arrangement**, if a buyer's counsel asks for
   it, expanding on section 6.
6. **A legal review of this declaration and the commercial framework** by counsel in the
   owner's jurisdiction.

## 12. Record of this declaration

* Published on the branch `legal/owner-rights-declaration`, in the repository
  `zopair/SENTINEL`, on 2026-12-27.
* Companion documents: [COPYRIGHT.md](COPYRIGHT.md) (what the copyright covers),
  [TRADEMARK_NOTICE.md](TRADEMARK_NOTICE.md) (the name, with no registration claimed),
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) (the component audit),
  [LICENSING.md](LICENSING.md) (the comparison, undecided), and
  [OWNER_ASSET_REGISTER.csv](OWNER_ASSET_REGISTER.csv) (the machine-readable register).
* Prepared for review by a lawyer specialising in intellectual property and software
  licensing. It is a record of the owner's claim, not legal advice, and it is not a substitute
  for registration where registration is available and useful.
