# Licensing strategy: comparison and recommendation

> **Document control:** version 1.0 · 2026-12-27 · [change log](OWNER_RIGHTS_CHANGELOG.md) · owner: ALY HUSSEIN ZOPAIR (علي حسين زبير)

This document compares the licensing options for SENTINEL and recommends one for the
copyright holder's decision. It is written for review by a lawyer specialising in IP and
software licensing. It is not legal advice. **No licence change is made by this document**,
and the licence in force remains MIT ([LICENSE](../../LICENSE)).

## 1. The position today

| Fact | Where it is recorded |
|---|---|
| The repository is licensed under MIT | [LICENSE](../../LICENSE) |
| The package metadata declares MIT | `pyproject.toml`, `license = "MIT"` |
| The citation metadata declares MIT | [CITATION.cff](../../CITATION.cff) |
| The copyright holder is ALY HUSSEIN ZOPAIR | [LICENSE](../../LICENSE), [CITATION.cff](../../CITATION.cff), [COPYRIGHT.md](COPYRIGHT.md) |

MIT is a permissive licence: anyone may use, modify, distribute and sell the software, in
source or binary form, provided the copyright notice and permission notice are kept. It
carries no copyleft obligation, no explicit patent grant, and no restriction on network use.

## 2. The three options

**Option A: keep MIT, sell support, customisation and integration.** The code stays fully
open. Revenue comes from services, custom work, support and integration rather than from the
right to use the code.

**Option B: dual licensing.** The open edition is licensed under AGPL-3.0-or-later, a
strong-copyleft licence approved by the Open Source Initiative. A separate commercial licence
is offered for organisations that cannot or will not accept AGPL terms, typically because
they embed the software in a product or run it as a network service without disclosing the
corresponding source of the modified work.

**Option C: a closed commercial licence.** The source is not published under an open licence;
access and use are granted only by contract.

## 3. Comparison

| Question | A: MIT | B: AGPL-3.0-or-later plus commercial | C: closed commercial |
|---|---|---|---|
| Can a company read, audit and adopt it without a negotiation? | Yes | Yes, under AGPL terms | No |
| Can a company embed it in a proprietary product? | Yes, with attribution | Only under the commercial licence | Only under the commercial licence |
| Does running it as a network service trigger source-disclosure obligations? | No | Yes, AGPL section 13 covers use over a network | Not applicable |
| Obligations on modification and distribution | Keep the notice | Disclose the corresponding source of the modified work to the extent AGPL requires | Contractual |
| Explicit patent grant from licensors | None | Yes, AGPL includes a patent grant | Whatever the contract says |
| Compatible with an open-source grant programme such as NLnet | Yes, unambiguously | Yes in principle, since AGPL is an OSI-approved open-source licence; some programmes and corporate reviewers are cautious about copyleft | No: a closed licence generally fails an open-source funding requirement |
| Effect on enterprise procurement | Easiest to approve, weakest commercial leverage | Two clear paths: adopt under AGPL, or buy the commercial licence | Hardest to reach a first conversation; strongest control |
| Protection of commercial value | Weak: a competitor may offer the same software as a service with no obligation | Strong: the network-use obligation is exactly what makes the commercial licence worth buying | Strong |
| Contributor position | Contributions arrive under MIT and cannot later be relicensed without contributor agreement | Requires a contributor agreement before the change, then the dual model is maintainable | Requires assignment of contributions |
| Reversibility | A permissive licence cannot be withdrawn for versions already published | The published AGPL edition stays available; the commercial track can be adjusted per release | Effectively one-way for published versions |
| Trademark position | Unaffected | Unaffected: the name is licensed separately or not at all | Unaffected |

## 4. What the choice actually turns on

Three facts decide it, and they pull in different directions.

1. **The grant route.** An open licence is a requirement for funding routes such as NLnet.
   MIT satisfies that requirement unambiguously. AGPL is also an open-source licence and is
   generally eligible, but copyleft is treated with more caution by some funders and by many
   corporate legal reviewers, which can slow the first adoption. A closed licence is not
   compatible with that route.
2. **Commercial leverage.** MIT gives none: a company can run a modified SENTINEL as a
   service and owe nothing. AGPL plus a commercial licence gives real leverage, because the
   network-use obligation is precisely the friction a commercial buyer pays to remove.
3. **Adoption friction.** MIT is the easiest to approve. AGPL stops some adoptions at the
   legal review stage; the dual offer converts many of those into a commercial conversation,
   which is the point, but it also loses the ones that simply walk away.

The earlier open question, MIT-plus-grants against a non-commercial licence, is still the
holder's to settle. A non-commercial licence would end the grant route and most enterprise
evaluation; it is listed here for completeness, not recommended.

## 5. Recommendation

**Recommended: Option B, dual licensing with AGPL-3.0-or-later for the open edition and a
commercial licence for everything AGPL does not suit**, subject to legal review and to the
holder's decision.

Reasons: it is the only option that both keeps an OSI-approved open edition, which preserves
the grant route, and gives the holder a defensible commercial product. It also keeps
enterprise contracting possible in the ordinary way, because a company that cannot accept
copyleft has a clear path to buy its way out of it rather than to walk away.

**The alternative, if the holder's priority is maximum adoption and the grant route above all
else: Option A, keep MIT, and sell customisation, integration and support.** This is a
legitimate choice. It protects the grant route best and is the least likely to lose a
technical evaluator. It accepts that the code itself has no commercial moat.

**Not recommended: Option C.** It closes the grant route and the research audience that gives
this work its credibility, and the repository's own value proposition, evidence that a third
party can check, depends on being inspectable.

The recommendation is a proposal for a decision, not a decision. The licence in force is MIT
until the holder says otherwise in writing.

## 6. Patent and invention notice

No patent is claimed, and no legal exclusivity is asserted. The following elements are
identified as candidates for a separate patentability search by a patent attorney, because
they are the parts of this work that are not merely conventional:

1. Rebuilding an agent-containment verdict from independently sourced events, with the
   agent's own report treated as a claim and never as evidence for itself.
2. Recording per-observation coverage scope and coverage gaps as first-class evidence, so a
   claim whose coverage is incomplete cannot reach a "proven" state.
3. Attenuation proof for delegated agent authority, where a widening scope, a missing link, an
   unsigned link or an extended expiry causes rejection.
4. Anchoring an evidence bundle outside itself so that the bundle format stays stable, with
   the ordering proof carried by an external log.

Whether any of these is novel, non-obvious and useful in the patent sense is a question for a
professional search. This document does not answer it and claims no priority, no filing and
no granted right.

## 7. If the holder chooses a change: the steps it requires

1. Confirm authorship: no third-party contribution exists on record, and confirm this against
   the full history. A contribution under MIT cannot be relicensed without its author's
   agreement.
2. Put a contributor agreement or a developer certificate of origin in place **before**
   accepting further contributions, so the dual model stays maintainable.
3. Legal review of the chosen licence text and of the commercial licence framework.
4. Change `LICENSE`, `pyproject.toml`, `CITATION.cff`, this file, the README and the
   changelog together, and record the change in
   [LICENSING_HISTORY.md](LICENSING_HISTORY.md).
5. Keep every earlier release available under the licence it was published with. A licence
   change applies forward; it cannot withdraw rights already granted.
6. Add the licence identifier to source files, so a file copied out of the repository carries
   its terms with it.
7. Tell the people who already depend on the project, before the change takes effect.

## 8. What this document does not do

It does not change the licence. It does not grant any right. It does not assert that any
option is free of risk in a particular jurisdiction. It is a comparison prepared for a
lawyer's review and for the holder's decision, and it deliberately leaves that decision where
it belongs.
