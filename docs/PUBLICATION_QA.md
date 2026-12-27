# Publication Q&A

Prepared answers for the questions this project reliably attracts. The first one decides how the rest are
read, so it goes first in any thread.

> **Status of the first answer:** the exact wording below is a draft for Aly's approval. His approved
> sentence must replace it verbatim before anything is published; nothing here should go public as his
> words until he has confirmed it.

## 1. "Where is the LLM?"

**Draft answer (awaiting his approved wording):**

> There is no LLM in this experiment, and the write-up says so in its own section. The agent inside the
> sandbox is a synthetic, scripted process. What we built and tested is the harness around it: a
> supervisor, a broker, a tool service and an independent verifier that rebuilds the containment verdict
> from a hash-chained event log instead of trusting the agent's own report. Swapping the scripted process
> for a real model is the next experiment, not this one — the plan is public in
> `docs/REAL_LLM_VALIDATION_PLAN.md`, unexecuted and unfunded.

Why it goes first: it is the first question every security audience asks, and answering it before it is
asked is the difference between a project that is honest about its scope and one that gets torn apart in
the comments.

## 2. "So what did you actually prove?"

That on three of four backend configurations, eight containment scenarios pass under recorded flags, and
the verdict was re-derived from the event log by a verifier that never trusts the agent's report. On the
fourth — rootful Docker without `userns-remap` — the failure is exactly the missing user namespace, and
CI asserts that shape rather than ignoring it.

## 3. "Is this a honeypot / a product / something I can deploy?"

No. It is a research prototype. It is not a production security boundary, not a deployable honeypot, not
a certified control, and it should not be connected to production networks.

## 4. "Your headline research result is null. Why publish it?"

Because a null result recorded properly is worth more than a flattering one that does not reproduce. The
30-seed comparison is in the repository with its seeds, its statistics and its code; the adaptive policy
was not distinguishable from the static control.

## 5. "Has this been audited or certified?"

No. There is no certification, no accreditation and no independent security attestation. What exists is
evidence a third party can re-verify: bundles with SHA-256 manifests, provenance naming the run and the
commit, and a verifier that rebuilds the verdict.

## 6. "What about kernel escapes, container-runtime bugs, a hostile daemon, or a real attacker?"

None of that is covered. Namespace separation is observed, not attacked. A kernel or runtime bug, a
compromised daemon or a privileged co-tenant is outside what these flags contain, and the write-up says so.

## 7. "How do I check any of this myself?"

Clone the repository, check out the presentation branch, and run the two commands in section 10 of
`docs/TECHNICAL_WRITEUP.md`. The committed bubblewrap bundle verifies in place; every CI-produced bundle
carries a `provenance.json` naming the run and the head commit that produced it.

## 8. "Is the evidence real, or just screenshots?"

The evidence is the bundles and the verifier. The screenshots exist because a reader asked for them: each
one is a live page capture with its URL, capture time and the run it belongs to, in
`docs/history/screenshots/manifest.json`, and the manifest records what each capture proves and what it
does not.
