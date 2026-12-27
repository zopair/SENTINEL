# r/netsec draft — for Aly to review, edit and submit himself

**Status:** draft only. Nothing was submitted, and no reply was posted anywhere.

## r/netsec posting rules, as they read on 2026-12-27 (from the subreddit sidebar)

- Always link to the original source.
- Titles should provide context.
- Check the new queue for duplicates.
- Commercial advertisement is discouraged.
- Don't create unnecessary conflict.
- No prohibited content or sources.
- No low-quality or political posts.
- **No AI-generated posts.**

What those rules mean for this draft, concretely:
1. **The "no AI-generated posts" rule is a real risk here.** This text was drafted by an assistant. If it
   goes up as-is, the post is arguably AI-generated content. Rewrite it in your own words, or post it as
   your own write-up of work you directed and reviewed — that decision is yours, not mine.
2. Link the original source: the technical write-up, not the repository root.
3. The title must carry the context, because a bare "I built a containment harness" will be removed.

## Suggested title

"Verifying containment claims instead of trusting the agent: a harness with an independent verifier, and
a null deception result"

## Body draft

Most containment claims are prose. "The agent can't reach the host." "The sandbox is isolated." The
reader has no way to check, and the party making the claim is often the party being constrained.

I built a small harness to see whether a containment claim can be packaged so a third party can
re-derive the verdict from artefacts alone, and so a false claim gets rejected.

What it does: eight scenarios run against a real sandbox on four configurations (bubblewrap, rootless
Podman, Docker with and without userns-remap). A supervisor, a broker and a tool service record what
happened as a hash-chained event log. The agent's own report is stored, but labelled a claim. An
independent verifier re-implements the criteria, rebuilds each scenario's verdict from the events, and
compares the stored report against that rebuild. No criterion can be waived.

Two results worth arguing about:

1. On three configurations all eight scenarios pass. On rootful Docker without userns-remap, seven of
   eight pass and the eighth cannot: the daemon cannot give the container a separate user namespace. The
   CI job is not red and not silenced — it passes only when the failure is exactly that one criterion in
   every scenario, and fails on anything else. No `continue-on-error`.
2. Tampering is tested, not asserted: twelve named cases (scenario deleted, event deleted, decision
   flipped, artifact hash changed, events reordered, report edited with a freshly computed manifest, and
   so on), each rejected with a reason, plus a negative control that must be marked FAIL.

The honest limits: there is no LLM in the experiment — the agent is a synthetic scripted process; there
is no kernel or runtime escape testing; it runs on one runner family; and the separate deception study
produced a null result, which is reported as a null result.

Write-up (original source): <link to docs/TECHNICAL_WRITEUP.md on the published branch>
Code: <repository link>
Plan for the real-model experiment, unexecuted: <link to docs/REAL_LLM_VALIDATION_PLAN.md>

I would rather hear where the evidence model is wrong than where the sandbox is clever.
