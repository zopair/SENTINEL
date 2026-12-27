# Show HN draft — for Aly to review, edit and submit himself

**Status:** draft only. Nothing was submitted.

## Title (80 characters max)

`Show HN: A harness that verifies agent-containment claims instead of trusting the agent`

## Body draft

I wanted to know whether a containment claim can be checked by someone who does not trust the person
making it.

The harness runs eight scenarios against a real sandbox on four configurations: bubblewrap, rootless
Podman, and Docker with and without `userns-remap`. A supervisor, a broker and a tool service record
everything as a hash-chained event log. The agent inside the sandbox writes its own report, and that
report is treated as a claim, not evidence.

An independent verifier re-implements the criteria, rebuilds each scenario's verdict from the events
alone, and compares the stored report against that rebuild. If they disagree, the bundle is rejected. No
criterion can be waived, and missing evidence fails rather than becoming "not applicable".

The part I think is worth your time: on rootful Docker without `userns-remap`, the container cannot get a
separate user namespace, so one criterion cannot pass. Instead of `continue-on-error`, the job runs a
checker that passes only when every scenario failed and the only failed criterion is that one — and fails
on an unexpected pass, an extra failure, a missing scenario or a broken manifest.

Twelve tamper cases are tested with names and reasons, and a negative control (a permissive broker run)
must be marked FAIL by the verifier, which is what shows the verifier is not a rubber stamp.

What it is not: there is no LLM in this experiment (the agent is a scripted synthetic process), there is
no kernel or runtime escape testing, it runs on GitHub-hosted Ubuntu runners only, and a separate
deception study in the same repo produced a null result, which is reported as a null result.

Write-up: <link to docs/TECHNICAL_WRITEUP.md>
Code: <repository link>
Real-model experiment plan, not yet run: <link to docs/REAL_LLM_VALIDATION_PLAN.md>

Happy to answer questions about the verifier design, and especially interested in where the evidence
model breaks.
