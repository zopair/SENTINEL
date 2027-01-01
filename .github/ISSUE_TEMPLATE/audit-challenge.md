---
name: External audit or threat-model challenge
about: Try to pass a tampered bundle through the verifier, or report a coverage gap in what the evidence can prove
title: "[audit] "
---

<!--
This template is for security engineers, AppSec reviewers and auditors.
Do not open an issue for a vulnerability you found in the code: report it privately through
https://github.com/zopair/SENTINEL/security/advisories/new, as SECURITY.md describes.
Use only synthetic bundles and synthetic data. Never attach real credentials, customer data or
production logs.
-->

## What I tested

- Commit or version:
- Where I ran it (tick one): browser verifier at https://zopair.github.io/SENTINEL/verify/ · `verifier_v2/` through `scripts/verify_gen2_bundle_v2.py` · both
- Bundle I used (published path, or a description of the bundle I built):

## How to reproduce it

```
# the exact command, or the exact sequence of clicks, and the input bundle
```

## What happened

- Verdict I got:
- Verdict I expected, and why:
- The verifier's own reason line, pasted as it printed:

## If this is a tamper attempt

What I changed, and whether the verifier noticed:

- [ ] I edited an event and re-hashed the chain
- [ ] I removed an event
- [ ] I reordered events
- [ ] I replaced the manifest or a file digest
- [ ] I re-signed with a key I generated
- [ ] Something else (describe it)

Did the change survive verification? If it did, that is the finding, and it matters more than
anything else in this issue.

## Coverage gap or proposed improvement

What the evidence cannot currently show, or the smallest change that would close it. Low-cost and
minimal beats a redesign: name the file and the rule, not a roadmap.

## Supervisor trust and process independence

The four properties are listed with their current status in the README section "Limits and the four
properties". If your finding touches one of them, say which, and whether it changes the status or
only the wording.

## Scope check

- [ ] Everything in this issue is synthetic: no real credentials, customer data or production systems
- [ ] I have not attached anything from a live environment
