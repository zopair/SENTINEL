# Security policy

SENTINEL is a research prototype: a Python engine that generates synthetic agent-execution
experiments, a containment harness, and an independent verifier for the evidence those experiments
produce. It is not a production security boundary, a deployable honeypot, or a certified control.
What it proves, and what it does not, is stated in [docs/WHAT_IT_PROVES.md](docs/WHAT_IT_PROVES.md)
and [docs/LIMITATIONS_AND_ROADMAP.md](docs/LIMITATIONS_AND_ROADMAP.md).

## Licence

SENTINEL is proprietary, all rights reserved, effective 2026-12-29. The source is available to
inspect and evaluate; use, deployment, redistribution or commercial exploitation needs a separate
written agreement with the rights holder, and access to the repository grants no licence by itself.
Rights validly granted under the MIT License to versions published while it was in force are
unaffected. See [LICENSE](LICENSE) and [the licensing history](docs/legal/LICENSING_HISTORY.md).

## Supported versions

`main` is the only supported branch. The current version string is `1.0.0-rc.1`; no release tag,
GitHub release or package publication exists for it. Fixes are made on `main`.

## Reporting a vulnerability

Report privately through GitHub private vulnerability reporting:

**https://github.com/zopair/SENTINEL/security/advisories/new**

That form is the preferred route. It opens a private advisory visible only to the maintainer, so the
report, the discussion and any fix stay together. If you cannot use GitHub, email
**alyzopairaly@gmail.com** with the same content.

Please do not open a public issue, discussion or pull request for a suspected vulnerability, and do
not test against systems you do not own or have written permission to assess.

A useful report includes:

- the commit or version you tested;
- the component involved (engine, sandbox adapter, broker, verifier, CLI, local web interface);
- what you expected and what happened;
- the smallest reproduction you have, with the seed and step count if the run is seeded.

Synthetic reproductions are preferred. Do not include production secrets, personal data or real
credentials in a report.

## What to expect

This is a single-maintainer research project, so there is no service-level commitment. Reports are
acknowledged when the maintainer sees them, and the private advisory is used to agree on disclosure
timing. If a report turns out to describe a documented limit rather than a defect, the reply will
name the document that states that limit.

## Scope

In scope: the code in this repository - the engine, the sandbox adapters, the broker, the verifier,
the CLI and the local web interface - and the claims made in the documentation.

Out of scope: the fictional assets inside the synthetic lab, which are inert by design; third-party
dependencies, GitHub Actions and container images, which belong to their authors; and any real
system, network or account. SENTINEL does not connect to real systems, so a report that requires
attacking one is not a SENTINEL report.

## Safe use of the lab

- Test only systems you own or are explicitly authorized to assess.
- Keep experiments local and isolated.
- Deny outbound network access by default.
- Never put production secrets, personal data, or real credentials in decoys.
- Apply CPU, memory, process, storage, and wall-clock limits.
- Stop immediately on suspected escape or contact with an unapproved network.

## Security work already recorded in this repository

- The audit that found and fixed four defects, and left two open with the reason, is
  [docs/audit/SECURITY_AUDIT_B08.md](docs/audit/SECURITY_AUDIT_B08.md).
- The threat model and its boundaries are [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
- The containment design and its known gaps are
  [docs/AGENT_PROCESS_CONTAINMENT.md](docs/AGENT_PROCESS_CONTAINMENT.md).
