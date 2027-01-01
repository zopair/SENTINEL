# Current Limitations and Research Roadmap

> **What this document is.** The owner's statement of the project's current limits, written as five
> numbered boundaries with the direction each would take. It is a research roadmap, not a plan of
> record: nothing in it is scheduled, funded or committed, and a listed direction is not a claim that
> it is being built.

SENTINEL is a Research PoC / MVP. Its current architecture demonstrates cryptographically verifiable evidence recording and evidence evaluation that is independent of the recording path, but does not establish a fully independent trust infrastructure.

## 1. Supervisor Trust Root - Not Established

The Supervisor remains the primary trust root. A fully fabricated execution and its evidence may remain internally consistent and cannot currently be ruled out through independent external attestation.

Future direction: Move evidence witnessing and trust anchoring beyond the Supervisor's control.

## 2. Recorder Independence - Partial

The Recorder runs in a separate OS process and generates its own signing key. However, its lifecycle, execution environment, and resources remain controllable by the Supervisor.

Future direction: Separate process ownership, operating-system privileges, lifecycle management, and eventually host-level control.

## 3. External Attestation - Not Available

The current implementation does not provide hardware-backed attestation or an independently operated external trust authority.

Future direction: Introduce independently controlled witnesses, external timestamping, and hardware-backed platform attestation where appropriate.

## 4. Cryptographic Implementation - Research-grade

The current Ed25519 implementation is written in pure Python and is not established as constant-time. It is retained for research and reproducibility, not as a production cryptographic boundary.

Future direction: Add a vetted cryptographic backend while retaining the reference implementation for compatibility and testing.

## 5. Production Readiness - Not Established

SENTINEL has not been established as a certified security product, production-ready security boundary, or operational honeypot.

Future direction: Independent security assessment, stronger isolation, operational testing, and validation of the complete deployment environment.

These limitations are explicit research boundaries, not claims of completed capabilities. Their proposed improvements are a staged roadmap; availability of funding and hardware may enable additional validation but does not automatically establish security guarantees.

## 6. What the 1 January 2027 repair changed, and what it still does not prove

The repair closed four engineering defects: a run id that was a constant, a bundle writer that
replaced an earlier run in place, a model path that would send its API key over plain HTTP or
follow a redirect with it, and a zip extractor with no size limits. The evidence integrity work
also added manifests that can be recomputed. None of that changes the five research boundaries
above, and each fix has a boundary of its own:

- **The transport guard is tested against a loopback server.** The tests cover a cross-origin
  redirect, an oversized answer and an answer that never ends. They do not cover a hostile TLS
  endpoint, an intercepting proxy, or a host whose DNS answer changes between the check and the
  connection. The guard is a rule the harness follows, not a property of the network.
- **The zip limits are enforced before extraction, from the sizes the archive declares.** A member
  whose declared size lies is caught while it is being written, not before, because `zipfile` reads
  the stream. The limits bound the damage; they do not make extraction safe against every crafted
  archive.
- **A manifest proves a bundle was not altered after it was written.** It does not prove who wrote
  it. The anchor key that vouches for a bundle from outside it is still outside the repository, and
  [REAL_MODEL_RUNS.md](REAL_MODEL_RUNS.md) records a run where that key was absent and a run-local
  key was used instead.
- **The MCP scope is documented and its workflow rules are tested.** The server itself has not been
  penetration-tested, and the subprocess it starts runs with the permissions of the user who started
  it.
- **The workflow changes have not been executed.** They are reviewed, parsed and held by tests that
  read them as text, but no GitHub Actions run has executed them since the repair.
