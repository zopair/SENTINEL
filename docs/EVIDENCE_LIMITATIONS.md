# Claims and limitations, evidence generation 2

## What generation 2 genuinely proves

1. Every event in the log conforms to a frozen schema, and the schema the bundle was
   written against is the one the verifier read.
2. Every event is signed by a key that the supervisor registered for that source, and
   the registration binds the key to a process fingerprint (`pid`, `start_time`,
   `exe_sha256`).
3. Each source's events form an unbroken counter chain, and the supervisor's receive
   order agrees with every source's own order.
4. The log is complete with respect to the expected-source list: every expected source
   registered, emitted checkpoints and was finalized, and the finalization agrees with
   the log's last counter and hash.
5. Integrity and completeness are separate, and `proven` requires both. An incomplete
   log cannot be reported as proven by anything in the bundle, including its own report.
6. The policy that produced each decision is the policy in the bundle, signed, pinned by
   fingerprint, and its decisions are rebuilt rather than trusted.
7. Old evidence keeps its original meaning under a frozen verifier, and the new verifier
   refuses to reinterpret it.

## What it does not prove

0. **The verifier's fields answer three different questions.** `integrity` is the bytes, the
   signatures, the hash chain and the counters; `claim_sufficiency` is whether the observations
   support the claim; `completeness` is whether the expected sources are present; `verdict` is the
   worst of the three. A bundle can have intact bytes and an unsupported claim, and the four
   published bundles do: `integrity=proven`, `claim_sufficiency=not_proven`,
   `completeness=proven`, `verdict=not_proven`. Report version 2 marks the separation; before it,
   one overloaded `integrity` field carried both meanings.
1. **The supervisor is the trust anchor.** Everything above is a statement about what
   the supervisor recorded. A compromised supervisor can register a key it controls,
   sign a consistent log, and finalize it. This phase does not detect that.
2. **Process authenticity.** The fingerprint binds a registration to an observed process,
   not to a known-good binary from a trusted build.
   The sensor version is a separate question: an event that records `"unknown"` does not say
   which code produced it. New bundles cannot record an unresolvable version (the recorder
   refuses it), and the three published bundles that carry `"unknown"` are answered from their
   provenance in `specs/sensor_version_resolution.json`, not by editing them. See
   [audit/SENSOR_VERSION_B03.md](audit/SENSOR_VERSION_B03.md).
3. **Cross-host ordering.** The supervisor's receive order is the official order on one
   host. Distributed ordering is out of scope.
4. **Content truth.** A signed event says the supervisor recorded it, not that the thing
   it describes happened as described. `agent_report` is hearsay by construction.
5. **Anchor independence.** Without external anchoring, the evidence is only as old and
   as intact as the repository that holds it.
6. **Secret and read coverage.** `secret_use` is active in 2.1 and 2.2 and records which
   secret the broker used and for what purpose; it does not say where that secret went
   afterwards. Reads are recorded as authorisations, not effects: `read_authorization` in
   2.2 and `read_effect` in 2.1 say what the broker decided, and no sensor in either
   observes whether a read executed. See [EVIDENCE_SCHEMA_2_2.md](EVIDENCE_SCHEMA_2_2.md).

## On source independence

The sources are logical identities in the supervisor's process. Each has its own key, and the
recorder that writes the events holds every one of those private keys; the broker and the tool
service are threads in the supervisor, not separate processes, and the broker's token key is created
in the same process. A compromised supervisor can therefore sign as any source.

The verifier reports `source_independence` as `not_proven`, with the reasons, and the claim
`source-independence` says the same in words. It never reads a distinct pid or a distinct key as
proof, because both are written by the party whose independence would have to be proven. Proving it
would need each source in its own process with a key it never hands over, a registration it signs
itself, and an attestation the supervisor cannot forge. See
[audit/SOURCE_INDEPENDENCE_B04.md](audit/SOURCE_INDEPENDENCE_B04.md).

## On output limits and process cleanup

The supervisor reads the sandbox's stdout and stderr under a cap enforced while reading, not
after collection: 65536 bytes per stream by default (`SandboxSpec.output_cap_bytes`), the head
of stdout and the tail of stderr. Bytes beyond the cap are read and discarded, so a flooding
agent cannot grow the supervisor's memory by the size of its output: what is retained is bounded
by the cap, while one 64 KiB chunk per stream and the decoded string of the retained bytes are
transient. A truncated stream is reported as truncated (`stdout_truncated`, `stderr_truncated`,
with the byte counts) instead of being presented as a complete one.

The run's own process group is killed on every exit path, success included, so a child the agent
started and did not wait for does not outlive the run. A failure during that cleanup is recorded
in the run's facts and does not replace the result.

What this does not cover:

- a process that leaves the run's session with `setsid` is outside the group and is not killed;
- the cap does not throttle the agent's own write rate, only what the supervisor keeps;
- the CPU, memory, process and descriptor ceilings are applied inside the sandbox by
  `sandbox_entry.py` (`RLIMIT_AS`, `RLIMIT_NPROC`, `RLIMIT_CPU`, `RLIMIT_NOFILE`,
  `RLIMIT_CORE`), and the Podman and Docker backends add their own container flags. The
  application's limits and the backend's limits are separate statements: no backend is claimed
  to enforce the same level as another, and Bubblewrap has no cgroup accounting at all.

## On the docker backend without user-namespace remapping

That bundle is published as a failure, with `verified: false` and one criterion failing
by design. Generation 2 does not change that verdict, does not re-run it into a pass, and
does not generalise any other backend's result onto it.
