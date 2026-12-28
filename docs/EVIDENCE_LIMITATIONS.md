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

1. **The supervisor is the trust anchor.** Everything above is a statement about what
   the supervisor recorded. A compromised supervisor can register a key it controls,
   sign a consistent log, and finalize it. This phase does not detect that.
2. **Process authenticity.** The fingerprint binds a registration to an observed process,
   not to a known-good binary from a trusted build.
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

## On the docker backend without user-namespace remapping

That bundle is published as a failure, with `verified: false` and one criterion failing
by design. Generation 2 does not change that verdict, does not re-run it into a pass, and
does not generalise any other backend's result onto it.
