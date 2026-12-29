# SENTINEL — executive summary (draft)

**Status:** draft for the owner's approval, on `main`. Not published as a launch page.

**What it is.** A proprietary research proof of concept for verifiable agent containment: a
synthetic agent runs in an OS sandbox, its effects are mediated outside it, every decision and
effect is recorded, and a verifier rebuilds the verdict from the events instead of trusting a
summary.

**Why it is different.** The evidence path is the product. A read is recorded as an authorisation,
not as an effect. A bundle that claims an execution no sensor observed is refused. Sensor versions
are read out of the commit the bundle names, with `git show`, not out of the JSON that asserts them.
Tampering, truncation and forgery are tested, not assumed.

**What is proven, and by what.** Eight phases of work (B-01 to B-08), each with a failing test first,
a fix, a full suite and a CI run. The four properties — process independence, key separation,
observation independence, supervisor trust — are answered separately and reported beside the verdict
rather than folded into it. Two are `partial`, two are `not_established`, and the reports say which
evidence would move each.

**What is not proven.** The supervisor is the trust root, so a fabricated run is undetectable; the
independent recorder is started by the supervisor and is not independent of it; external attestation
needs hardware or a third party and is deferred as an explicit requirement. The Ed25519
implementation is pure Python and not constant-time.

**What it is not.** Not a certified security product, not a production security boundary, not a
deployable honeypot, not production-ready. It is a Research PoC / MVP, publishable within the limits
above.

**What a reader can do with it.** Install with no runtime dependencies, run the suite, verify the
published bundles, and read the audit trail: `docs/audit/` holds the phase reports, the closure
report and the security audit, each with the commands that produced its numbers.

**Licence and ownership.** The current main-branch version is proprietary; historical MIT permissions remain valid for copies and versions published during the MIT period. See `LICENSE` and `docs/legal/LICENSING_HISTORY.md`. Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير) and SENTINEL
contributors. The licence text is unchanged by this work.
