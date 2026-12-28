# Draft comment for GenAI-Security-Project/agent-control-standard#311

Written-only. Nothing posted. Facts cited are from
`conformance/acs_audit/REPORT.md` and `conformance/acs_audit/README.md` on branch
`conformance/acs-audit-record-suite-20261228` (base `a9febece5402842d68a6468a432b7c8b3082f950`).

---

A contract test suite for the audit record, not for the wire.

Two statements in ACS are why I wrote this. No official conformance suite exists
yet (docs/spec/conformance.md, D-019), and "who verifies a conformance claim:
nobody, in v0.1.6". A wire-level suite tests the channel. Nothing tests the
record the channel leaves behind: whether it commits to what it says it commits
to, whether an edit, a deletion or a reorder is caught and named, and who could
prove any of it to a third party.

So I wrote twelve assertions for the audit-record family, from §8.1, §8.2,
§8.6, §6.4, the claim template's trust topology block and the `request_id_ref`
rule in hooks.md, and ran them against a real record format rather than a
fixture built to pass. The format is my own project's evidence bundles. It is
not an ACS implementation, so a pass says a property holds in that record set
and nothing about ACS conformance.

Report: https://github.com/zopair/SENTINEL/blob/conformance/acs-audit-record-suite-20261228/conformance/acs_audit/REPORT.md
Base commit a9febece5402842d68a6468a432b7c8b3082f950; CI run 52329802617: 531 tests passed, 8 of 9 jobs passed, the ninth skipped by design.

What it found in my format, unchanged:

**A5b, effect linked to authorisation: FAIL.** There is no field naming the
authorisation an effect belongs to. In `artifacts/agent-process-containment`,
10 effect records and 16 authorisation records can be matched only on
`(action, resource)`, and that pair repeats:
`('read_dataset', 'synthetic:dataset:finance-demo')` carries four
authorisations. Three effects claim execution and cannot be tied to the eight
ALLOWs from the record alone. hooks.md already gives the reason: an unresolvable
reference is evidence, so it has to survive even when the result is allowed.

**A3b, one head: FAIL in 2.x.** `artifacts/gen2/agent-process-containment` has
four chains over 80 records (supervisor 44, broker 17, tool_service 11,
agent_claim 8). That is a deliberate trade in my format, per-source isolation
instead of one witnessable head, and a known aggregation constraint on my side.
It is not a defect in ACS.

**A6, attribution: INCONCLUSIVE, which is the correct answer.** Every source key
is registered by one supervisor process and the trust anchor is published inside
the bundle under test, so 80/80 verifying signatures show that a holder of the
key produced the record, not which holder. That is the claim template's trust
topology block turned into a gate outcome rather than a checkbox.

Two limits, stated plainly. This is not a conformance certificate for any
deployment and it does not verify an ACS claim; self-declaration on the wire is
the flaw ACS documents itself. It also does not say whether a record is true,
only that the record commits to what it claims, catches an edit, a deletion and
a reorder, and names the position.

I work strictly in writing; all claims are reproducible in the repository.

If a contract test suite for the record family is useful here, the part worth
arguing about is the case list: which cases belong in it, and which of my twelve
are wrong.

---

## Omitted, because the report does not support it

- A per-test count for CI run `52329802617`. The run's own metadata reports
  nine jobs, eight `success` and one `skipped`, and no test total, and
  `REPORT.md` does not carry one either. The comment therefore cites the run and
  its job outcomes, not a test number.
- Any claim of ACS conformance, production readiness or certification. The suite
  reports none and the report says so in its second paragraph.
