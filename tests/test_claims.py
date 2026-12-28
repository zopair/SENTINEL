"""Phase E: claims, and a report generated from them rather than written by hand.

A claim is a structured statement with the evidence that supports it, the generation it came
from, the schema and verifier versions, and the coverage gaps that limit it. The report is a
rendering of those claims at three levels: the summary, the claims, the evidence.
"""
from __future__ import annotations

import json
import pathlib

from verifier_v2.claims import CLAIM_STATES, build_claims, render_report, worst_state
from verifier_v2.verify import verify_bundle

ROOT = pathlib.Path(__file__).resolve().parents[1]
BUNDLE = ROOT / "artifacts" / "gen2-observations" / "agent-process-containment-bubblewrap"


def _report():
    trust = json.loads((BUNDLE / "provenance.json").read_text())["trust_anchors"]
    supervisor = bytes.fromhex(trust["supervisor"])
    policy = bytes.fromhex(trust["policy"])
    return verify_bundle(BUNDLE, supervisor_public_key=supervisor,
                         activation_public_key=supervisor, policy_public_key=policy)


def test_the_vocabulary_is_closed_and_ordered():
    assert CLAIM_STATES == ("proven", "not_proven", "unverified", "unanchored", "not_tested")
    assert worst_state(["proven", "not_proven"]) == "not_proven"
    assert worst_state(["not_proven", "unverified"]) == "unverified"
    assert worst_state(["proven", "unanchored"]) == "unanchored"
    assert worst_state(["proven"]) == "proven"


def test_every_claim_carries_its_evidence_generation_schema_verifier_and_gaps():
    claims = build_claims(BUNDLE, _report())
    assert claims, "no claims were derived"
    for claim in claims:
        assert claim["id"] and claim["statement"], claim
        assert claim["state"] in CLAIM_STATES, claim
        assert claim["evidence"], claim
        for reference in claim["evidence"]:
            assert {"event_type", "sequence", "source"} <= set(reference), reference
        assert claim["evidence_generation"] in ("2.0", "2.1"), claim
        assert claim["schema_version"] in ("2.0", "2.1"), claim
        assert claim["verifier"], claim
        assert isinstance(claim["coverage_gaps"], list), claim


def test_a_claim_that_rests_on_the_agents_own_account_is_not_proven():
    claims = build_claims(BUNDLE, _report())
    reported = [claim for claim in claims if claim["id"].startswith("agent-claim")]
    assert reported, [claim["id"] for claim in claims]
    for claim in reported:
        assert claim["state"] == "not_proven", claim


def test_a_claim_about_a_read_carries_the_gaps_of_the_path_that_saw_it():
    claims = build_claims(BUNDLE, _report())
    reads = [claim for claim in claims if claim["id"].startswith("read-")]
    assert reads, [claim["id"] for claim in claims]
    assert all(claim["coverage_gaps"] for claim in reads), "a mediated read always has gaps"
    assert all(claim["state"] in ("proven", "not_proven") for claim in reads)


def test_the_report_is_generated_at_three_levels_from_the_claims():
    claims = build_claims(BUNDLE, _report())
    text = render_report(claims, title="Evidence report")
    assert text.count("## Summary") == 1
    assert text.count("## Claims") == 1
    assert text.count("## Evidence") == 1
    for claim in claims:
        assert claim["id"] in text, claim["id"]
    again = render_report(claims, title="Evidence report")
    assert text == again, "the report must be a pure function of the claims"


def test_the_summary_counts_are_the_claims_they_describe():
    claims = build_claims(BUNDLE, _report())
    text = render_report(claims, title="Evidence report", verdict="proven")
    for state in CLAIM_STATES:
        expected = sum(1 for claim in claims if claim["state"] == state)
        assert f"| {state} | {expected} |" in text, (state, expected)
    assert "**Bundle verdict:** proven" in text
    assert f"**Worst claim:** {worst_state([c['state'] for c in claims])}" in text
