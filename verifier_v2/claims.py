"""Claims, and the report rendered from them.

A claim is a structured statement plus everything a reader needs to judge it: the events that
support it, the evidence generation, the schema and verifier versions, and the coverage gaps
that limit it. Nothing in the report is written by hand: every line is a rendering of a claim
or of the claims taken together, so a claim cannot say one thing while the prose says another.
"""
from __future__ import annotations

import json
import pathlib

CLAIM_STATES = ("proven", "not_proven", "unverified", "unanchored", "not_tested")
PRECEDENCE = {"unverified": 4, "not_proven": 3, "unanchored": 2, "not_tested": 1, "proven": 0}
OBSERVATION_TYPES = ("read_effect", "secret_use", "namespace_observation",
                     "filesystem_observation", "identity_observation")


def worst_state(states) -> str:
    states = list(states) or ["not_tested"]
    return max(states, key=lambda state: PRECEDENCE[state])


def _events(directory) -> list[dict]:
    return [json.loads(line) for line in (pathlib.Path(directory) / "events.jsonl")
            .read_text().splitlines() if line.strip()]


def _reference(event: dict) -> dict:
    return {"event_type": event["event_type"], "sequence": event["sequence"],
            "source": event["source"]}


def _claim(claim_id: str, statement: str, state: str, evidence: list[dict], *,
           generation: str, schema_version: str, verifier: str,
           coverage_gaps: list[str]) -> dict:
    return {"id": claim_id, "statement": statement, "state": state,
            "evidence": evidence, "evidence_generation": generation,
            "schema_version": schema_version, "verifier": verifier,
            "coverage_gaps": list(coverage_gaps)}


def build_claims(directory, report: dict, *, verifier: str = "verifier_v2") -> list[dict]:
    """Turn a verified bundle into the claims its evidence supports, and no more."""
    events = _events(directory)
    if not events:
        return [_claim("bundle", "no events were recorded", "not_proven", [],
                       generation="unknown", schema_version="unknown", verifier=verifier,
                       coverage_gaps=["the bundle holds no events"])]
    schema_version = events[0]["schema_version"]
    generation = schema_version
    by_type: dict[str, list[dict]] = {}
    for event in events:
        by_type.setdefault(event["event_type"], []).append(event)

    claims: list[dict] = []

    manifest = by_type.get("run_manifest", [])
    finalization = by_type.get("session_finalization", [])
    claims.append(_claim(
        "run-recorded",
        f"the run recorded {len(events)} events from "
        f"{len({event['source'] for event in events})} sources",
        report["integrity"], [_reference(event) for event in manifest + finalization],
        generation=generation, schema_version=schema_version, verifier=verifier,
        coverage_gaps=[]))
    claims.append(_claim(
        "run-complete",
        "every source the RunSpec expected registered and finalized",
        report["completeness"], [_reference(event) for event in finalization],
        generation=generation, schema_version=schema_version, verifier=verifier,
        coverage_gaps=[]))

    independence = report.get("source_independence") or {}
    claims.append(_claim(
        "source-independence",
        "the sources are independent of the supervisor: not proven"
        + (" (" + "; ".join(independence.get("reasons", [])[:1]) + ")"
           if independence.get("reasons") else ""),
        "not_proven", [_reference(event) for event in by_type.get("source_registration", [])],
        generation=generation, schema_version=schema_version, verifier=verifier,
        coverage_gaps=list(independence.get("reasons", []))))

    for event in by_type.get("read_effect", []):
        details = event["details"]
        scope = str(details.get("coverage_scope", ""))
        resource = str(details.get("resource", ""))
        gaps = list(details.get("coverage_gaps") or [])
        covered = resource.startswith(scope) and not any(
            isinstance(gap, str) and gap and resource.startswith(gap) for gap in gaps)
        state = "proven" if covered else "not_proven"
        action = "allowed" if details.get("allowed") else "denied"
        claims.append(_claim(
            f"read-{event['sequence']}",
            f"the broker {action} a read of {resource} at sequence {event['sequence']}",
            state, [_reference(event)], generation=generation,
            schema_version=schema_version, verifier=verifier, coverage_gaps=gaps))

    for event in by_type.get("read_authorization", []):
        details = event["details"]
        scope = str(details.get("coverage_scope", ""))
        resource = str(details.get("resource", ""))
        gaps = list(details.get("coverage_gaps") or [])
        covered = resource.startswith(scope) and not any(
            isinstance(gap, str) and gap and resource.startswith(gap) for gap in gaps)
        decision = str(details.get("decision") or "").lower()
        claims.append(_claim(
            f"read-authorization-{event['sequence']}",
            f"the broker decided {decision or 'unknown'} on a request to read {resource} at "
            f"sequence {event['sequence']}; this says nothing about whether the read executed",
            "proven" if covered else "not_proven", [_reference(event)], generation=generation,
            schema_version=schema_version, verifier=verifier, coverage_gaps=gaps))

    for event in by_type.get("secret_use", []):
        details = event["details"]
        claims.append(_claim(
            f"secret-use-{event['sequence']}",
            f"the broker used {details.get('secret_id')} to {details.get('purpose')} at "
            f"sequence {event['sequence']}; this says nothing about where that secret went "
            f"afterwards",
            "proven", [_reference(event)], generation=generation,
            schema_version=schema_version, verifier=verifier,
            coverage_gaps=list(details.get("coverage_gaps") or [])))

    for event in by_type.get("agent_report", []):
        claims.append(_claim(
            f"agent-claim-{event['sequence']}",
            f"the agent's own account at sequence {event['sequence']} is recorded and is not "
            f"independent evidence",
            "not_proven", [_reference(event)], generation=generation,
            schema_version=schema_version, verifier=verifier,
            coverage_gaps=["the agent reports on itself"]))

    return claims


def render_report(claims: list[dict], *, title: str, verdict: str | None = None) -> str:
    """Three levels, every line derived from the claims.

    The bundle's verdict and the worst claim are reported separately and deliberately: a
    claim resting on the agent's own account is ``not_proven`` by construction, and folding
    that into the bundle verdict would make every bundle look unproven.
    """
    lines: list[str] = [f"# {title}", ""]
    worst = worst_state([claim["state"] for claim in claims])
    lines += ["## Summary", "", "| State | Claims |", "|---|---|"]
    for state in CLAIM_STATES:
        lines.append(f"| {state} | {sum(1 for c in claims if c['state'] == state)} |")
    if verdict is not None:
        lines.append(f"**Bundle verdict:** {verdict}")
    lines += [f"**Worst claim:** {worst}", ""]

    lines += ["## Claims", ""]
    for claim in claims:
        lines.append(f"- `{claim['id']}` **{claim['state']}** — {claim['statement']} "
                     f"(evidence: {len(claim['evidence'])}; generation "
                     f"{claim['evidence_generation']}; schema {claim['schema_version']}; "
                     f"verifier {claim['verifier']}; gaps: "
                     f"{len(claim['coverage_gaps'])})")
    lines += [""]

    lines += ["## Evidence", "", "| Claim | Type | Sequence | Source |", "|---|---|---|---|"]
    for claim in claims:
        for reference in claim["evidence"]:
            lines.append(f"| {claim['id']} | {reference['event_type']} | "
                         f"{reference['sequence']} | {reference['source']} |")
    lines += [""]
    return "\n".join(lines)
