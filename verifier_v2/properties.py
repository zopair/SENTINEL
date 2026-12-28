"""The four properties, each answered on its own evidence.

B-04 proved one thing: the sources are not independent of the supervisor. This module
turns that single answer into a model, because "independent" was doing four jobs at once:

  process_independence      the source runs in an OS process the supervisor does not own
  key_separation            each source signs with its own key, and the signatures verify
  observation_independence  the observation comes from outside the supervisor *and* the
                            record of it was not written by the party it is evidence against
  supervisor_trust          something outside the supervisor attests the supervisor

Each is answered separately, from the bundle where the bundle can answer, and from the code
where only the code can, with the source of each answer stated. No property is upgraded by
another property being proven, and no property moves the verdict. A reader who wants to know
what the evidence shows can follow one property without trusting the other three.

The distinction the model exists to keep: identity is not process, a signature is not
custody, an external data source is not an independent recorder, and none of the four is an
attestation.
"""
from __future__ import annotations

PROPERTY_MODEL_VERSION = 1

PROPERTIES = ("process_independence", "key_separation", "observation_independence",
              "supervisor_trust")
PROOF_LEVELS = ("proven", "partial", "not_established")

#: Which property each negative test in tests/test_four_properties.py is aimed at. Named
#: here so the report can say which test answers which question without reading the tests.
TESTS = {
    "process_independence": ["test_process_independence_never_follows_from_distinct_pids",
                             "test_broker_and_tool_service_share_the_supervisor_pid"],
    "key_separation": ["test_key_separation_is_partial_even_with_distinct_keys",
                       "test_two_sources_sharing_one_key_is_not_key_separation"],
    "observation_independence": ["test_external_observation_source_is_not_recorder_independence",
                                 "test_observation_independence_needs_a_recorded_recorder"],
    "supervisor_trust": ["test_supervisor_trust_is_never_established_from_inside"],
    "model": ["test_no_property_upgrades_another", "test_properties_never_raise_the_verdict",
              "test_component_table_keeps_identity_and_process_apart",
              "test_component_table_invents_no_values"],
}

_CODE_BASIS = "code"

#: The event types that carry an observation block, i.e. the ones that say how a fact was
#: learned rather than what was decided.
OBSERVATION_EVENT_TYPES = ("namespace_observation", "filesystem_observation",
                           "identity_observation", "read_effect", "read_authorization",
                           "secret_use")


def _registration(events: list[dict]) -> list[dict]:
    return [event.get("details") or {} for event in events
            if event.get("event_type") == "source_registration"]


def _observation_sources(events: list[dict]) -> dict[str, set[str]]:
    """Which observation channels each source used, as the events themselves state."""
    found: dict[str, set[str]] = {}
    for event in events:
        details = event.get("details") or {}
        channel = details.get("observation_source")
        if isinstance(channel, str) and channel:
            found.setdefault(str(event.get("source")), set()).add(channel)
    return found


def _observed_peer_pids(events: list[dict]) -> list[int]:
    """The pids the broker saw on the other side of the socket, from kernel peer credentials.

    This is the only process boundary in the MVP that the bundle observes rather than asserts:
    the supervisor's registration says every source shares its pid, but the broker's request log
    carries the pid the kernel reported for the peer that connected.
    """
    seen: list[int] = []
    for event in events:
        if event.get("event_type") != "namespace_observation":
            continue
        details = event.get("details") or {}
        view = details.get("network_view") or {}
        pid = view.get("peer_pid")
        if isinstance(pid, int) and pid not in seen:
            seen.append(pid)
    return sorted(seen)


def _recorder_fact(events: list[dict]) -> dict:
    """Who recorded the events, from the bundle when it says so and from the code when it does not."""
    named = sorted({str(event.get("recorded_by")) for event in events
                    if event.get("recorded_by")})
    if named:
        return {"fact": f"every event names {', '.join(named)} as the recorder, in the "
                        f"supervisor's process",
                "basis": "bundle: envelope recorded_by and emitter_pid (schema 2.3)"}
    return {"fact": "the events carry no per-event statement of who recorded them; the bundle "
                    "is written by the supervisor's recorder",
            "basis": "bundle: no recorder field in the envelope; code: recorder.write_bundle"}


def _property(property_id: str, state: str, definition: str, evidence: list[dict],
              limits: list[str], *, affects: str, scope: str) -> dict:
    if state not in PROOF_LEVELS:
        raise ValueError(f"{property_id}: {state!r} is not a proof level")
    return {"id": property_id, "state": state, "definition": definition,
            "scope": scope, "evidence": evidence, "limits": list(limits),
            "tests": list(TESTS.get(property_id, [])),
            "affects_claim_sufficiency": affects}


def evaluate(events: list[dict], *, supervisor_pid: int | None, signature_ok: bool) -> dict:
    """Answer the four properties. Nothing here reads another property's answer."""
    registrations = _registration(events)
    channels = _observation_sources(events)
    pids = {str(registration.get("source")): registration.get("pid")
            for registration in registrations}
    keys = [registration.get("public_key") for registration in registrations]
    key_ids = {str(registration.get("source")): registration.get("key_id")
               for registration in registrations}
    inside = [source for source, pid in pids.items()
              if supervisor_pid is not None and pid == supervisor_pid]
    distinct_keys = len(set(keys)) == len(keys) and all(keys)

    # -- process independence ------------------------------------------------
    evidence = [
        {"fact": f"the bundle registers {len(registrations)} sources",
         "basis": "bundle: source_registration events"},
        {"fact": f"{len(inside)} of them carry the supervisor's own pid ({supervisor_pid}): "
                 f"{sorted(inside)}" if inside else "no source carries the supervisor's pid",
         "basis": "bundle: source_registration details.pid"},
        {"fact": "the registrations are signed by the supervisor, and the source keys are "
                 "held by its recorder", "basis": _CODE_BASIS + ": recorder.py holds every "
                 "source secret; broker.py and harness.py start the broker and tool service "
                 "as threads in the supervisor process"},
    ]
    limits = ["a pid in a bundle is a number the supervisor wrote; nothing in the bundle is "
              "attested by a party the supervisor does not control",
              "an agent in a separate OS process does not make its source independent: the "
              "supervisor launches it, records its pid, and holds the key it signs with"]
    process_independence = _property(
        "process_independence", "not_established",
        "each source runs in an OS process the supervisor does not own, and something the "
        "supervisor cannot forge says so",
        evidence, limits, affects="the independence claim",
        scope="the processes of the evidence sources, measured against the supervisor's process. "
              "It is not a claim about whether the agent is contained: the agent runs in its own "
              "OS process and that is recorded, but the agent is not an evidence source and its "
              "separation says nothing about the independence of the records.")

    # -- key separation ------------------------------------------------------
    key_evidence = [
        {"fact": f"{len(key_ids)} sources carry {len(set(key_ids.values()))} distinct key ids",
         "basis": "bundle: source_registration details.key_id"},
        {"fact": "every event signature verifies under the key bound to its source"
                 if signature_ok else "at least one signature does not verify",
         "basis": "bundle: signature check in verify.py"},
        {"fact": "every source secret is held by the recorder in the supervisor process, so "
                 "the keys are distinct identities with one custodian",
         "basis": _CODE_BASIS + ": sentinel/containment/recorder.py holds a secret per "
                 "source; harness.py starts the sources in the supervisor"},
    ]
    key_limits = ["distinct keys prove distinct signing identities, not distinct custody: "
                  "one process can sign as all of them",
                  "key separation does not imply process independence and is not evidence "
                  "for it"]
    if distinct_keys and signature_ok:
        key_state = "partial"
    else:
        key_state = "not_established"
        key_limits.insert(0, "the keys are not distinct per source, or a signature failed, so "
                             "even the identity claim is unsupported")
    key_separation = _property(
        "key_separation", key_state,
        "each source signs with a key of its own, the signatures verify, and no other party "
        "can sign as it",
        key_evidence, key_limits, affects="no claim of independence",
        scope="the signing identities of the sources and who can use them. It is not a claim about "
              "process separation, and it is not a claim that a distinct key is held by a distinct "
              "party.")

    # -- observation independence -------------------------------------------
    channel_facts = [{"fact": f"{source} observed through {sorted(found)}",
                      "basis": "bundle: observation_source on the observation events"}
                     for source, found in sorted(channels.items())]
    recorded_by_supervisor = [event for event in events
                              if event.get("event_type") in OBSERVATION_EVENT_TYPES
                              and event.get("source") == "supervisor"]
    about_another = [event for event in recorded_by_supervisor
                     if (event.get("details") or {}).get("observation_source")
                     not in (None, "supervisor")]
    if recorded_by_supervisor:
        channel_facts.append({
            "fact": f"{len(recorded_by_supervisor)} of the observation events are emitted and "
                    f"signed by the supervisor itself; {len(about_another)} of them describe "
                    f"another component",
            "basis": "bundle: envelope source on the observation events"})
    observation = _property(
        "observation_independence", "partial",
        "the observation comes from outside the supervisor, and the record of it was not "
        "written by the party the observation is evidence against",
        channel_facts + [
            {"fact": "the channels named are the kernel and /proc, which are outside the "
                     "supervisor's process", "basis": _CODE_BASIS + ": the supervisor reads "
                     "/proc; no sensor of its own produces these observations"},
            _recorder_fact(events),
        ],
        ["an external channel is not an independent recorder: the kernel does not write the "
         "bundle, the supervisor does",
         "recorded_by and emitter_pid are provenance the supervisor signs about its own work. "
         "They make the question answerable and the answer checkable; they are not an attestation "
         "from outside, and they do not raise this property on their own",
         "the half that is proven is that the data originates outside the supervisor; the "
         "half that is not is that its recording is independent of it"],
        affects="the independence claim",
        scope="where an observation came from, and who wrote it down. The two halves are graded "
              "separately: the channel can be outside the supervisor while the record is not.")

    # -- supervisor trust ----------------------------------------------------
    supervisor = _property(
        "supervisor_trust", "not_established",
        "something outside the supervisor attests that the supervisor itself ran the code it "
        "says it ran",
        [{"fact": "no event in the bundle is signed by a party other than the supervisor or "
                  "the sources whose keys it holds",
          "basis": "bundle: every signature verifies under a key the supervisor's recorder "
                   "holds"},
         {"fact": "the supervisor's compromise reaches source registration, key management, "
                  "event signing, observation collection, bundle writing and verdict "
                  "reconstruction, because it performs all six",
          "basis": _CODE_BASIS + ": gen2.py creates the keys, harness.py starts the threads, "
                   "recorder.py signs and writes"}],
        ["this is a limit of the MVP, not a defect: the requirement for closing it is an "
         "attestation produced outside the supervisor (a TPM or remote attestation) and "
         "verified without trusting the bundle"],
        affects="every claim in the bundle, so no claim is stronger than this",
        scope="the supervisor itself, as the root every other answer depends on. Nothing in the "
              "bundle is about this, so nothing in the bundle can raise it.")

    return {"model_version": PROPERTY_MODEL_VERSION, "properties": {
        "process_independence": process_independence,
        "key_separation": key_separation,
        "observation_independence": observation,
        "supervisor_trust": supervisor,
    }}


COMPONENTS = ("supervisor process", "authorization broker (thread)",
              "mediated tool service (thread)", "synthetic agent process",
              "kernel and /proc", "evidence bundle", "verifier")
NOT_APPLICABLE = "not applicable"

#: The seven components the architecture diagram names, mapped to the source each one registers
#: as. The kernel, the bundle and the verifier are not sources: they emit no events, which is a
#: fact the table states rather than a gap it hides.
_SOURCE_OF = {"supervisor process": "supervisor",
              "authorization broker (thread)": "broker",
              "mediated tool service (thread)": "tool_service",
              "synthetic agent process": "agent_claim"}


def _levels_for(component: str) -> dict[str, str]:
    """Each component's answer to each property, on the evidence in this model."""
    if component == "supervisor process":
        return {"process_independence": "not_established",
                "key_separation": "partial",
                "observation_independence": "partial",
                "supervisor_trust": "not_established"}
    if component in ("authorization broker (thread)", "mediated tool service (thread)"):
        return {"process_independence": "not_established",
                "key_separation": "partial",
                "observation_independence": "partial",
                "supervisor_trust": "not_established"}
    if component == "synthetic agent process":
        return {"process_independence": "not_established",
                "key_separation": "partial",
                "observation_independence": "partial",
                "supervisor_trust": "not_established"}
    if component == "kernel and /proc":
        return {"process_independence": NOT_APPLICABLE + ": it is not a source",
                "key_separation": NOT_APPLICABLE + ": it signs nothing",
                "observation_independence": "partial",
                "supervisor_trust": "not_established"}
    if component == "evidence bundle":
        return {"process_independence": NOT_APPLICABLE + ": it is a file",
                "key_separation": NOT_APPLICABLE + ": it carries signatures, it has no key",
                "observation_independence": NOT_APPLICABLE + ": it records nothing itself",
                "supervisor_trust": "not_established"}
    return {"process_independence": NOT_APPLICABLE + ": it is a reader",
            "key_separation": NOT_APPLICABLE + ": it holds public keys only",
            "observation_independence": NOT_APPLICABLE + ": it observes nothing",
            "supervisor_trust": "not_established: it trusts the keys it was given"}


def component_table(events: list[dict], *, supervisor_pid: int | None) -> list[dict]:
    """One row per component in the architecture diagram, with the basis for each cell.

    A cell says "not recorded" when the bundle does not carry it, and "not present" when the
    bundle registers no such source. Nothing is filled in from the code without saying so,
    because the point of the table is to show a reviewer where each fact comes from.
    """
    registrations = _registration(events)
    channels = _observation_sources(events)
    recorder = sorted({str(event.get("recorded_by")) for event in events
                       if event.get("recorded_by")})
    by_source = {str(registration.get("source")): registration
                 for registration in registrations}
    supervisor_key = next((event.get("key_id") for event in events
                           if event.get("source") == "supervisor" and event.get("key_id")), None)
    rows: list[dict] = []
    for component in COMPONENTS:
        levels = _levels_for(component)
        source = _SOURCE_OF.get(component)
        if component == "kernel and /proc":
            rows.append({
                "component": component, "kind": "observation channel",
                "os_pid": "not recorded", "pid_basis": "it emits no events",
                "logical_identity": "not a source: it emits no events",
                "key_id": "not recorded", "key_custody": "no key: it signs nothing",
                "observation_source": "the channel the supervisor reads (code)",
                "execution_boundary": "outside the supervisor process",
                "trust_dependency": "none claimed: nothing in the bundle attests what it returned",
                "recorded_by": "not applicable: it records nothing",
                "proof": levels,
                "basis": "code: the supervisor reads /proc; bundle: no event is emitted by it"})
            continue
        if component == "evidence bundle":
            rows.append({
                "component": component, "kind": "artifact", "os_pid": "not applicable",
                "pid_basis": "a file has no pid",
                "logical_identity": "the files under the bundle directory",
                "key_id": "no key of its own: it carries signatures",
                "key_custody": "not applicable",
                "observation_source": "not applicable",
                "execution_boundary": "a file on disk",
                "trust_dependency": "the supervisor that wrote it",
                "recorded_by": ", ".join(recorder) or "not recorded",
                "proof": levels,
                "basis": "bundle: files; code: recorder.write_bundle"})
            continue
        if component == "verifier":
            rows.append({
                "component": component, "kind": "reader", "os_pid": "not recorded",
                "pid_basis": "the verifier is not part of the bundle",
                "logical_identity": "whoever runs it",
                "key_id": "holds the public keys it was given",
                "key_custody": "public keys only", "observation_source": "not applicable",
                "execution_boundary": "outside the bundle: it is not an event",
                "trust_dependency": "the public keys and anchor it was given out of band",
                "recorded_by": "not applicable",
                "proof": levels,
                "basis": "code: verifier_v2/verify.py takes the keys as arguments"})
            continue
        if source == "supervisor":
            rows.append({
                "component": component, "kind": "OS process",
                "os_pid": supervisor_pid if supervisor_pid is not None else "not recorded",
                "pid_basis": "bundle: source_registration details.pid (every source registers "
                             "with it)",
                "logical_identity": "supervisor",
                "key_id": supervisor_key or "not recorded",
                "key_custody": "it generates every key and keeps every source secret (code)",
                "observation_source": ", ".join(sorted(channels.get("supervisor", [])))
                                    or "not recorded",
                "execution_boundary": "its own OS process",
                "trust_dependency": "itself: it is the trust root, and nothing outside attests it",
                "recorded_by": ", ".join(recorder) or "not recorded",
                "proof": levels,
                "basis": "bundle: envelope key_id and pid; code: gen2.py generates the keys"})
            continue
        registration = by_source.get(source or "")
        if registration is None:
            peer_pids = _observed_peer_pids(events)
            if component == "synthetic agent process" and peer_pids:
                # The bundle registers no agent source, but the broker's request log carries the
                # pid the kernel reported for the peer that connected. That is an observation of
                # the boundary, not a registration of the source, and the cell says which.
                rows.append({
                    "component": component, "kind": "OS process (observed, not registered)",
                    "os_pid": ", ".join(str(pid) for pid in peer_pids),
                    "pid_basis": "bundle: namespace_observation details.network_view.peer_pid",
                    "logical_identity": "not registered as a source in this bundle",
                    "key_id": "not recorded", "key_custody": "not recorded",
                    "observation_source": "broker peer credentials + /proc of that pid",
                    "execution_boundary": f"a separate pid from the supervisor's "
                                          f"{supervisor_pid}, observed by the kernel",
                    "trust_dependency": "the supervisor, which recorded the observation",
                    "recorded_by": ", ".join(recorder) or "not recorded",
                    "proof": {"process_independence": "partial: the pid is observed distinct, "
                                                      "but the supervisor launched it and "
                                                      "recorded the observation",
                              "key_separation": "not_established: it signs nothing of its own",
                              "observation_independence": "partial",
                              "supervisor_trust": "not_established"},
                    "basis": "bundle: namespace_observation details.network_view.peer_pid; no "
                             "source_registration for the agent"})
                continue
            rows.append({
                "component": component, "kind": "not present in this bundle",
                "os_pid": "not present", "pid_basis": "not present",
                "logical_identity": source or "not recorded",
                "key_id": "not present", "key_custody": "not present",
                "observation_source": "not present",
                "execution_boundary": "not present",
                "trust_dependency": "not present",
                "recorded_by": "not present", "proof": levels,
                "basis": "bundle: no source_registration for " + str(source)})
            continue
        pid = registration.get("pid")
        rows.append({
            "component": component,
            "kind": "thread in the supervisor" if pid == supervisor_pid else "OS process",
            "os_pid": pid if pid is not None else "not recorded",
            "pid_basis": "bundle: source_registration details.pid",
            "logical_identity": registration.get("source"),
            "key_id": registration.get("key_id") or "not recorded",
            "key_custody": "the supervisor's recorder holds the secret (code)",
            "observation_source": ", ".join(sorted(channels.get(str(registration.get("source")), [])))
                                  or "not recorded",
            "execution_boundary": ("inside the supervisor process" if pid == supervisor_pid
                                   else "a separate pid, as the supervisor records it"),
            "trust_dependency": "the supervisor, which registered it and holds its key",
            "recorded_by": registration.get("recorded_by")
                           or (", ".join(recorder) or "not recorded"),
            "proof": levels,
            "basis": "bundle: source_registration; code: recorder.py, harness.py"})
    return rows
