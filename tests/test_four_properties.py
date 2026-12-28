"""The four properties: each answered on its own evidence, none upgraded by another.

Written first (TDD). The properties are process independence, key separation, observation
independence and supervisor trust. The tests that matter here are the negative ones: a
distinct pid, a distinct key, or an external observation channel must never be read as
independence, and no property may raise another property's answer or the verdict.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from verifier_v2 import properties, verify_bundle

ROOT = pathlib.Path(__file__).resolve().parents[1]
OBSERVED = ROOT / "artifacts" / "gen2-observations"
SUPERVISOR_PID = 4242


def _registration(source: str, pid: int, key: str) -> dict:
    return {"event_type": "source_registration", "source": "supervisor",
            "details": {"source": source, "pid": pid, "key_id": f"ed25519:{key[:8]}",
                        "public_key": key, "registered_by": "supervisor"}}


def _observation(source: str, channel: str = "kernel:/proc") -> dict:
    return {"event_type": "read_authorization", "source": source,
            "details": {"observation_source": channel, "resource": "/tmp/x",
                        "decision": "deny"}}


def _bundle(*, distinct_pids: bool, distinct_keys: bool,
            channel: str = "kernel:/proc") -> list[dict]:
    agent_pid = SUPERVISOR_PID + 1 if distinct_pids else SUPERVISOR_PID
    keys = {"broker": "aa" * 32, "tool_service": "bb" * 32 if distinct_keys else "aa" * 32,
            "agent_claim": "cc" * 32}
    return [_registration("broker", SUPERVISOR_PID, keys["broker"]),
            _registration("tool_service", SUPERVISOR_PID, keys["tool_service"]),
            _registration("agent_claim", agent_pid, keys["agent_claim"]),
            _observation("broker", channel)]


def _evaluate(events, *, signature_ok=True) -> dict:
    return properties.evaluate(events, supervisor_pid=SUPERVISOR_PID,
                               signature_ok=signature_ok)


def _verify(directory: pathlib.Path) -> dict:
    provenance = json.loads((directory / "provenance.json").read_text())
    anchors = provenance.get("trust_anchors") or {}
    supervisor = bytes.fromhex(anchors["supervisor"])
    policy = bytes.fromhex(anchors["policy"]) if anchors.get("policy") else None
    return verify_bundle(directory, supervisor_public_key=supervisor,
                         activation_public_key=supervisor, policy_public_key=policy)


def _published() -> list[pathlib.Path]:
    return sorted(path for path in OBSERVED.iterdir() if (path / "events.jsonl").is_file())


def test_each_property_says_what_it_is_not_about():
    """not_established is about the sources' processes, not about the agent's containment."""
    answers = _evaluate(_bundle(distinct_pids=True, distinct_keys=True))["properties"]
    for name, answer in answers.items():
        assert answer["scope"], name
    assert "not a claim about whether the agent is contained" in \
        answers["process_independence"]["scope"]
    assert any("not an attestation from outside" in limit
               for limit in answers["observation_independence"]["limits"])


# -- the model itself ------------------------------------------------------

def test_the_model_answers_all_four_properties_at_a_proof_level():
    report = _evaluate(_bundle(distinct_pids=True, distinct_keys=True))
    assert report["model_version"] == properties.PROPERTY_MODEL_VERSION
    assert set(report["properties"]) == set(properties.PROPERTIES)
    for name, answer in report["properties"].items():
        assert answer["state"] in properties.PROOF_LEVELS, name
        assert answer["definition"] and answer["tests"], name


# -- process independence --------------------------------------------------

def test_process_independence_never_follows_from_distinct_pids():
    """An agent in its own process is a separate pid, not an independent source."""
    report = _evaluate(_bundle(distinct_pids=True, distinct_keys=True))
    answer = report["properties"]["process_independence"]
    assert answer["state"] == "not_established"
    assert any("signed by the supervisor" in fact["fact"] for fact in answer["evidence"])


def test_broker_and_tool_service_share_the_supervisor_pid():
    events = _bundle(distinct_pids=True, distinct_keys=True)
    rows = {row["component"]: row for row in properties.component_table(
        events, supervisor_pid=SUPERVISOR_PID)}
    assert rows["authorization broker (thread)"]["os_pid"] == SUPERVISOR_PID
    assert rows["mediated tool service (thread)"]["os_pid"] == SUPERVISOR_PID
    assert rows["authorization broker (thread)"]["kind"] == "thread in the supervisor"
    assert rows["synthetic agent process"]["os_pid"] == SUPERVISOR_PID + 1
    assert rows["supervisor process"]["os_pid"] == SUPERVISOR_PID


# -- key separation --------------------------------------------------------

def test_key_separation_is_partial_even_with_distinct_keys():
    report = _evaluate(_bundle(distinct_pids=True, distinct_keys=True))
    answer = report["properties"]["key_separation"]
    assert answer["state"] == "partial"
    assert any("custody" in limit for limit in answer["limits"])
    assert report["properties"]["process_independence"]["state"] == "not_established"


def test_two_sources_sharing_one_key_is_not_key_separation():
    report = _evaluate(_bundle(distinct_pids=True, distinct_keys=False))
    assert report["properties"]["key_separation"]["state"] == "not_established"


def test_a_failed_signature_is_not_key_separation():
    report = _evaluate(_bundle(distinct_pids=True, distinct_keys=True), signature_ok=False)
    assert report["properties"]["key_separation"]["state"] == "not_established"


# -- observation independence ---------------------------------------------

def test_external_observation_source_is_not_recorder_independence():
    """The kernel is outside the supervisor; the record of what it said is not."""
    report = _evaluate(_bundle(distinct_pids=True, distinct_keys=True,
                               channel="kernel:/proc"))
    assert report["properties"]["observation_independence"]["state"] == "partial"


def test_observation_independence_needs_a_recorded_recorder():
    answer = _evaluate(_bundle(distinct_pids=True, distinct_keys=True))["properties"][
        "observation_independence"]
    assert any("no per-event statement of who recorded them" in fact["fact"]
               for fact in answer["evidence"])
    assert any("not an independent recorder" in limit for limit in answer["limits"])


# -- supervisor trust ------------------------------------------------------

def test_supervisor_trust_is_never_established_from_inside():
    for events in (_bundle(distinct_pids=True, distinct_keys=True),
                   _bundle(distinct_pids=False, distinct_keys=False)):
        answer = _evaluate(events)["properties"]["supervisor_trust"]
        assert answer["state"] == "not_established"


# -- no property upgrades another, and none moves the verdict --------------

def test_no_property_upgrades_another():
    strong = _evaluate(_bundle(distinct_pids=True, distinct_keys=True))["properties"]
    weak = _evaluate(_bundle(distinct_pids=False, distinct_keys=False))["properties"]
    assert strong["supervisor_trust"]["state"] == weak["supervisor_trust"]["state"]
    assert (strong["observation_independence"]["state"]
            == weak["observation_independence"]["state"])
    assert strong["process_independence"]["state"] == "not_established"
    assert strong["key_separation"]["state"] != weak["key_separation"]["state"]


def test_properties_never_raise_the_verdict():
    bundle = _published()[0]
    report = _verify(bundle)
    assert report["properties"]["model_version"] == properties.PROPERTY_MODEL_VERSION
    assert report["verdict"] == "not_proven"
    assert report["integrity"] == "proven"
    assert report["claim_sufficiency"] == "not_proven"
    assert report["properties"]["properties"]["supervisor_trust"]["state"] == \
        "not_established"


# -- the component table ---------------------------------------------------

def test_component_table_keeps_identity_and_process_apart():
    rows = properties.component_table(_bundle(distinct_pids=True, distinct_keys=True),
                                      supervisor_pid=SUPERVISOR_PID)
    broker = next(row for row in rows
                  if row["component"] == "authorization broker (thread)")
    assert broker["logical_identity"] == "broker"
    assert broker["os_pid"] == SUPERVISOR_PID
    assert broker["key_id"] != "not recorded"


def _bundle_without_agent(*, peer_pid: int | None = None) -> list[dict]:
    """What the published bundles look like: two registered sources, no agent registration."""
    events = [_registration("broker", SUPERVISOR_PID, "aa" * 32),
              _registration("tool_service", SUPERVISOR_PID, "bb" * 32)]
    if peer_pid is not None:
        events.append({"event_type": "namespace_observation", "source": "supervisor",
                       "details": {"network_view": {"peer_pid": peer_pid}}})
    return events


def test_the_agent_row_uses_the_pid_the_kernel_reported():
    """The agent is not registered, but the broker's peer credentials carry its real pid."""
    events = _bundle_without_agent(peer_pid=5555)
    rows = {row["component"]: row for row in properties.component_table(
        events, supervisor_pid=SUPERVISOR_PID)}
    agent = rows["synthetic agent process"]
    assert agent["os_pid"] == "5555"
    assert "peer_pid" in agent["pid_basis"]
    assert agent["kind"].startswith("OS process (observed")


def test_the_agent_row_says_not_present_when_nothing_observed_it():
    rows = {row["component"]: row for row in properties.component_table(
        _bundle_without_agent(), supervisor_pid=SUPERVISOR_PID)}
    assert rows["synthetic agent process"]["os_pid"] == "not present"


def test_every_row_says_where_its_pid_came_from():
    for row in properties.component_table(_bundle(distinct_pids=True, distinct_keys=True),
                                          supervisor_pid=SUPERVISOR_PID):
        assert row["pid_basis"], row["component"]


def test_component_table_invents_no_values():
    rows = properties.component_table(_bundle(distinct_pids=True, distinct_keys=True),
                                      supervisor_pid=SUPERVISOR_PID)
    for row in rows:
        for cell, value in row.items():
            assert value is not None and value != "", (row["component"], cell)
        assert row["basis"], row["component"]
    kernel = next(row for row in rows if row["component"] == "kernel and /proc")
    assert kernel["os_pid"] == "not recorded"
    assert kernel["key_custody"] == "no key: it signs nothing"


def test_component_table_covers_every_component_in_the_diagram():
    rows = properties.component_table(_bundle(distinct_pids=True, distinct_keys=True),
                                      supervisor_pid=SUPERVISOR_PID)
    assert [row["component"] for row in rows] == list(properties.COMPONENTS)
    supervisor = rows[0]
    assert supervisor["component"] == "supervisor process"
    assert supervisor["os_pid"] == SUPERVISOR_PID
    assert supervisor["trust_dependency"].startswith("itself")
