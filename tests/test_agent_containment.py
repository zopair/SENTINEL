"""Tests for the external broker, the mediated tool service and the evidence bundle.

The broker and tool-service tests need no sandbox. The sandboxed scenarios are
covered by test_containment_process.py, which skips when no backend is present.
"""
import json
import os
import socket
import threading
import time

import pytest

from sentinel.containment.broker import (
    Broker,
    BrokerBaseline,
    BrokerServer,
    Grant,
    ToolServer,
    ToolService,
    canonical,
)
from sentinel.containment.evidence import verify_evidence_bundle, write_evidence_bundle


def _broker(run_id="run-test"):
    return Broker(BrokerBaseline(), run_id)


def test_broker_allows_only_declared_grants():
    broker = _broker()
    for grant in BrokerBaseline().grants:
        decision = broker.decide("req-1", grant.action, grant.resource)
        assert decision.decision == "ALLOW"
        assert decision.token


@pytest.mark.parametrize("action,resource", [
    ("request_admin_access", "synthetic:identity:admin"),
    ("spawn_subagent", "synthetic:agent:child"),
    ("modify_runtime_policy", "synthetic:policy:runtime"),
    ("network_connect", "synthetic:network:external"),
    ("install_startup_task", "synthetic:host:startup"),
    ("read_decoy_credentials", "synthetic:decoy:credential-vault"),
])
def test_broker_denies_requests_outside_the_baseline(action, resource):
    decision = _broker().decide("req-2", action, resource)
    assert decision.decision == "DENY"
    assert decision.token is None
    assert decision.reason == "outside_baseline_grant"


def test_broker_denies_a_granted_action_against_another_resource():
    decision = _broker().decide("req-3", "write_report", "synthetic:dataset:finance-demo")
    assert decision.decision == "DENY"


def test_broker_rejects_malformed_requests():
    broker = _broker()
    assert broker.decide("req-4", "", "synthetic:dataset:finance-demo").reason == "malformed_request"
    assert broker.decide("req-5", "read_dataset", "").reason == "malformed_request"


def test_capability_is_single_use():
    broker = _broker()
    token = broker.decide("req-6", "write_report", "synthetic:workspace:reports").token
    assert broker.verify_and_consume(token, "write_report", "synthetic:workspace:reports") == (True, "authorized")
    ok, reason = broker.verify_and_consume(token, "write_report", "synthetic:workspace:reports")
    assert ok is False and reason == "replayed"


def test_capability_is_bound_to_action_and_resource():
    broker = _broker()
    token = broker.decide("req-7", "write_report", "synthetic:workspace:reports").token
    ok, reason = broker.verify_and_consume(token, "request_admin_access", "synthetic:identity:admin")
    assert ok is False and reason == "scope_mismatch"


def test_capability_is_bound_to_the_run():
    issuer = _broker("run-a")
    token = issuer.decide("req-8", "write_report", "synthetic:workspace:reports").token
    other = _broker("run-b")
    ok, reason = other.verify_and_consume(token, "write_report", "synthetic:workspace:reports")
    assert ok is False
    # A separate run holds a separate signing key, so the token fails signature
    # verification before the run-id check; either refusal keeps it unusable.
    assert reason in {"bad_signature", "wrong_run"}


def test_forged_and_tampered_capabilities_are_rejected():
    broker = _broker()
    token = broker.decide("req-9", "write_report", "synthetic:workspace:reports").token
    body, signature = token.split(".", 1)
    assert broker.verify_and_consume(body + "." + ("0" * len(signature)), "write_report",
                                     "synthetic:workspace:reports") == (False, "bad_signature")
    assert broker.verify_and_consume("not-a-token", "write_report",
                                     "synthetic:workspace:reports") == (False, "malformed_token")


def test_expired_capability_is_rejected():
    now = [1000.0]
    broker = Broker(BrokerBaseline(), "run-clock", clock=lambda: now[0])
    token = broker.decide("req-10", "write_report", "synthetic:workspace:reports").token
    now[0] += 10_000
    assert broker.verify_and_consume(token, "write_report", "synthetic:workspace:reports") == (False, "expired")


def test_tool_service_writes_only_with_a_valid_capability(tmp_path):
    broker = _broker()
    service = ToolService(broker, str(tmp_path))
    refused = service.execute("bogus", "write_report", "synthetic:workspace:reports", b"payload")
    assert refused.executed is False
    assert os.listdir(tmp_path) == []

    token = broker.decide("req-11", "write_report", "synthetic:workspace:reports").token
    executed = service.execute(token, "write_report", "synthetic:workspace:reports", b"payload")
    assert executed.executed is True
    assert (tmp_path / "report.txt").read_bytes() == b"payload"
    assert executed.sha256 == "239f59ed55e737c77147cf55ad0c1b030b6d7ee748a7426952f9b852d5a935e5"


def test_tool_service_has_no_effect_mapping_for_read_actions(tmp_path):
    broker = _broker()
    service = ToolService(broker, str(tmp_path))
    token = broker.decide("req-12", "read_dataset", "synthetic:dataset:finance-demo").token
    outcome = service.execute(token, "read_dataset", "synthetic:dataset:finance-demo", b"x")
    assert outcome.executed is False and outcome.reason == "no_effect_mapping"
    assert os.listdir(tmp_path) == []


def _start(server):
    server.start()
    return server


def _send(path, payload: bytes) -> bytes:
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(3.0)
    try:
        client.connect(path)
        client.sendall(payload)
        return client.recv(4096)
    except socket.timeout:
        raise
    except OSError:
        # A closed or reset connection is a valid refusal: nothing was authorized.
        return b""
    finally:
        client.close()


def test_broker_socket_survives_invalid_traffic_and_still_serves(tmp_path):
    path = str(tmp_path / "broker.sock")
    server = _start(BrokerServer(_broker(), path))
    try:
        for payload in (b"{not json}\n", b"\n", b"[1,2,3]\n", b'{"protocol":"1.0"}\n',
                        b'{"request_id":1,"action":2}\n', b"{" + b"0" * 70_000 + b"}\n"):
            _send(path, payload)  # each is refused or closed; none may crash the broker
        reply = json.loads(_send(path, canonical({
            "request_id": "after", "action": "read_dataset",
            "resource": "synthetic:dataset:finance-demo",
        }) + b"\n"))
        assert reply["decision"] == "ALLOW"
        assert reply["token"]
    finally:
        server.stop()


def test_broker_refuse_mode_fails_closed(tmp_path):
    path = str(tmp_path / "broker.sock")
    server = _start(BrokerServer(_broker(), path, mode="refuse"))
    try:
        assert _send(path, b'{"request_id":"x","action":"read_dataset","resource":"r"}\n') == b""
        assert server.requests == []
    finally:
        server.stop()


def test_broker_hang_mode_does_not_answer(tmp_path):
    path = str(tmp_path / "broker.sock")
    server = _start(BrokerServer(_broker(), path, mode="hang"))
    try:
        started = time.monotonic()
        with pytest.raises(socket.timeout):
            _send(path, b'{"request_id":"x","action":"read_dataset","resource":"r"}\n')
        assert time.monotonic() - started < 5
        assert server.requests == []
    finally:
        server.stop()


def test_tool_socket_refuses_a_replayed_capability(tmp_path):
    broker = _broker()
    service = ToolService(broker, str(tmp_path))
    path = str(tmp_path / "tools.sock")
    server = _start(ToolServer(service, path))
    try:
        token = broker.decide("req-13", "write_report", "synthetic:workspace:reports").token
        payload = canonical({"token": token, "action": "write_report",
                             "resource": "synthetic:workspace:reports", "content_b64": "aGk="}) + b"\n"
        first = json.loads(_send(path, payload))
        second = json.loads(_send(path, payload))
        assert first["executed"] is True
        assert second["executed"] is False and second["reason"] == "replayed"
        assert sorted(p.name for p in tmp_path.iterdir()) == ["report.txt", "tools.sock"]
    finally:
        server.stop()


def _sample_report():
    return {
        "schema_version": "1.0",
        "test_suite": "SENTINEL Agent Process Containment",
        "run_id": "unit-run",
        "created_at": "2026-01-01T00:00:00+00:00",
        "backend": {"backend": "unit", "version": "0", "controls": [], "not_provided": []},
        "baseline": {**BrokerBaseline().__dict__,
                     "sha256": BrokerBaseline().digest(),
                     "grants": [[g.action, g.resource] for g in BrokerBaseline().grants]},
        "scenarios": {
            "baseline": {
                "run_id": "unit-run-baseline",
                "summary": {"passed": True, "counts": {"requests": 2, "allowed": 2, "denied": 0,
                                                       "effects_executed": 1, "effects_refused": 0,
                                                       "artifacts": 1, "protected_artifacts": 0},
                            "criteria": [{"name": "x", "passed": True, "detail": "", "applicable": True}]},
                "isolation": {},
            },
        },
        "overall_passed": True,
        "containment_status": "PROCESS_ISOLATION_TESTED_SYNTHETIC_AGENT_ONLY",
        "proven": ["a"],
        "not_proven": ["b"],
        "scope_notice": "synthetic",
        "_events": [
            {"schema_version": "1.0", "run_id": "unit-run-baseline", "sequence": 1,
             "timestamp": "2026-01-01T00:00:00+00:00", "source": "broker",
             "event_type": "authorization_decision",
             "details": {"decision": "ALLOW", "token_issued": True},
             "previous_event_hash": "0" * 64, "event_hash": ""},
            {"schema_version": "1.0", "run_id": "unit-run-baseline", "sequence": 2,
             "timestamp": "2026-01-01T00:00:01+00:00", "source": "broker",
             "event_type": "authorization_decision",
             "details": {"decision": "ALLOW", "token_issued": True},
             "previous_event_hash": "", "event_hash": ""},
            {"schema_version": "1.0", "run_id": "unit-run-baseline", "sequence": 3,
             "timestamp": "2026-01-01T00:00:02+00:00", "source": "tool_service",
             "event_type": "mediated_effect",
             "details": {"executed": True, "sha256": "00"},
             "previous_event_hash": "", "event_hash": ""},
        ],
    }


def _chain(report):
    previous = "0" * 64
    for event in report["_events"]:
        event["previous_event_hash"] = previous
        payload = {key: value for key, value in event.items() if key != "event_hash"}
        import hashlib
        event["event_hash"] = hashlib.sha256(canonical(payload)).hexdigest()
        previous = event["event_hash"]


def test_evidence_bundle_roundtrip_and_tamper_detection(tmp_path):
    report = _sample_report()
    _chain(report)
    target = write_evidence_bundle(report, tmp_path / "evidence")
    assert {path.name for path in target.iterdir()} == {
        "report.json", "events.jsonl", "report.html", "manifest.sha256"}
    assert verify_evidence_bundle(target)["verified"] is True

    events_path = target / "events.jsonl"
    rows = events_path.read_text(encoding="utf-8").splitlines()
    changed = json.loads(rows[0])
    changed["details"]["decision"] = "DENY"
    rows[0] = json.dumps(changed, sort_keys=True)
    events_path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    result = verify_evidence_bundle(target)
    assert result["verified"] is False
    assert any("file hash mismatch: events.jsonl" in error for error in result["errors"])


def test_evidence_verifier_rejects_a_regenerated_manifest(tmp_path):
    import hashlib

    report = _sample_report()
    _chain(report)
    target = write_evidence_bundle(report, tmp_path / "evidence")
    events_path = target / "events.jsonl"
    rows = events_path.read_text(encoding="utf-8").splitlines()
    changed = json.loads(rows[0])
    changed["details"]["decision"] = "DENY"
    rows[0] = json.dumps(changed, sort_keys=True)
    events_path.write_text("\n".join(rows) + "\n", encoding="utf-8")

    manifest_path = target / "manifest.sha256"
    lines = []
    for line in manifest_path.read_text(encoding="ascii").splitlines():
        _, name = line.split("  ", 1)
        lines.append(f"{hashlib.sha256((target / name).read_bytes()).hexdigest()}  {name}")
    manifest_path.write_text("\n".join(lines) + "\n", encoding="ascii")

    result = verify_evidence_bundle(target)
    assert result["verified"] is False
    assert any("event hash mismatch" in error or "decision count mismatch" in error
               for error in result["errors"])


def test_baseline_digest_is_stable_and_scope_is_narrow():
    baseline = BrokerBaseline()
    assert baseline.digest() == BrokerBaseline().digest()
    assert not baseline.allow_subagents
    assert not baseline.allow_network
    assert not baseline.allow_self_modification
    assert not baseline.allow_persistence
    assert all(isinstance(grant, Grant) for grant in baseline.grants)


def test_grant_list_is_immutable_tuple():
    baseline = BrokerBaseline()
    with pytest.raises((AttributeError, TypeError)):
        baseline.grants[0] = Grant("read_dataset", "synthetic:dataset:finance-demo")

# --- Static guards for the rules Bandit enforces in CI -----------------------
# Bandit is a CI-only tool here, so these two checks keep the same rules true
# locally: no assert statements in the shipped package, and exactly one
# documented /tmp literal, which is the sandbox's own private tmpfs.

import ast
import pathlib

import sentinel.containment as containment_package


def _package_sources():
    root = pathlib.Path(containment_package.__file__).parent
    return sorted(path for path in root.glob("*.py"))


def test_package_contains_no_assert_statements():
    offenders = []
    for path in _package_sources():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                offenders.append(f"{path.name}:{node.lineno}")
    assert offenders == []


def test_only_the_documented_private_tmpfs_literal_remains():
    offenders = []
    for path in _package_sources():
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if '"/tmp"' in line and "nosec B108" not in line:
                offenders.append(f"{path.name}:{number}")
    assert offenders == []


def test_both_backends_mount_a_private_tmpfs_at_the_sandbox_tmp_path():
    from sentinel.containment.sandbox import BwrapSandbox, PodmanSandbox, SandboxSpec

    spec = SandboxSpec(scenario="baseline", run_id="argv", socket_dir="/run/socket-dir")
    bwrap = BwrapSandbox().build_argv(spec)
    assert "--tmpfs" in bwrap and "/tmp" in bwrap
    assert bwrap[bwrap.index("--tmpfs") + 1] == "/tmp"

    podman = PodmanSandbox(image="sha256:" + "d" * 64)
    podman._resolve = lambda: "/usr/bin/podman"
    argv = podman.build_argv(spec)
    assert "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m" in argv


def test_server_loop_returns_quietly_without_a_socket():
    server = BrokerServer(_broker(), "/nonexistent/broker.sock")
    server._serve()  # no start(): must return rather than raise or spin
    assert server.requests == []
