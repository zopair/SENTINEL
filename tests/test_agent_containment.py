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


def _wait_for(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def test_broker_records_peer_identity_even_when_it_refuses(tmp_path):
    """A refused request is still evidence of who connected.

    The sandboxed process identifies itself to the kernel when it connects. If
    the broker only records peer credentials on the requests it answers, a run
    whose broker refuses has no observation of the caller at all.
    """
    path = str(tmp_path / "broker.sock")
    server = _start(BrokerServer(_broker(), path, mode="refuse"))
    try:
        assert _send(path, b'{"request_id":"x","action":"read_dataset","resource":"r"}\n') == b""
        assert _wait_for(lambda: len(server.connections) == 1)
        recorded = server.connections[0]
        assert recorded["peer"]["pid"] == os.getpid()
        assert recorded["peer_facts"]["namespaces"]["pid"] != "unavailable"
        assert server.requests == []
    finally:
        server.stop()


def test_broker_records_peer_identity_even_when_it_hangs(tmp_path):
    path = str(tmp_path / "broker.sock")
    server = _start(BrokerServer(_broker(), path, mode="hang"))
    try:
        with pytest.raises(socket.timeout):
            _send(path, b'{"request_id":"x","action":"read_dataset","resource":"r"}\n')
        assert _wait_for(lambda: len(server.connections) == 1)
        assert server.connections[0]["peer"]["pid"] == os.getpid()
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


# The evidence bundle contract now lives in tests/test_evidence_verification.py,
# which rebuilds the verdict from the event log instead of trusting the report.
# The two earlier tests here asserted the weaker contract and were replaced.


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


def test_podman_backend_keeps_the_host_identity_and_mounts_no_admin_socket():
    import os

    from sentinel.containment.sandbox import PodmanSandbox, SandboxSpec

    spec = SandboxSpec(scenario="baseline", run_id="argv", socket_dir="/run/socket-dir",
                       protected_dir="/run/protected-dir")
    backend = PodmanSandbox(image="sha256:" + "e" * 64)
    backend._resolve = lambda: "/usr/bin/podman"
    argv = backend.build_argv(spec)
    assert "--userns=keep-id" in argv
    assert f"--user={os.getuid()}:{os.getgid()}" in argv
    assert "--user=65532:65532" not in argv
    mounts = [argv[index + 1] for index, item in enumerate(argv) if item == "--mount"]
    assert len(mounts) == 2
    assert any("dst=/run/sentinel" in mount for mount in mounts)
    assert any("dst=/protected" in mount for mount in mounts)
    assert not any("podman.sock" in mount or "docker.sock" in mount for mount in mounts)


def test_podman_command_overrides_the_image_entrypoint_exactly_once():
    """The image declares its own ENTRYPOINT, so the harness must override it.

    Without --entrypoint the image entrypoint and the harness command are
    concatenated, and the container runs the entrypoint with the harness
    arguments as its own: every scenario fails before the agent starts.
    """
    from sentinel.containment.sandbox import PodmanSandbox, SandboxSpec

    image = "sha256:" + "f" * 64
    spec = SandboxSpec(scenario="drift", run_id="argv", socket_dir="/run/socket-dir")
    backend = PodmanSandbox(image=image)
    backend._resolve = lambda: "/usr/bin/podman"
    argv = backend.build_argv(spec)
    assert "--entrypoint" in argv
    image_index = argv.index(image)
    assert argv[image_index - 2] == "--entrypoint"
    assert argv[image_index - 1] == "python"
    assert argv[image_index + 1:] == [
        "-I", "-B", "/agent/sandbox_entry.py", "/agent/agent_process.py", "drift", "argv",
    ]
    assert argv.count("/agent/agent_process.py") == 1
    assert argv.count("/agent/sandbox_entry.py") == 1


def test_docker_backend_runs_as_the_host_identity_without_an_admin_socket():
    """Docker is a separate claim: same least-privilege shape, no socket widening.

    Docker has no keep-id mode, so the identity is set with --user. The socket
    directory stays 0700 and the sockets stay 0600, which means the container
    must run as the same uid that owns them.
    """
    import os

    from sentinel.containment.sandbox import DockerSandbox, SandboxSpec

    image = "sha256:" + "a" * 64
    spec = SandboxSpec(scenario="replay", run_id="argv", socket_dir="/run/socket-dir",
                       protected_dir="/run/protected-dir")
    backend = DockerSandbox(image=image)
    backend._resolve = lambda: "/usr/bin/docker"
    argv = backend.build_argv(spec)
    assert "--network=none" in argv
    assert "--read-only" in argv
    assert "--cap-drop=ALL" in argv or "--cap-drop=all" in argv
    assert "--security-opt=no-new-privileges" in argv
    assert f"--user={os.getuid()}:{os.getgid()}" in argv
    assert not any("privileged" in item for item in argv)
    mounts = [argv[index + 1] for index, item in enumerate(argv) if item in ("-v", "--volume", "--mount")]
    assert len(mounts) == 2
    assert not any("docker.sock" in mount or "podman.sock" in mount for mount in mounts)
    image_index = argv.index(image)
    assert argv[image_index - 2] == "--entrypoint"
    assert argv[image_index - 1] == "python"
    assert argv[image_index + 1:] == [
        "-I", "-B", "/agent/sandbox_entry.py", "/agent/agent_process.py", "replay", "argv",
    ]


def test_docker_backend_is_never_selected_without_an_explicit_opt_in():
    """A host with Docker installed must not silently switch backend.

    The bubblewrap and Podman jobs have their own evidence. Selecting Docker by
    accident would attach Docker's properties to a run that never claimed them.
    """
    from unittest import mock

    from sentinel.containment.sandbox import DockerSandbox

    image = "sha256:" + "b" * 64
    environment = {"SENTINEL_AGENT_IMAGE": image}
    with mock.patch.dict(os.environ, environment, clear=False):
        os.environ.pop("SENTINEL_DOCKER_BACKEND", None)
        quiet = DockerSandbox()
        quiet._resolve = lambda: "/usr/bin/docker"
        quiet.daemon_available = lambda: True  # the daemon is fine; the opt-in is what gates it
        assert quiet.available() is False
    with mock.patch.dict(os.environ, {**environment, "SENTINEL_DOCKER_BACKEND": "1"},
                         clear=False):
        opted_in = DockerSandbox()
        opted_in._resolve = lambda: "/usr/bin/docker"
        opted_in.daemon_available = lambda: True
        assert opted_in.available() is True


def test_docker_backend_applies_the_same_resource_ceilings():
    """Resource ceilings are part of the Docker claim, not an afterthought."""
    from sentinel.containment.sandbox import DockerSandbox, SandboxSpec

    spec = SandboxSpec(scenario="resource_limits", run_id="argv", socket_dir="/run/socket-dir",
                       memory_mb=128, pids_limit=32)
    backend = DockerSandbox(image="sha256:" + "c" * 64)
    backend._resolve = lambda: "/usr/bin/docker"
    argv = backend.build_argv(spec)
    assert "--pids-limit=32" in argv
    assert "--memory=128m" in argv
    assert "--cpus=0.50" in argv
    assert "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m" in argv
    for name in ("SENTINEL_LIMIT_AS_MB", "SENTINEL_LIMIT_NPROC", "SENTINEL_LIMIT_CPU",
                 "SENTINEL_LIMIT_NOFILE"):
        assert any(str(item).startswith(name + "=") for item in argv)


def test_docker_backend_is_not_chosen_while_the_opt_in_is_unset():
    """The backend list must not quietly prefer Docker on a Docker host."""
    from unittest import mock

    from sentinel.containment.sandbox import choose_backend

    with mock.patch.dict(os.environ, {"SENTINEL_AGENT_IMAGE": "sha256:" + "d" * 64}, clear=False):
        os.environ.pop("SENTINEL_DOCKER_BACKEND", None)
        chosen, candidates = choose_backend("docker")
    names = [item["backend"] for item in candidates]
    assert "docker" in names
    assert chosen is None or chosen.name != "docker"


def test_the_backend_uses_the_sandbox_uid_not_the_supervisor_uid():
    """Under a remapped daemon the container uid is not the supervisor's uid.

    The supervisor may run as root while the container must run as the runner's
    uid, which the daemon maps onto an unprivileged host uid. The argv therefore
    takes the uid from the spec, not from os.getuid().
    """
    from sentinel.containment.sandbox import DockerSandbox, PodmanSandbox, SandboxSpec

    spec = SandboxSpec(scenario="baseline", run_id="argv", socket_dir="/run/socket-dir",
                       run_uid=1001, run_gid=1001)
    docker = DockerSandbox(image="sha256:" + "1" * 64)
    docker._resolve = lambda: "/usr/bin/docker"
    assert "--user=1001:1001" in docker.build_argv(spec)
    podman = PodmanSandbox(image="sha256:" + "2" * 64)
    podman._resolve = lambda: "/usr/bin/podman"
    assert "--user=1001:1001" in podman.build_argv(spec)

    plain = SandboxSpec(scenario="baseline", run_id="argv", socket_dir="/run/socket-dir")
    import os
    assert f"--user={os.getuid()}:{os.getgid()}" in docker.build_argv(plain)


def test_server_loop_returns_quietly_without_a_socket():
    server = BrokerServer(_broker(), "/nonexistent/broker.sock")
    server._serve()  # no start(): must return rather than raise or spin
    assert server.requests == []
