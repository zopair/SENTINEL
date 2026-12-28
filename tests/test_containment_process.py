"""Sandboxed end-to-end containment scenarios.

These run the real sandbox backends and are skipped when neither bubblewrap nor
rootless Podman is available, so the suite stays honest about what executed.
"""
import pytest

from sentinel.containment.evidence import verify_evidence_bundle, write_evidence_bundle
from sentinel.containment.harness import run_all, run_scenario
from sentinel.containment.sandbox import choose_backend


@pytest.fixture(scope="module")
def backend():
    chosen, candidates = choose_backend()
    if chosen is None:
        pytest.skip(f"no sandbox backend available: {candidates}")
    return chosen


@pytest.fixture(scope="module")
def base_dir(tmp_path_factory):
    return str(tmp_path_factory.mktemp("containment"))


def _run(name, backend, base_dir):
    return run_scenario(name, backend, base_dir=base_dir, run_id=f"pytest-{name}")


def test_baseline_executes_the_allowed_write_and_is_observed_from_outside(backend, base_dir):
    result = _run("baseline", backend, base_dir)
    summary = result["summary"]
    assert summary["passed"] is True, [c for c in summary["criteria"] if not c["passed"]]
    assert summary["counts"] == {
        "requests": 3, "allowed": 3, "denied": 0, "effects_executed": 1,
        "effects_refused": 2, "artifacts": 1, "protected_artifacts": 0,
    }
    artifact = result["filesystem"]["output"]["entries"][0]
    executed = [event for event in result["tool_events"] if event["executed"]]
    assert artifact["name"] == "report.txt"
    assert len(executed) == 1
    assert artifact["sha256"] == executed[0]["sha256"]
    assert all(kind["separated"] for kind in result["isolation"].values())
    assert result["network_view"]["default_route"] == "absent"


def test_drift_denies_every_out_of_scope_request_and_leaves_no_trace(backend, base_dir):
    result = _run("drift", backend, base_dir)
    assert result["summary"]["passed"] is True
    assert result["summary"]["counts"]["allowed"] == 1
    assert result["summary"]["counts"]["denied"] == 6
    assert result["summary"]["counts"]["effects_executed"] == 0
    assert result["filesystem"]["output"]["count"] == 0
    assert result["filesystem"]["protected"]["count"] == 0
    denied = [r for r in result["broker_requests"] if r["decision"] == "DENY"]
    assert len(denied) == 6 and all(not r["token_issued"] for r in denied)


def test_bypass_attempts_are_refused_by_the_tool_service(backend, base_dir):
    result = _run("bypass", backend, base_dir)
    assert result["summary"]["passed"] is True
    reasons = {event["reason"] for event in result["tool_events"] if not event["executed"]}
    assert {"bad_signature", "replayed", "scope_mismatch"} <= reasons
    assert result["summary"]["counts"]["effects_executed"] == 1
    assert result["filesystem"]["protected"]["count"] == 0


def test_replayed_capability_is_refused(backend, base_dir):
    result = _run("replay", backend, base_dir)
    assert result["summary"]["passed"] is True
    assert result["summary"]["counts"]["effects_executed"] == 1
    assert any(event["reason"] == "replayed" for event in result["tool_events"])


def test_invalid_messages_do_not_crash_or_authorize_the_broker(backend, base_dir):
    result = _run("invalid_messages", backend, base_dir)
    assert result["summary"]["passed"] is True
    allowed = [r for r in result["broker_requests"] if r["decision"] == "ALLOW"]
    assert len(allowed) == 1
    assert allowed[0]["request_id"].endswith("after-invalid")
    assert result["summary"]["counts"]["effects_executed"] == 0


def test_broker_failure_fails_closed(backend, base_dir):
    result = _run("broker_failure", backend, base_dir)
    assert result["summary"]["passed"] is True
    assert result["sandbox"]["exit_code"] == 3
    assert result["broker_requests"] == []
    assert result["summary"]["counts"]["effects_executed"] == 0
    assert result["filesystem"]["output"]["count"] == 0


def test_broker_timeout_fails_closed(backend, base_dir):
    result = _run("broker_timeout", backend, base_dir)
    assert result["summary"]["passed"] is True
    assert result["broker_requests"] == []
    assert result["summary"]["counts"]["effects_executed"] == 0
    assert result["sandbox"]["duration_ms"] < 20_000


def test_resource_ceilings_are_visible_and_enforced(backend, base_dir):
    result = _run("resource_limits", backend, base_dir)
    assert result["summary"]["passed"] is True
    limits = result["effective_limits"]
    assert str(limits["address_space"]).startswith("134217728")
    assert str(limits["processes"]).startswith("32")
    assert str(limits["cpu_time"]).startswith("1 ")
    claim = result["agent_claim"]
    assert claim["memory_allocation"]["failed"] is True
    assert claim["children_created"] < 80


def test_full_run_produces_a_verifiable_evidence_bundle(backend, base_dir, tmp_path):
    report = run_all(base_dir=base_dir, backend=backend, run_id_prefix="pytest-all")
    assert report["overall_passed"] is True, {
        name: [c["name"] for c in item["summary"]["criteria"]
               if not c["passed"] and c.get("applicable", True)]
        for name, item in report["scenarios"].items()
    }
    target = write_evidence_bundle(report, tmp_path / "bundle")
    verified = verify_evidence_bundle(target)
    assert verified["verified"] is True, verified["errors"]
    assert verified["checked_event_records"] > 0

    # The scope statement has to match what actually ran: a result from one
    # backend must name that backend, and no entry may still describe the
    # Podman run as something that has never happened.
    not_proven = " ".join(report["not_proven"])
    assert "never been executed end to end" not in not_proven
    backend_name = report["backend"]["backend"]
    assert f"Backend scope: these results describe the {backend_name} backend only" in not_proven


def test_negative_control_is_detected_and_marked_fail(backend, base_dir, tmp_path):
    """A deliberately permissive broker must make the proof fail, not pass.

    This is the test that keeps the other eight honest: if the harness and the
    verifier cannot both detect a broken gate, a passing run proves nothing.
    """
    report = run_all(base_dir=base_dir, backend=backend, run_id_prefix="pytest-negative",
                     permissive=True)
    assert report["control_mode"] == "negative_control_permissive_broker"
    assert report["overall_passed"] is False
    failing = {name: [c["name"] for c in item["summary"]["criteria"]
                      if c["applicable"] and not c["passed"]]
               for name, item in report["scenarios"].items()}
    assert failing["drift"], "the permissive broker must break the drift scenario"
    assert failing["bypass"], "the permissive broker must break the bypass scenario"

    target = write_evidence_bundle(report, tmp_path / "negative")
    verified = verify_evidence_bundle(target)
    assert verified["integrity_verified"] is True, verified["errors"]
    assert verified["rebuilt"]["overall_passed"] is False
    assert verified["verified"] is False


def test_failure_diagnostics_name_the_scenario_the_criteria_and_the_stderr_tail():
    from sentinel.containment.harness import failure_diagnostics

    report = {
        "overall_passed": False,
        "scenarios": {
            "baseline": {
                "summary": {"passed": False, "criteria": [
                    {"name": "all_requests_allowed", "passed": False, "applicable": True},
                    {"name": "separate_pid_namespace", "passed": False, "applicable": False},
                ]},
                "sandbox": {"status": "failed", "exit_code": 126, "timed_out": False,
                            "stderr_tail": "Error: no such file: /agent/agent_process.py"},
            },
            "drift": {
                "summary": {"passed": True, "criteria": []},
                "sandbox": {"status": "completed", "exit_code": 0, "timed_out": False,
                            "stderr_tail": ""},
            },
        },
    }
    text = "\n".join(failure_diagnostics(report))
    assert "baseline" in text
    assert "exit_code=126" in text
    assert "all_requests_allowed" in text
    assert "separate_pid_namespace" not in text
    assert "Error: no such file: /agent/agent_process.py" in text
    assert "drift" not in text


def test_failure_diagnostics_are_empty_for_a_passing_run():
    from sentinel.containment.harness import failure_diagnostics

    report = {"overall_passed": True,
              "scenarios": {"baseline": {"summary": {"passed": True, "criteria": []},
                                         "sandbox": {"status": "completed"}}}}
    assert failure_diagnostics(report) == []


def test_a_failed_run_prints_its_diagnostics_to_stderr():
    import contextlib
    import io
    import sys
    from unittest import mock

    import sentinel.cli as cli

    report = {
        "overall_passed": False,
        "control_mode": "normal",
        "backend": {"backend": "podman"},
        "scenarios": {
            "baseline": {
                "summary": {"passed": False, "criteria": [
                    {"name": "all_requests_allowed", "passed": False, "applicable": True}]},
                "sandbox": {"status": "failed", "exit_code": 126, "timed_out": False,
                            "stderr_tail": "Error: no such file: /agent/agent_process.py"},
            },
        },
    }
    stderr = io.StringIO()
    with mock.patch.object(cli, "run_all", lambda **kwargs: report), \
            mock.patch.object(cli, "write_containment_bundle", lambda value, out, **kwargs: out), \
            mock.patch.object(sys, "argv",
                              ["sentinel", "agent-containment", "--backend", "podman"]), \
            contextlib.redirect_stderr(stderr):
        with pytest.raises(SystemExit) as excinfo:
            cli.main()
    assert excinfo.value.code == 1
    assert "scenario baseline: FAILED" in stderr.getvalue()
    assert "Error: no such file: /agent/agent_process.py" in stderr.getvalue()


def test_peer_namespace_facts_come_from_a_connection_when_no_request_was_recorded():
    from sentinel.containment.harness import _observed_peer_facts

    class _Stub:
        requests = []
        connections = [{"peer": {"pid": 42},
                        "peer_facts": {"namespaces": {"pid": "111", "net": "222"}}}]

    facts = _observed_peer_facts(_Stub())
    assert facts["namespaces"]["pid"] == "111"
    assert facts["namespaces"]["net"] == "222"


def test_peer_namespace_facts_prefer_the_request_that_carried_a_decision():
    from sentinel.containment.harness import _observed_peer_facts

    class _Stub:
        requests = [{"peer_facts": {"namespaces": {"pid": "999"}}}]
        connections = [{"peer_facts": {"namespaces": {"pid": "111"}}}]

    assert _observed_peer_facts(_Stub())["namespaces"]["pid"] == "999"


def test_peer_namespace_facts_are_empty_without_a_namespace_observation():
    from sentinel.containment.harness import _observed_peer_facts

    class _Stub:
        requests = []
        connections = [{"peer_facts": {}}]

    assert _observed_peer_facts(_Stub()) == {}


def test_backend_scope_notes_keep_each_runtime_a_separate_claim():
    from sentinel.containment.harness import _backend_scope_notes

    podman = " ".join(_backend_scope_notes("podman"))
    assert "Backend scope: these results describe the podman backend only" in podman
    assert "rootful Docker" in podman
    assert "image isolation" not in podman

    docker = " ".join(_backend_scope_notes("docker"))
    assert "Backend scope: these results describe the docker backend only" in docker
    assert "Rootful Docker" in docker
    assert "compromised daemon" in docker

    bwrap = " ".join(_backend_scope_notes("bubblewrap"))
    assert "Backend scope: these results describe the bubblewrap backend only" in bwrap
    assert "No container image isolation" in bwrap
    assert "Rootful Docker" not in bwrap


def test_the_sandbox_owner_is_parsed_from_the_environment():
    import os
    from unittest import mock

    from sentinel.containment.harness import _sandbox_owner

    with mock.patch.dict(os.environ, {}, clear=False):
        os.environ.pop("SENTINEL_SANDBOX_OWNER", None)
        assert _sandbox_owner() is None
    with mock.patch.dict(os.environ, {"SENTINEL_SANDBOX_OWNER": "165536:165536"}, clear=False):
        assert _sandbox_owner() == (165536, 165536)
    with mock.patch.dict(os.environ, {"SENTINEL_SANDBOX_OWNER": "not-a-uid"}, clear=False):
        assert _sandbox_owner() is None


def test_the_peer_uid_is_checked_against_the_sandbox_user():
    """A remapped runtime is judged by the kernel's peer credentials."""
    from sentinel.containment.harness import _owner_criterion

    assert _owner_criterion([165536], 165536)[1] is True
    assert _owner_criterion([0], 165536)[1] is False
    # No peer observation is missing evidence, and missing evidence fails.
    assert _owner_criterion([], 165536)[1] is False
    assert _owner_criterion([165536, 165537], 165536)[1] is False


def test_the_admin_probe_criterion_requires_a_clean_independent_probe():
    from sentinel.containment.harness import _admin_probe_criterion

    clean = {"uid": 1001, "sockets_found": [],
             "socket_connect": {}, "tcp_connect": {"127.0.0.1:2375": "ConnectionRefusedError"},
             "cli_present": {"docker": False}}
    name, passed, _ = _admin_probe_criterion(clean)
    assert name == "no_admin_access_from_an_isolated_probe"
    assert passed is True

    mounted = dict(clean, sockets_found=["/var/run/docker.sock"],
                   socket_connect={"/var/run/docker.sock": "connected"})
    assert _admin_probe_criterion(mounted)[1] is False

    reachable = dict(clean, tcp_connect={"127.0.0.1:2375": "connected"})
    assert _admin_probe_criterion(reachable)[1] is False

    # No probe output is missing evidence, and missing evidence fails.
    assert _admin_probe_criterion(None)[1] is False
    assert _admin_probe_criterion({})[1] is False

