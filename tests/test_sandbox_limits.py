"""The sandbox launch path must bound what it collects and leave nothing behind.

Written first (TDD), against `_run` as it stood: it called `communicate()`, which buffers the
child's entire output in the supervisor's memory and truncates it afterwards, and it killed the
process group only on timeout. Each test below fails on that code and states what it catches.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import time

import pytest

from sentinel.containment.sandbox import SandboxSpec, _run


def _spec(**overrides) -> SandboxSpec:
    values = dict(scenario="limits", run_id="test-run", socket_dir="/tmp",
                  timeout_seconds=20, output_cap_bytes=65536)
    values.update(overrides)
    return SandboxSpec(**values)


def _python(code: str, *args: str) -> list[str]:
    return [sys.executable, "-c", code, *args]


def _alive(pid: int) -> bool:
    """True only for a running process: a zombie holds no resources and is not a survivor."""
    try:
        raw = pathlib.Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return False
    _, _, rest = raw.partition(") ")
    return bool(rest) and rest.split()[0] != "Z"


def _vm_hwm_bytes() -> int:
    for line in pathlib.Path("/proc/self/status").read_text().splitlines():
        if line.startswith("VmHWM:"):
            return int(line.split()[1]) * 1024
    return 0


def _wait_for_exit(pid: int, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _alive(pid):
            return True
        time.sleep(0.02)
    return not _alive(pid)


def test_output_flood_does_not_grow_supervisor_memory():
    """Catches unbounded buffering: 256 MiB of stdout must not enter the supervisor's memory."""
    flood = (
        "import sys\n"
        "block = b'x' * (1024 * 1024)\n"
        "for _ in range(256):\n"
        "    sys.stdout.buffer.write(block)\n"
        "sys.stdout.buffer.flush()\n"
    )
    before = _vm_hwm_bytes()
    result = _run(_python(flood), _spec(), "test")
    growth = _vm_hwm_bytes() - before

    assert result.status == "completed", result
    assert result.stdout_bytes >= 256 * 1024 * 1024, result.stdout_bytes
    assert len(result.stdout.encode("utf-8")) <= 65536
    assert result.stdout_truncated is True
    assert growth < 64 * 1024 * 1024, f"supervisor memory grew by {growth} bytes"


def test_stderr_keeps_the_true_tail_and_is_capped():
    """Catches a head-only cut: the diagnostic tail is what a failure report needs."""
    noisy = (
        "import sys\n"
        "for index in range(20000):\n"
        "    sys.stderr.write('line %d\\n' % index)\n"
        "sys.stderr.write('FINAL-MARKER\\n')\n"
    )
    result = _run(_python(noisy), _spec(), "test")

    assert result.status == "completed", result
    assert result.stderr_truncated is True
    assert len(result.stderr.encode("utf-8")) <= 65536
    assert result.stderr.rstrip().endswith("FINAL-MARKER"), result.stderr[-120:]


def test_both_streams_flooding_together_stay_bounded():
    """Catches a reader that serialises the streams, or one that drains only one of them."""
    both = (
        "import sys\n"
        "block = b'y' * 65536\n"
        "for _ in range(2048):\n"
        "    sys.stdout.buffer.write(block)\n"
        "    sys.stderr.buffer.write(block)\n"
        "sys.stdout.buffer.flush()\n"
        "sys.stderr.buffer.flush()\n"
    )
    result = _run(_python(both), _spec(), "test")

    assert result.status == "completed", result
    assert result.stdout_truncated and result.stderr_truncated
    assert result.stdout_bytes >= 128 * 1024 * 1024
    assert result.stderr_bytes >= 128 * 1024 * 1024


def test_a_cap_of_zero_collects_nothing_but_still_counts():
    result = _run(_python("print('hello' * 1000)"), _spec(output_cap_bytes=0), "test")

    assert result.status == "completed", result
    assert result.stdout == ""
    assert result.stdout_bytes > 0
    assert result.stdout_truncated is True


def test_timeout_kills_the_child_and_its_descendants(tmp_path):
    """Catches a timeout that kills only the direct child and leaves the tree running."""
    pid_file = tmp_path / "grandchild.pid"
    script = (
        "import subprocess, sys, time\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])\n"
        "open(sys.argv[1], 'w').write(str(child.pid))\n"
        "time.sleep(120)\n"
    )
    started = time.monotonic()
    result = _run(_python(script, str(pid_file)), _spec(timeout_seconds=2), "test")
    elapsed = time.monotonic() - started

    assert result.status == "timed_out", result
    assert elapsed < 30, elapsed
    grandchild = int(pid_file.read_text())
    assert _wait_for_exit(grandchild), "a descendant of the run survived the timeout"


def test_no_child_survives_a_successful_run(tmp_path):
    """Catches cleanup that only runs on timeout: a successful run must leave nothing behind."""
    pid_file = tmp_path / "leftover.pid"
    script = (
        "import subprocess, sys\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])\n"
        "open(sys.argv[1], 'w').write(str(child.pid))\n"
        "print('finished')\n"
    )
    result = _run(_python(script, str(pid_file)), _spec(), "test")

    assert result.status == "completed", result
    leftover = int(pid_file.read_text())
    assert _wait_for_exit(leftover), "a child of the run survived a successful run"


def test_cleanup_does_not_touch_processes_outside_the_run():
    """Catches a cleanup that signals its own process group instead of the run's."""
    outsider = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                                start_new_session=True)
    try:
        result = _run(_python("import time; time.sleep(60)"), _spec(timeout_seconds=1), "test")
        assert result.status == "timed_out", result
        assert _alive(outsider.pid), "cleanup killed a process that did not belong to the run"
    finally:
        outsider.kill()
        outsider.wait(timeout=5)


def test_a_run_leaves_no_open_descriptors(tmp_path):
    """Catches pipes or files left open when a run ends, by any of its exit paths."""
    def descriptor_count() -> int:
        return len(os.listdir("/proc/self/fd"))

    _run(_python("print('warm')"), _spec(), "test")
    before = descriptor_count()
    for _ in range(3):
        _run(_python("print('ok')"), _spec(), "test")
        _run(_python("import sys; sys.exit(3)"), _spec(), "test")
        _run(_python("import time; time.sleep(30)"), _spec(timeout_seconds=1), "test")
    after = descriptor_count()

    assert after <= before, f"descriptor count grew from {before} to {after}"


def test_a_cleanup_error_does_not_lose_the_result(monkeypatch):
    """Catches cleanup that raises: an error while killing the group must not swallow a result."""
    import sentinel.containment.sandbox as sandbox

    def exploding_killpg(pgid, sig):  # noqa: ARG001
        raise OSError("killpg refused")

    monkeypatch.setattr(sandbox.os, "killpg", exploding_killpg)
    result = _run(_python("import time; time.sleep(30)"), _spec(timeout_seconds=1), "test")

    assert result.status == "timed_out", result
    assert result.facts["process_group"]["cleanup_error"] != ""


def test_limits_the_launcher_applies_are_visible_to_the_child():
    """Catches a spec whose limits are stored but never applied."""
    probe = (
        "import resource\n"
        "print(resource.getrlimit(resource.RLIMIT_NOFILE)[0],\n"
        "      resource.getrlimit(resource.RLIMIT_CORE)[0])\n"
    )
    result = _run(_python(probe), _spec(), "test")

    assert result.status == "completed", result
    assert result.stdout.strip().split() == ["256", "0"], result.stdout


def test_the_output_cap_is_reported_with_the_result():
    result = _run(_python("print('x' * 200000)"), _spec(), "test")
    output = result.facts["output"]

    assert output["cap_bytes"] == 65536
    assert output["stdout_bytes"] > 65536
    assert output["stdout_truncated"] is True
    assert output["stderr_truncated"] is False


def test_a_signal_death_is_reported_not_hidden():
    """Catches a status that treats a signalled run as a clean one."""
    result = _run(_python("import os, signal; os.kill(os.getpid(), signal.SIGKILL)"), _spec(), "test")

    assert result.status == "failed", result
    assert result.exit_code is not None and result.exit_code < 0, result.exit_code
    # Nothing was left to kill: the group was already empty when cleanup ran.
    assert result.facts["process_group"]["surviving_pids"] == []


def test_backend_claims_do_not_assert_equivalence(monkeypatch):
    """Catches a report that implies one backend enforces what another does not."""
    import sentinel.containment.sandbox as sandbox
    from sentinel.containment.sandbox import BwrapSandbox, DockerSandbox, PodmanSandbox

    # The flags are what this test is about, not whether a container runtime is installed here.
    monkeypatch.setattr(PodmanSandbox, "_resolve", lambda self: "/usr/bin/podman")
    monkeypatch.setattr(DockerSandbox, "_resolve", lambda self: "/usr/bin/docker")
    spec = _spec(memory_mb=256, pids_limit=64)
    bwrap = BwrapSandbox().describe()
    podman = PodmanSandbox(image="example.invalid/agent:test").describe()
    docker = DockerSandbox(image="example.invalid/agent:test").describe()

    assert any("cgroup" in item for item in bwrap["not_provided"]), bwrap["not_provided"]
    assert not any("--memory" in flag for flag in BwrapSandbox().build_argv(spec))
    podman_argv = PodmanSandbox(image="example.invalid/agent:test").build_argv(spec)
    assert "--memory=256m" in podman_argv and "--pids-limit=64" in podman_argv
    assert docker["backend"] == "docker" and podman["backend"] == "podman"
    assert bwrap["backend"] == "bubblewrap"


def test_the_harness_report_carries_the_limits_facts():
    """Catches a report that drops what the launch path measured."""
    from sentinel.containment import harness

    source = pathlib.Path(harness.__file__).read_text()
    for key in ('"output"', '"process_group"', '"cleanup_errors"'):
        assert key in source, key


def test_the_harness_keeps_the_end_of_a_flooded_stream(monkeypatch, tmp_path):
    """Catches a tail cut from the head: the signed 400-char tail must be the stream's end.

    This is the one place stderr reaches the evidence record (`admin_access_probe`) and the run
    report (`sandbox.stderr_tail`, 800 chars). The launcher-level test above pins the reader; this
    one runs a real flooding child through the harness so the two cuts are pinned where they are
    made.
    """
    import sentinel.containment.sandbox as sandbox
    from sentinel.containment import harness

    def flooding_run(self, spec):
        marker = "PROBE-END" if spec.agent_script == sandbox.ADMIN_PROBE_SCRIPT_NAME else "AGENT-END"
        code = (
            "import sys\n"
            "for index in range(20000):\n"
            "    sys.stderr.write('line %d\\n' % index)\n"
            f"sys.stderr.write('{marker}\\n')\n"
            "print('{}')\n"
        )
        return sandbox._run([sys.executable, "-c", code], spec, self.name)

    monkeypatch.setattr(sandbox.BwrapSandbox, "run", flooding_run)
    report = harness.run_scenario("baseline", sandbox.BwrapSandbox(),
                                  base_dir=str(tmp_path / "run"), run_id="pytest-flood")

    agent_tail = report["sandbox"]["stderr_tail"]
    assert agent_tail.rstrip().endswith("AGENT-END"), agent_tail[-120:]
    probe_events = [event for event in report["events"] if event["event_type"] == "admin_access_probe"]
    assert probe_events, [event["event_type"] for event in report["events"]]
    probe_tail = probe_events[-1]["details"]["stderr_tail"]
    assert probe_tail.rstrip().endswith("PROBE-END"), probe_tail[-120:]
    assert len(probe_tail) <= 400
