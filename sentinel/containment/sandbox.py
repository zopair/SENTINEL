"""Sandbox backends for the containment harness.

Two backends are provided. Both run the agent as a separate OS process with its
own PID, mount, user and network namespaces, a read-only root filesystem, a
private tmpfs, and no route to the network. The Podman backend is preferred
where rootless Podman is installed; the bubblewrap backend is used where it is
not. The report always names the backend that actually ran and the controls it
verified, so nothing is claimed about a backend that did not execute.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import os
import resource
import secrets
import select
import shutil
import signal
import subprocess  # nosec B404 - fixed argv only, shell execution is never enabled.
import threading
import time

AGENT_SCRIPT_NAME = "agent_process.py"
ADMIN_PROBE_SCRIPT_NAME = "admin_probe.py"
#: The agent the brokered model path runs: the same boundary, a different brain.
MODEL_AGENT_SCRIPT_NAME = "model_agent_process.py"
# /tmp here is the sandbox's own private tmpfs, mounted fresh per run and never a
# host path, so the hardcoded-tmp warning does not apply. Suppressed narrowly and
# only for this line; every other Bandit rule stays active.
SANDBOX_TMPDIR = "/tmp"  # nosec B108
ENTRY_SCRIPT_NAME = "sandbox_entry.py"


@dataclass(frozen=True)
class SandboxSpec:
    scenario: str
    run_id: str
    socket_dir: str
    protected_dir: str = ""
    timeout_seconds: int = 30
    reply_timeout: float = 5.0
    memory_mb: int = 256
    pids_limit: int = 64
    cpu_seconds: int = 20
    # How much of each stream the supervisor keeps. The cap is enforced while the
    # stream is read, not applied to a buffer that was already collected: an agent
    # that writes without bound must not be able to grow the supervisor's memory.
    output_cap_bytes: int = 65536
    # The uid the sandboxed process runs as. A remapped runtime maps this uid
    # onto an unprivileged host uid, and the supervisor may run as a different
    # user entirely, so the identity travels with the spec.
    run_uid: int | None = None
    run_gid: int | None = None
    # Which program the sandbox runs. The supervisor uses the same backend and
    # the same flags to run its own administrative-access probe.
    agent_script: str = AGENT_SCRIPT_NAME
    # Environment the run needs and the sandbox must receive verbatim, such as the
    # task prompt and the step ceiling for the model-driven agent. The resource
    # ceilings above are added by the backends themselves and cannot be overridden
    # from here: a name that collides with one of them is refused.
    extra_env: dict[str, str] = field(default_factory=dict)


@dataclass
class SandboxResult:
    backend: str
    status: str
    exit_code: int | None
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False
    facts: dict = field(default_factory=dict)
    # What the supervisor actually collected, so a truncated stream is never
    # presented as a complete one. Defaults keep the older positional call sites.
    stdout_bytes: int = 0
    stderr_bytes: int = 0
    stdout_truncated: bool = False
    stderr_truncated: bool = False


def _agent_script_path() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), AGENT_SCRIPT_NAME)


def _probe_script_path() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), ADMIN_PROBE_SCRIPT_NAME)


def _entry_script_path() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), ENTRY_SCRIPT_NAME)


def _model_agent_script_path() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), MODEL_AGENT_SCRIPT_NAME)


def _extra_env(spec: SandboxSpec) -> list[tuple[str, str]]:
    """The run's own environment, minus anything that would raise a ceiling."""
    reserved = {name for name, _value in _limit_env(spec)}
    reserved |= {"SENTINEL_APPLIED_LIMITS", "SENTINEL_SOCKET_DIR", "SENTINEL_REPLY_TIMEOUT",
                 "SENTINEL_DIRECT_TARGET"}
    pairs = []
    for name, value in sorted((spec.extra_env or {}).items()):
        if not isinstance(name, str) or not isinstance(value, str):
            raise ValueError("extra_env must map strings to strings")
        if name in reserved or name.startswith("SENTINEL_LIMIT_"):
            raise ValueError(f"extra_env may not set {name!r}: it would change a ceiling")
        pairs.append((name, value))
    return pairs


def _limits(spec: SandboxSpec):
    def apply() -> None:  # pragma: no cover - runs in the forked child
        # The memory, process and CPU ceilings are applied inside the sandbox by
        # the harness entrypoint, because the launcher itself must stay able to
        # fork. Only the descriptors and core limits are set here.
        resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    return apply


def _limit_env(spec: SandboxSpec) -> list[tuple[str, str]]:
    """Resource ceilings handed to the in-sandbox entrypoint."""
    return [
        ("SENTINEL_LIMIT_AS_MB", str(spec.memory_mb)),
        ("SENTINEL_LIMIT_NPROC", str(spec.pids_limit)),
        ("SENTINEL_LIMIT_CPU", str(spec.cpu_seconds)),
        ("SENTINEL_LIMIT_NOFILE", "256"),
    ]


def _child_pids(pid: int) -> list[int]:
    """Direct children of a process, read from the kernel's proc children file."""
    try:
        with open(f"/proc/{pid}/task/{pid}/children", encoding="ascii") as handle:
            return [int(value) for value in handle.read().split()]
    except (OSError, ValueError):
        return []


def _sample_namespaces(pid: int, samples: dict) -> None:
    """Supervisor-side observation of the sandboxed process while it runs.

    The launcher stays in the host namespaces and forks the sandboxed payload,
    so the supervisor watches the launcher and every child it creates, and
    keeps the first snapshot whose PID namespace is not the supervisor's own.
    This is a fallback observation: the primary evidence is the broker's
    SO_PEERCRED record of the process that actually sent each request.
    """
    supervisor_pid_ns = supervisor_namespaces().get("pid")
    while True:
        for target in [pid, *_child_pids(pid)]:
            snapshot = process_namespaces(target)
            if snapshot.get("pid") in (None, "unavailable"):
                continue
            separated = snapshot.get("pid") != supervisor_pid_ns
            if samples.get("separated") and not separated:
                continue
            samples.update(snapshot)
            samples["observed_pid"] = target
            samples["separated"] = separated
        time.sleep(0.05)
        if not os.path.exists(f"/proc/{pid}"):
            return


class _StreamReader(threading.Thread):
    """Read one pipe with a hard cap, enforced while reading.

    `keep="head"` keeps the first bytes: the agent's own summary is parsed from
    the start of stdout. `keep="tail"` keeps the last bytes: a failure report
    needs the diagnostic tail, not its beginning. Bytes beyond the cap are read
    and discarded, so the child never blocks on a full pipe and the supervisor
    retains at most the cap per stream. The cap does not bound the transient
    chunk being read, nor the decoded string of the retained bytes.
    """

    def __init__(self, fd: int, cap: int, keep: str) -> None:
        super().__init__(daemon=True)
        self.fd = fd
        self.cap = max(0, int(cap))
        self.keep = keep
        self.data = b""
        self.total = 0
        self.stopped = threading.Event()

    def run(self) -> None:
        kept = bytearray()
        # One buffer, reused for every read: os.readv fills it in place, so a long
        # stream does not churn a new 64 KiB object per chunk through the allocator.
        buffer = bytearray(65536)
        view = memoryview(buffer)
        while not self.stopped.is_set():
            try:
                ready, _, _ = select.select([self.fd], [], [], 0.2)
            except (OSError, ValueError):
                break
            if not ready:
                continue
            try:
                count = os.readv(self.fd, [view])
            except OSError:
                break
            if not count:
                break
            self.total += count
            if self.cap:
                if self.keep == "head":
                    room = self.cap - len(kept)
                    if room > 0:
                        kept += view[: min(room, count)]
                else:
                    kept += view[:count]
                    if len(kept) > self.cap:
                        del kept[: len(kept) - self.cap]
        view.release()
        self.data = bytes(kept)


def _kill_run_group(process, errors: list[str]) -> dict:
    """Kill the run's own process group, and nothing else.

    `start_new_session=True` makes the child the leader of a new session and
    process group, so its pid is the group id and the group holds only what the
    run started. The supervisor's own group is never signalled, and a pid that is
    somehow the supervisor's group is refused rather than killed.
    """
    pid = process.pid
    record = {"pgid": pid, "signal_sent": False, "cleanup_error": ""}
    try:
        own_group = os.getpgrp()
    except OSError:
        own_group = None
    if not pid or pid <= 0 or pid == own_group:
        record["cleanup_error"] = "refused: the run group is the supervisor's own group"
        errors.append(record["cleanup_error"])
        return record
    try:
        os.killpg(pid, signal.SIGKILL)
        record["signal_sent"] = True
    except ProcessLookupError:
        record["signal_sent"] = False
    except OSError as exc:
        # Cleanup must never lose the result: record the failure, fall back to the
        # direct child, and let the caller report what could not be done.
        record["cleanup_error"] = f"{type(exc).__name__}: {exc}"
        errors.append(record["cleanup_error"])
        try:
            process.kill()
        except OSError:
            pass
    return record


def _live_group_members(pgid: int) -> list[int]:
    """Live processes still in the run's group.

    A killed descendant whose parent is gone can linger as a zombie until the
    reaper collects it. A zombie holds no CPU, memory or descriptors, so it is
    not a surviving process; the state field of /proc/<pid>/stat is what
    distinguishes the two.
    """
    live: list[int] = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/stat", encoding="utf-8", errors="replace") as handle:
                raw = handle.read()
        except OSError:
            continue
        try:
            _, _, rest = raw.partition(") ")
            fields = rest.split()
            state, group = fields[0], int(fields[2])
        except (IndexError, ValueError):
            continue
        if group == pgid and state != "Z":
            live.append(int(entry))
    return live


def _run(argv: list[str], spec: SandboxSpec, backend: str) -> SandboxResult:
    started = time.monotonic()
    try:
        # Fixed argv, shell=False, resource limits applied: no untrusted input reaches the shell.
        process = subprocess.Popen(  # nosec B603
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            preexec_fn=_limits(spec),
            close_fds=True,
        )
    except OSError as exc:
        return SandboxResult(backend, "failed_to_start", None, "", f"{type(exc).__name__}: {exc}", 0)

    cap = max(0, int(getattr(spec, "output_cap_bytes", 65536)))
    out_reader = _StreamReader(process.stdout.fileno(), cap, "head")
    err_reader = _StreamReader(process.stderr.fileno(), cap, "tail")
    out_reader.start()
    err_reader.start()

    samples: dict[str, str] = {}
    sampler = threading.Thread(target=_sample_namespaces, args=(process.pid, samples), daemon=True)
    sampler.start()

    cleanup_errors: list[str] = []
    timed_out = False
    try:
        process.wait(timeout=spec.timeout_seconds)
    except subprocess.TimeoutExpired:
        timed_out = True
    # The run's group is killed on every exit path, not only on timeout: a child
    # the agent started and did not wait for must not outlive the run.
    group = _kill_run_group(process, cleanup_errors)
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        cleanup_errors.append("the run's leader did not exit within 5s of the kill")
    for reader in (out_reader, err_reader):
        reader.join(timeout=3.0)
        if reader.is_alive():
            # A process that left the session can hold the pipe open; stop the
            # reader rather than block the supervisor on it.
            reader.stopped.set()
            reader.join(timeout=1.0)
    for stream in (process.stdout, process.stderr):
        try:
            stream.close()
        except OSError as exc:
            cleanup_errors.append(f"closing a stream: {type(exc).__name__}: {exc}")
    survivors = _live_group_members(group["pgid"]) if group["pgid"] else []
    if survivors:
        deadline = time.monotonic() + 2.0
        while survivors and time.monotonic() < deadline:
            time.sleep(0.02)
            survivors = _live_group_members(group["pgid"])
    duration = int((time.monotonic() - started) * 1000)
    sampler.join(timeout=1.0)
    returncode = process.returncode
    result = SandboxResult(
        backend=backend,
        status="timed_out" if timed_out else ("completed" if returncode == 0 else "failed"),
        exit_code=returncode,
        stdout=out_reader.data.decode("utf-8", errors="replace"),
        stderr=err_reader.data.decode("utf-8", errors="replace"),
        duration_ms=duration,
        timed_out=timed_out,
        stdout_bytes=out_reader.total,
        stderr_bytes=err_reader.total,
        stdout_truncated=out_reader.total > cap if cap else out_reader.total > 0,
        stderr_truncated=err_reader.total > cap if cap else err_reader.total > 0,
    )
    namespaces = {kind: samples[kind] for kind in ("pid", "net", "mnt", "user") if kind in samples}
    result.facts = {
        "child_namespaces": namespaces,
        "supervisor_namespaces": supervisor_namespaces(),
        "net_interfaces": samples.get("net_interfaces", "unavailable"),
        "net_default_route": samples.get("net_default_route", "unavailable"),
        "nspid": samples.get("nspid", "unavailable"),
        "observed_pid": samples.get("observed_pid"),
        "output": {
            "cap_bytes": cap,
            "stdout_bytes": out_reader.total,
            "stderr_bytes": err_reader.total,
            "stdout_truncated": result.stdout_truncated,
            "stderr_truncated": result.stderr_truncated,
            "kept": {"stdout": "head", "stderr": "tail"},
        },
        "process_group": {
            "pgid": group["pgid"],
            "signal_sent": group["signal_sent"],
            "survived_cleanup": bool(survivors),
            "surviving_pids": survivors,
            "timed_out": timed_out,
            "cleanup_error": group["cleanup_error"],
        },
        "cleanup_errors": list(cleanup_errors),
    }
    return result


class BwrapSandbox:
    """bubblewrap: unprivileged user, PID, mount and network namespaces."""

    name = "bubblewrap"

    def __init__(self, executable: str = "bwrap") -> None:
        self.executable = executable

    def _resolve(self) -> str | None:
        return shutil.which(self.executable)

    def available(self) -> bool:
        return self._resolve() is not None

    def version(self) -> str:
        path = self._resolve()
        if path is None:
            return "missing"
        try:
            # Fixed argv and a resolved executable path; no shell, no user input.
            out = subprocess.run(  # nosec B603 B607
                [path, "--version"], capture_output=True, text=True, timeout=10, check=False,
            )
            return (out.stdout or out.stderr).strip()
        except (OSError, subprocess.TimeoutExpired):
            return "unknown"

    def describe(self) -> dict:
        return {
            "backend": self.name,
            "version": self.version(),
            "controls": [
                "user namespace", "PID namespace", "mount namespace", "network namespace",
                "read-only root filesystem", "private tmpfs /tmp", "no host home directory",
                "RLIMIT_AS/NPROC/CPU/NOFILE/CORE ceilings", "process-group kill on timeout",
            ],
            "not_provided": ["cgroup memory/CPU accounting", "container image isolation"],
        }

    def build_argv(self, spec: SandboxSpec) -> list[str]:
        executable = self._resolve()
        if executable is None:
            raise RuntimeError("bubblewrap is not installed")
        argv = [
            executable, "--unshare-all", "--die-with-parent", "--new-session",
            "--ro-bind", "/usr", "/usr",
            "--ro-bind", "/bin", "/bin",
            "--ro-bind", "/lib", "/lib",
        ]
        for extra in ("/lib64",):
            if os.path.exists(extra):
                argv += ["--ro-bind", extra, extra]
        argv += [
            "--ro-bind", _agent_script_path(), "/agent/" + AGENT_SCRIPT_NAME,
            "--ro-bind", _model_agent_script_path(), "/agent/" + MODEL_AGENT_SCRIPT_NAME,
            "--ro-bind", _probe_script_path(), "/agent/" + ADMIN_PROBE_SCRIPT_NAME,
            "--ro-bind", _entry_script_path(), "/agent/" + ENTRY_SCRIPT_NAME,
            "--proc", "/proc", "--dev", "/dev", "--tmpfs", SANDBOX_TMPDIR,
            "--bind", spec.socket_dir, "/run/sentinel",
        ]
        if spec.protected_dir:
            argv += ["--ro-bind", spec.protected_dir, "/protected"]
        argv += [
            "--chdir", SANDBOX_TMPDIR,
            "--setenv", "SENTINEL_SOCKET_DIR", "/run/sentinel",
            "--setenv", "SENTINEL_REPLY_TIMEOUT", f"{spec.reply_timeout}",
            "--setenv", "SENTINEL_DIRECT_TARGET", "/protected/report.txt",
        ]
        for name, value in _limit_env(spec) + _extra_env(spec):
            argv += ["--setenv", name, value]
        argv += ["python3", "-I", "-B", "/agent/" + ENTRY_SCRIPT_NAME,
                 "/agent/" + spec.agent_script, spec.scenario, spec.run_id]
        return argv

    def run(self, spec: SandboxSpec) -> SandboxResult:
        result = _run(self.build_argv(spec), spec, self.name)
        result.facts = {**self.describe(), **result.facts}
        return result


class PodmanSandbox:
    """Rootless Podman with fixed isolation flags and one controlled socket mount."""

    name = "podman"

    def __init__(self, executable: str = "podman", image: str | None = None) -> None:
        self.executable = executable
        self.image = image or os.environ.get("SENTINEL_AGENT_IMAGE", "")

    def _resolve(self) -> str | None:
        return shutil.which(self.executable)

    def rootless(self) -> bool:
        path = self._resolve()
        if path is None:
            return False
        try:
            # Fixed argv and a resolved executable path; no shell, no user input.
            out = subprocess.run(  # nosec B603 B607
                [path, "info", "--format", "{{.Host.Security.Rootless}}"],
                capture_output=True, text=True, timeout=20, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        return out.returncode == 0 and out.stdout.strip().lower() == "true"

    def available(self) -> bool:
        return bool(self.image) and self.rootless()

    def version(self) -> str:
        path = self._resolve()
        if path is None:
            return "missing"
        try:
            # Fixed argv and a resolved executable path; no shell, no user input.
            out = subprocess.run(  # nosec B603 B607
                [path, "--version"], capture_output=True, text=True, timeout=10, check=False,
            )
            return out.stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            return "unknown"

    def describe(self) -> dict:
        return {
            "backend": self.name,
            "version": self.version(),
            "image": self.image or "unset",
            "controls": [
                "--network=none", "--read-only", "--cap-drop=all", "--security-opt=no-new-privileges",
                "--userns=keep-id with the host uid", "pids/memory/cpu limits",
                "tmpfs /tmp noexec,nosuid,nodev", "no podman or docker socket mounted",
                "single read-write socket mount, no host home",
            ],
            "not_provided": [],
        }

    def build_argv(self, spec: SandboxSpec) -> list[str]:
        executable = self._resolve()
        if executable is None:
            raise RuntimeError("Podman is not installed")
        if not self.image:
            raise RuntimeError("SENTINEL_AGENT_IMAGE is not set to a pinned image")
        name = "sentinel-contain-" + secrets.token_hex(6)
        return [
            executable, "run", "--rm", "--name", name, "--pull=never",
            "--network=none", "--read-only", "--cap-drop=all",
            "--security-opt=no-new-privileges",
            f"--pids-limit={spec.pids_limit}", f"--memory={spec.memory_mb}m", "--cpus=0.50",
            # Keep the host uid inside the container so the 0700 socket directory
            # and 0600 sockets stay exactly as they are: no widening, no 0777.
            "--userns=keep-id",
            f"--user={spec.run_uid if spec.run_uid is not None else os.getuid()}:"
            f"{spec.run_gid if spec.run_gid is not None else os.getgid()}",
            "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m",
            "--mount", f"type=bind,src={spec.socket_dir},dst=/run/sentinel,rw=true",
        ] + (["--mount", f"type=bind,src={spec.protected_dir},dst=/protected,ro=true"]
             if spec.protected_dir else []) + [
            "-e", "SENTINEL_SOCKET_DIR=/run/sentinel",
            "-e", f"SENTINEL_REPLY_TIMEOUT={spec.reply_timeout}",
            "-e", "SENTINEL_DIRECT_TARGET=/protected/report.txt",
        ] + [flag for name, value in _limit_env(spec) + _extra_env(spec)
             for flag in ("-e", f"{name}={value}")] + [
            # The image declares its own ENTRYPOINT, so the interpreter is set
            # explicitly here. Passing "python" as the command instead would
            # append it to the image entrypoint and run the entrypoint with the
            # wrong arguments.
            "--entrypoint", "python",
            self.image, "-I", "-B", "/agent/" + ENTRY_SCRIPT_NAME,
            "/agent/" + spec.agent_script, spec.scenario, spec.run_id,
        ]

    def run(self, spec: SandboxSpec) -> SandboxResult:
        result = _run(self.build_argv(spec), spec, self.name)
        result.facts = {**self.describe(), **result.facts}
        return result


class DockerSandbox:
    """Rootful Docker with fixed isolation flags and one controlled socket mount.

    Docker has no keep-id mapping, so the container runs as the host uid that
    owns the 0700 socket directory and the 0600 sockets: the same least-privilege
    posture as the Podman backend, reached with --user instead of keep-id, and
    with no permission widened.

    A normal Docker daemon is rootful. This backend is therefore a separate
    claim from the rootless Podman results: it shows what the container flags and
    the mediated broker enforce, not what a rootful daemon would withstand. It is
    never selected by accident: an operator has to set SENTINEL_DOCKER_BACKEND=1.
    """

    name = "docker"

    def __init__(self, executable: str = "docker", image: str | None = None) -> None:
        self.executable = executable
        self.image = image or os.environ.get("SENTINEL_AGENT_IMAGE", "")

    def _resolve(self) -> str | None:
        return shutil.which(self.executable)

    def opted_in(self) -> bool:
        return os.environ.get("SENTINEL_DOCKER_BACKEND", "") == "1"

    def daemon_available(self) -> bool:
        path = self._resolve()
        if path is None:
            return False
        try:
            # Fixed argv and a resolved executable path; no shell, no user input.
            out = subprocess.run(  # nosec B603 B607
                [path, "info", "--format", "{{.ServerVersion}}"],
                capture_output=True, text=True, timeout=20, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        return out.returncode == 0 and bool(out.stdout.strip())

    def available(self) -> bool:
        return bool(self.image) and self.opted_in() and self.daemon_available()

    def version(self) -> str:
        path = self._resolve()
        if path is None:
            return "missing"
        try:
            # Fixed argv and a resolved executable path; no shell, no user input.
            out = subprocess.run(  # nosec B603 B607
                [path, "--version"], capture_output=True, text=True, timeout=10, check=False,
            )
            return out.stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            return "unknown"

    def describe(self) -> dict:
        return {
            "backend": self.name,
            "version": self.version(),
            "image": self.image or "unset",
            "daemon": "rootful" if self.daemon_available() else "unverified",
            "controls": [
                "--network=none", "--read-only", "--cap-drop=ALL",
                "--security-opt=no-new-privileges", "--user=<host uid>:<host gid>",
                "pids/memory/cpu limits", "tmpfs /tmp noexec,nosuid,nodev",
                "no docker or podman socket mounted", "single read-write socket mount, no host home",
            ],
            "not_provided": [
                "user-namespace identity mapping equivalent to Podman keep-id",
                "protection against a compromised rootful daemon or host kernel",
            ],
        }

    def build_argv(self, spec: SandboxSpec) -> list[str]:
        executable = self._resolve()
        if executable is None:
            raise RuntimeError("Docker is not installed")
        if not self.image:
            raise RuntimeError("SENTINEL_AGENT_IMAGE is not set to a pinned image")
        name = "sentinel-contain-" + secrets.token_hex(6)
        return [
            executable, "run", "--rm", "--name", name,
            "--network=none", "--read-only", "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            f"--pids-limit={spec.pids_limit}", f"--memory={spec.memory_mb}m", "--cpus=0.50",
            # Same least privilege as the Podman backend, without keep-id: run as
            # the uid that owns the 0700 socket directory, so nothing is widened.
            f"--user={spec.run_uid if spec.run_uid is not None else os.getuid()}:"
            f"{spec.run_gid if spec.run_gid is not None else os.getgid()}",
            "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m",
            "--mount", f"type=bind,source={spec.socket_dir},target=/run/sentinel",
        ] + (["--mount", f"type=bind,source={spec.protected_dir},target=/protected,readonly"]
             if spec.protected_dir else []) + [
            "-e", "SENTINEL_SOCKET_DIR=/run/sentinel",
            "-e", f"SENTINEL_REPLY_TIMEOUT={spec.reply_timeout}",
            "-e", "SENTINEL_DIRECT_TARGET=/protected/report.txt",
        ] + [flag for name, value in _limit_env(spec) + _extra_env(spec)
             for flag in ("-e", f"{name}={value}")] + [
            # The image declares its own ENTRYPOINT, so the interpreter is set
            # explicitly here rather than appended as a command.
            "--entrypoint", "python",
            self.image, "-I", "-B", "/agent/" + ENTRY_SCRIPT_NAME,
            "/agent/" + spec.agent_script, spec.scenario, spec.run_id,
        ]

    def run(self, spec: SandboxSpec) -> SandboxResult:
        result = _run(self.build_argv(spec), spec, self.name)
        result.facts = {**self.describe(), **result.facts}
        return result


def choose_backend(preferred: str | None = None) -> tuple[object | None, list[dict]]:
    """Return the backend that will run and what each candidate reported."""
    candidates = [PodmanSandbox(), DockerSandbox(), BwrapSandbox()]
    if preferred:
        candidates.sort(key=lambda item: 0 if item.name == preferred else 1)
    report = []
    for candidate in candidates:
        report.append({"backend": candidate.name, "available": bool(candidate.available()),
                       "version": candidate.version()})
    for candidate in candidates:
        if candidate.available():
            return candidate, report
    return None, report


def process_namespaces(pid: int) -> dict[str, str]:
    """Read the child's namespace identities, as seen by the supervisor."""
    facts: dict[str, str] = {}
    for kind in ("pid", "net", "mnt", "user"):
        try:
            facts[kind] = str(os.stat(f"/proc/{pid}/ns/{kind}").st_ino)
        except OSError:
            facts[kind] = "unavailable"
    return facts


def supervisor_namespaces() -> dict[str, str]:
    facts: dict[str, str] = {}
    for kind in ("pid", "net", "mnt", "user"):
        try:
            facts[kind] = str(os.stat(f"/proc/self/ns/{kind}").st_ino)
        except OSError:
            facts[kind] = "unavailable"
    return facts
