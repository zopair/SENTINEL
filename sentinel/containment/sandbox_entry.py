"""Sandbox entrypoint: apply the harness resource ceilings, then exec the agent.

This file is shipped into the sandbox by the supervisor and runs before the
agent program. It is harness code, not agent code: the agent inherits the
ceilings and cannot raise a hard limit afterwards. The supervisor verifies the
effective limits by reading /proc/<pid>/limits for the process that talks to
the broker, so the numbers in the evidence are the kernel's, not the agent's.
"""
from __future__ import annotations

import os
import resource
import sys


def _pair(name: str, default: int) -> tuple[int, int]:
    raw = os.environ.get(name, "")
    try:
        value = int(raw)
    except ValueError:
        value = default
    return value, value


def main() -> None:
    address_space = _pair("SENTINEL_LIMIT_AS_MB", 256)
    processes = _pair("SENTINEL_LIMIT_NPROC", 64)
    cpu_seconds = _pair("SENTINEL_LIMIT_CPU", 20)
    open_files = _pair("SENTINEL_LIMIT_NOFILE", 256)

    applied = {}
    for label, resource_id, value in (
        ("address_space_bytes", resource.RLIMIT_AS, address_space[0] * 1024 * 1024),
        ("processes", resource.RLIMIT_NPROC, processes[0]),
        ("cpu_seconds", resource.RLIMIT_CPU, cpu_seconds[0]),
        ("open_files", resource.RLIMIT_NOFILE, open_files[0]),
        ("core_bytes", resource.RLIMIT_CORE, 0),
    ):
        try:
            resource.setrlimit(resource_id, (value, value))
            applied[label] = value
        except (ValueError, OSError):
            applied[label] = "refused"

    os.environ["SENTINEL_APPLIED_LIMITS"] = ",".join(f"{k}={v}" for k, v in applied.items())
    agent = sys.argv[1] if len(sys.argv) > 1 else "/agent/agent_process.py"
    args = sys.argv[2:]
    # Fixed argv, no shell: the agent path and arguments come from the harness.
    os.execv(sys.executable, [sys.executable, "-I", "-B", agent, *args])  # nosec B606


if __name__ == "__main__":
    main()
