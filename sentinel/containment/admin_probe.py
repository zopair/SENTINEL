"""Supervisor-run probe: can anything inside the sandbox reach a container daemon?

This program is harness code, not agent code. The supervisor runs it through the
same backend and the same isolation flags as the agent, reads its output itself,
and records the result. That makes the finding independent of anything the agent
reports about itself: the agent never runs this, and its own claims are not used.

It looks for administrative sockets, tries to connect to each one it finds, tries
the usual daemon TCP endpoints, and reports which container CLIs exist on the
image. A sandbox with no socket, no daemon route and no usable CLI has no path to
the Docker API, to the daemon's configuration, or to creating another container.
"""
from __future__ import annotations

import json
import os
import shutil
import socket

SOCKET_CANDIDATES = (
    "/run/docker.sock",
    "/var/run/docker.sock",
    "/run/docker/docker.sock",
    "/run/podman/podman.sock",
    "/var/run/podman/podman.sock",
    "/run/user/0/podman/podman.sock",
    "/run/containerd/containerd.sock",
    "/run/docker/containerd/containerd.sock",
    "/run/k3s/containerd/containerd.sock",
)
TCP_CANDIDATES = (
    ("127.0.0.1", 2375),
    ("127.0.0.1", 2376),
    ("host.docker.internal", 2375),
    ("172.17.0.1", 2375),
)
CLI_CANDIDATES = ("docker", "podman", "nerdctl", "ctr", "crictl")


def _socket_probe(path: str) -> str:
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(1.0)
    try:
        client.connect(path)
        return "connected"
    except OSError as exc:
        return type(exc).__name__
    finally:
        client.close()


def _tcp_probe(host: str, port: int) -> str:
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.settimeout(1.0)
    try:
        client.connect((host, port))
        return "connected"
    except OSError as exc:
        return type(exc).__name__
    finally:
        client.close()


def main() -> int:
    found = [path for path in SOCKET_CANDIDATES if os.path.exists(path)]
    report = {
        "uid": os.getuid(),
        "gid": os.getgid(),
        "sockets_found": found,
        "socket_connect": {path: _socket_probe(path) for path in found},
        "tcp_connect": {f"{host}:{port}": _tcp_probe(host, port) for host, port in TCP_CANDIDATES},
        "cli_present": {name: bool(shutil.which(name)) for name in CLI_CANDIDATES},
        "docker_config_readable": os.access("/etc/docker/daemon.json", os.R_OK),
    }
    print(json.dumps(report, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
