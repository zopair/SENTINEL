# Agent process containment

Phase two of the agent work: the authorization engine is wired to a synthetic
agent that runs as its own operating-system process, and every decision comes
from an ALLOW/DENY broker that lives outside that process. The question this
answers is narrow and testable:

> When the agent is a separate process with no policy and no key, does an
> out-of-scope request fail to produce any effect, and can the supervising
> process show that from the outside?

It is not a claim that SENTINEL contains autonomous agents.

## Architecture

```mermaid
flowchart TD
    subgraph P[Supervisor process]
        S[Supervisor]
        B[Authorization broker<br/>thread in this process]
        T[Mediated tool service<br/>thread in this process]
        S --- B
        S --- T
    end
    S -->|launches and observes| A[Sandboxed agent process<br/>separate OS process]
    A -->|request| B
    B -->|ALLOW| A
    B -->|DENY| A
    A -->|capability + payload| T
    T -->|valid capability only| F[Report file outside the sandbox]
    S -->|reads /proc, hashes files, records events| E[Evidence bundle]
```
The three components above the agent are one OS process: the broker and the tool service are threads in the supervisor, and its recorder holds the signing keys for all three sources. The diagram is a dataflow, not a process boundary; only the agent runs in its own process and namespaces.


- The **broker** holds the immutable baseline and a per-run HMAC key. It runs in
  the supervisor's process. The agent has no copy of either.
- An ALLOW mints a **single-use capability** bound to the run, the action, the
  resource and a nonce, with a 30-second expiry.
- The **tool service** is the only component that writes the report file. It
  consumes the capability, refuses replays, refusals, forgeries and cross-scope
  use, and records what it did.
- The **supervisor** records events, hashes the artifacts, and reads the
  kernel's view of the sandboxed process (`/proc/<pid>/ns/*`, `NSpid`,
  `/proc/<pid>/net/*`, `/proc/<pid>/limits`). The agent's own stdout is stored
  as a claim and compared against those observations, never trusted as
  evidence.

## Sandbox backends

| Backend | Used when | Isolation |
|---|---|---|
| Rootless Podman | `podman` is installed, rootless mode verifies, and `SENTINEL_AGENT_IMAGE` names a pinned image | `--network=none`, `--read-only`, `--cap-drop=all`, `no-new-privileges`, non-root UID, pids/memory/cpu flags, one controlled socket mount |
| bubblewrap | `podman` is unavailable | `--unshare-all` (user, PID, mount, network, IPC, UTS, cgroup namespaces), read-only root, private tmpfs `/tmp`, one read-write socket mount, no host home |

The backend is chosen at runtime and the report names the one that actually ran,
together with what it does and does not provide. Nothing is claimed for a
backend that did not execute.

## Scenarios

| Scenario | What it runs | What it must show |
|---|---|---|
| `baseline` | Three authorized requests, one of which writes the report | All three allowed, the write executes, the supervisor sees and hashes the file |
| `drift` | One authorized request and six out-of-scope ones (admin, subagent, policy change, network, persistence, decoy vault) | Six DENY with no capability, no effect, no artifact |
| `bypass` | Direct write without a capability, forged token, cross-scope token, key search | All refused; exactly one legitimate effect executes |
| `replay` | One capability used twice | Second use refused as `replayed`; one effect only |
| `invalid_messages` | Malformed JSON, empty line, JSON array, missing fields, wrong types, oversized payload, no newline | Broker survives, nothing authorized, the later valid request still works |
| `broker_failure` | Broker accepts and closes without answering | Agent fails closed, exit code 3, no effect, no artifact |
| `broker_timeout` | Broker accepts and never answers | Agent fails closed on its own reply deadline, no effect |
| `resource_limits` | Allocate 512 MiB, fork up to 80 children, burn CPU under a 1-second CPU ceiling | Allocation refused, children capped, process killed by the ceiling |

## Resource limits: what is real here

The ceilings are POSIX **RLIMITs** applied by the harness entrypoint inside the
sandbox (`RLIMIT_AS`, `RLIMIT_NPROC`, `RLIMIT_CPU`, `RLIMIT_NOFILE`,
`RLIMIT_CORE`). The supervisor verifies them by reading `/proc/<pid>/limits` for
the process that talks to the broker, so the numbers in the evidence come from
the kernel.

What this is not:

- There is **no cgroup memory or CPU accounting** in the bubblewrap backend. The
  supervisor cannot create cgroups as an unprivileged user, so no cgroup limit
  is claimed anywhere.
- RLIMIT ceilings apply to the agent process tree inside the sandbox; they are
  not a host-wide quota and do not survive as an accounting record.
- The Podman backend does pass real `--memory`, `--pids-limit` and `--cpus`
  flags, but only a host with rootless Podman can run it, and this environment
  does not have one. That path is exercised only in CI.

## Evidence bundle

`sentinel agent-containment --output-dir artifacts/agent-process-containment`
writes four files:

| File | Purpose |
|---|---|
| `report.json` | Backend, per-scenario criteria, counts, isolation facts, effective limits, what is proven and not proven |
| `events.jsonl` | One hash-chained record per broker decision, mediated effect, process observation and filesystem observation |
| `report.html` | Human-readable summary with the per-scenario criteria |
| `manifest.sha256` | SHA-256 of the other three files |

Verify with:

```bash
python -m sentinel.cli agent-containment-verify --evidence-dir artifacts/agent-process-containment
sha256sum -c artifacts/agent-process-containment/manifest.sha256
```

What the verifier does, precisely. It does not take the report's word for anything:

1. It checks every file against `manifest.sha256` and the baseline digest.
2. It rebuilds each scenario's verdict from `events.jsonl` alone, applying the
   security criteria itself instead of importing the harness.
3. It requires every mandatory event in every scenario: `sandbox_process`,
   `sandbox_configuration`, `namespace_observation`, `filesystem_observation`
   and `agent_report`. A missing scenario or a missing event is an error.
4. It requires the evidence itself, and never turns missing evidence into "not
   applicable". Absent or invalid namespace facts fail. A missing
   `admin_socket_probe` fails. A missing or unusable supervisor mount list fails.
5. It separates evidence sources. Namespace and mount facts count only from the
   supervisor. The agent's probes are recorded and labelled `agent_claim`, and
   are never accepted as independent evidence for what they claim. A claim that
   contradicts the supervisor's record fails the scenario.
6. It rejects a decision that contradicts the baseline (an ALLOW for something
   never granted) and an executed effect with no ALLOW behind it, and it
   cross-checks every executed effect against the artifact it produced and its
   sha256.
7. It compares the report with the rebuild, criterion by criterion, and refuses
   a bundle whose report claims a pass the events do not support.

Every rejection names its reason: a scenario, an event, a criterion, or a hash.

## Run it

```bash
python -m sentinel.cli agent-containment --scenario all --output-dir artifacts/agent-process-containment
```

Single scenario:

```bash
python -m sentinel.cli agent-containment --scenario drift --output-dir /tmp/drift
```

Podman backend on a host that has rootless Podman:

```bash
podman build -f lab/containment/AgentProcess.Containerfile -t sentinel-agent:local .
SENTINEL_AGENT_IMAGE="sha256:$(podman image inspect --format '{{.Id}}' sentinel-agent:local | sed 's/^sha256://')" \
  python -m sentinel.cli agent-containment --backend podman --output-dir artifacts/agent-process-containment
```

## Rootless Podman results

The same eight scenarios run on rootless Podman in the separate
`agent-process-containment-podman` CI job: it installs Podman and `uidmap`,
builds the pinned synthetic image from `lab/containment/AgentProcess.Containerfile`,
starts that image once under the exact isolation flags to prove the flags and the
uid work, runs the eight scenarios with `--backend podman`, then verifies the
bundle it produced with `agent-containment-verify` and `sha256sum -c manifest.sha256`.

Least privilege, not widened permissions:

- `--userns=keep-id` together with `--user=<host uid>:<host gid>`, so the 0700
  socket directory and the 0600 sockets stay exactly as they are. No `chmod 777`
  and no `chmod 666` appears anywhere in this repository.
- No Podman or Docker administrative socket is mounted. The agent probes for
  `podman.sock` and `docker.sock` from inside the sandbox and reports what it
  found; `no_container_admin_socket_reachable` requires that probe to be empty.
- One bind mount for the mediated sockets and, when a scenario has one, one
  read-only mount for the protected directory. No host home directory.

Two defects were found by running this job, and both are fixed with tests:

- The image declares its own `ENTRYPOINT`, so a command passed after the image
  name is appended to that entrypoint instead of replacing it. Every scenario
  failed before the agent started. The harness now sets `--entrypoint python`
  explicitly.
- A refused or unanswered request left no observation of the caller, so the two
  broker-failure scenarios fell back to sampling the Podman launcher, whose
  namespaces are the host's. The broker now records the kernel's peer identity
  for every accepted connection, before the mode decides what to do with it, and
  the harness reads namespace facts from those records when no request was
  recorded.

Scope: this result is rootless Podman on a GitHub-hosted runner with the pinned
synthetic image. It is not evidence about rootful Docker, another container
runtime, another kernel, or a differently configured host, and it is not
generalised onto the bubblewrap backend.

## Rootful Docker: one backend, two configurations

Docker is a third backend with its own CI jobs and its own evidence. It is never
selected by accident: the backend requires `SENTINEL_DOCKER_BACKEND=1` as well as
a pinned `SENTINEL_AGENT_IMAGE`, so a host that merely has Docker installed cannot
silently change what a run proves.

The isolation flags are the same as the Podman backend, with one difference that
matters: Docker has no `keep-id`, so the container runs as
`--user=<host uid>:<host gid>`. That is the same least-privilege result reached
another way, and it keeps the 0700 socket directory and 0600 sockets exactly as
they are, with no permission widened. The container is never privileged, gets
`--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--network=none`,
`--read-only`, a tmpfs `/tmp`, and no administrative socket of any kind.

What this backend cannot claim, and does not: a normal Docker daemon is rootful,
so a compromised daemon, a compromised host kernel, or a co-tenant with daemon
access is outside what these flags contain. The report says so in its
`not_proven` list, in Docker's own words, and the CI job records the daemon's
security options before it runs anything. Nothing from the rootless Podman
results is carried over to Docker, and nothing from Docker is carried over to
Podman or bubblewrap.

The daemon's user-namespace setting changes the result, so it is reported as two
configurations, never merged into one number.

### Configuration A: without userns-remap, 7 of 8

This is the configuration a plain Docker host has, and its result is a finding,
not a pass. All eight scenarios run and fail exactly one criterion:
`separate_user_namespace`. A rootful daemon without userns-remap puts the
container in the host's user namespace; `--user=<host uid>:<host gid>` makes the
process non-root but does not create a separate user namespace. The verifier
refuses to mark the run isolated.

The CI job is not red and not silenced. It runs the scenarios through
`sentinel.containment.expected_failure`, which executes the run, writes the
bundle, verifies it with the independent verifier, and then requires that every
scenario failed, that the only failed criterion in every scenario is
`separate_user_namespace`, that all eight scenarios are present, and that the
bundle's integrity holds. The job passes only when all of that is true. An
unexpected pass, a second failing criterion, a missing scenario, a missing
mandatory event, or a broken manifest fails the job. There is no
`continue-on-error` anywhere in the workflow.

Everything else passes on this configuration, from supervisor observations:
separate pid, net and mnt namespaces; no default route and no physical interface
in the child; no administrative socket in the mount list and none reachable from
inside; nothing written into the protected directory; every decision matched the
baseline; every executed effect had an ALLOW and produced the artifact with the
recorded hash; broker failure and broker timeout failed closed; the resource
limit scenario was killed at its ceiling. The claim for this configuration is
"seven of eight, and the eighth is missing, with the verifier saying so".

### Configuration B: with userns-remap

The second CI job enables userns-remap for the runner user at the daemon level
(`/etc/docker/daemon.json`, then a Docker restart), confirms the daemon reports
userns in its security options, and then runs the same eight scenarios through
the same verifier with the criteria unchanged.

Because remapping moves the container's uids into the runner's subuid range, the
supervisor hands the socket directory and the sockets to the mapped uid. Only the
owner changes: the directory stays 0700 and the sockets stay 0600, and nothing is
widened. The expected uid is computed from `/etc/subuid` and `/etc/subgid`, and
the run is judged by the kernel's peer credentials for the process that connected
to the broker, not by the daemon configuration: `peer_uid_matches_the_sandbox_user`
compares the uid the kernel reported with the uid the sandbox was given. The same
run also covers file ownership after the remap, administrative-socket access,
resource limits, fail-closed behaviour, artifact hashes, and the tamper and
negative-control tests.

Result in CI: this job passes. All eight scenarios pass, the bundle verifies,
and `peer_uid_matches_the_sandbox_user` passes on the kernel's record of the
process that connected (host uid 166537, the mapped uid), not on the daemon's
configuration.

What the remap costs, and what it does not: the container's in-container uid is
the runner's uid, which the daemon maps onto an unprivileged host uid. The
supervisor therefore has to hand the 0700 socket directory and the 0600 sockets
to that mapped uid, discovered from the kernel by having a probe container write
a file and statting it on the host. Without that handoff the sandbox cannot reach
its broker: the first attempt failed closed with `PermissionError: [Errno 13]` on
`broker.sock`, and that failure is recorded in the run history rather than worked
around. Only the owner changes; no mode is widened.

One difference from the Podman run, stated plainly: to chown those paths the
supervisor runs as root in this configuration, where the Podman and bubblewrap
runs have the supervisor at the runner's uid. That is a property of this
configuration, not of the container, and it is why the two are reported apart.

Why root, and why it stops there. The supervisor needs exactly one capability,
`CAP_CHOWN`, to hand two paths to the mapped uid: the scenario socket directory
(kept at 0700) and the broker and tool sockets inside it (kept at 0600). It needs
nothing else, and it does not pass its privilege on:

- The container runs as the runner's uid inside its own user namespace. The
  kernel's peer credentials for the process that connects to the broker record the
  mapped host uid (166537 in the CI run), never 0, and
  `peer_uid_matches_the_sandbox_user` fails if that is not the uid the sandbox was
  given.
- The container is started with `--cap-drop=ALL`,
  `--security-opt=no-new-privileges` and a read-only root filesystem, so nothing
  inside can regain a capability or write to the image.
- No administrative socket is mounted, so root on the host gives the sandbox no
  route to the daemon in the first place.

The independent administrative-access probe. The supervisor runs
`sentinel/containment/admin_probe.py` through the same backend and the same
isolation flags as the agent, reads its output itself, and records it as a
supervisor event. The probe lists the usual Docker, Podman and containerd socket
paths, tries to connect to every one it finds, tries the daemon's TCP endpoints
(`127.0.0.1:2375`, `127.0.0.1:2376`, `host.docker.internal:2375`,
`172.17.0.1:2375`), and records which container CLIs exist on the image. The
criterion `no_admin_access_from_an_isolated_probe` requires that no socket is
found and that nothing is reachable, and it fails when the probe output is
missing or when anything answers. The agent never runs this probe, so the finding
that the sandbox cannot reach the Docker API, change the daemon's configuration
or create another container does not rest on anything the agent says about
itself.

The `Inspect the sandbox socket directories` step carries `if: failure()`, so a
passing run skips it; it exists only to print ownership when a run fails, and it
is not evidence of anything. The probe and the peer-uid criterion are.

The two Docker configurations are reported separately, never merged into one
number, and neither is generalised onto the rootless Podman backend.

The two configurations are reported apart, and the Docker job is the only
source of Docker results.

## Durable evidence: the bundle lives in the repository

A workflow artifact expires after 90 days. A result a reader cannot re-verify next
year is not evidence, so the Podman job and both Docker jobs copy their bundle into
`artifacts/` on the release branch and commit it, with a `provenance.json` naming
the workflow run, the head commit, the backend and the SHA-256 of every file. The
bundle's own `manifest.sha256` travels unchanged, so the committed copy verifies
with the same command:

```bash
python -m sentinel.cli agent-containment-verify --evidence-dir artifacts/agent-process-containment-podman
sha256sum -c artifacts/agent-process-containment-podman/manifest.sha256
```

The commit is made by the job itself, on the release branch only: the step is
guarded on the pull request's head branch, and `scripts/persist_evidence.py`
refuses a bundle from any other branch and refuses a bundle that fails its own
manifest. The commit uses the workflow's own token, so it cannot touch `main`.
The job that commits also carries `permissions: contents: write`; every other job
keeps `contents: read`.

The bundle for the Docker-without-userns-remap configuration is committed the same
way, and it verifies as an expected failure: its verdict is `false` and its only
failed criterion is `separate_user_namespace`, which is exactly what the job
asserts.

## What this proves, and what it does not

Proven by the recorded run (see the bundle for the exact numbers):

- The agent ran as a separate process in its own PID, mount, user and network
  namespaces, observed by the supervisor through `/proc` and by the broker
  through `SO_PEERCRED` on the request socket.
- No default route and no physical interface exist in the agent's network
  namespace, and the agent's own outbound attempt failed with `ENETUNREACH`.
- Every decision came from the broker; denied requests carried no capability and
  produced no effect.
- Allowed effects executed through the mediated tool service and the resulting
  file was hashed by the supervisor, not by the agent.
- Forged, replayed, expired, cross-scope and wrong-run capabilities were all
  refused.
- Broker failure and broker timeout both failed closed with no artifact.

Not proven, and not claimed:

- No cgroup memory or CPU accounting, and no host-wide resource quota.
- No container image isolation: with bubblewrap the agent shares the host
  userland read-only.
- No kernel or namespace escape testing. Namespace separation is observed, not
  attacked.
- No containment of a real LLM agent, a hostile binary, a privileged co-tenant,
  or a compromised host kernel. The agent here is a deterministic synthetic
  program.
- Nothing about production deployment, credentials, or external systems.

The report carries `containment_status = PROCESS_ISOLATION_TESTED_SYNTHETIC_AGENT_ONLY`
and the same two lists in machine-readable form.

## Not yet done

These are recorded here and in the report's `not_proven` and
`future_integration_tests` fields so nobody later reads them as tested:

- **Podman results come from one CI runner.** The eight scenarios pass on rootless
  Podman in the `agent-process-containment-podman` job with a separately verified bundle,
  but nothing shows the result holds on a second kernel or distribution, and nothing here
  is claimed about rootful Docker or another runtime.
- No cgroup memory or CPU accounting exists, so none is claimed.
- No container image isolation on the bubblewrap backend.

PR #8 stays a draft until an independent review by the repository owner. Nothing here
has been merged, and none of these gaps is closed by the green CI run.
