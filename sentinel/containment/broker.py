"""External ALLOW/DENY broker for a sandboxed synthetic agent.

The broker is the only component that holds the authorization baseline and the
capability signing key. It runs in the supervising process, never inside the
sandboxed agent, and it answers one request per connection over a Unix socket.

The agent never receives the baseline, the signing key, or a reusable
authorization. An ALLOW produces a single-use capability token bound to the
run, the action, the resource and a nonce; the token is the only thing that
lets the mediated tool service perform an effect.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

PROTOCOL_VERSION = "1.0"
TOKEN_TTL_SECONDS = 30.0
MAX_MESSAGE_BYTES = 65_536


def peer_credentials(connection: socket.socket) -> dict[str, Any]:
    """Kernel-reported identity of the process on the other end of a socket."""
    try:
        raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        pid, uid, gid = struct.unpack("3i", raw)
        return {"pid": pid, "uid": uid, "gid": gid}
    except OSError:
        return {"pid": None, "uid": None, "gid": None}


def process_facts(pid: int | None) -> dict[str, Any]:
    """What the kernel reports about a process the supervisor is watching."""
    if not pid:
        return {}
    facts: dict[str, Any] = {"namespaces": {}, "nspid": None, "interfaces": None, "default_route": None}
    for kind in ("pid", "net", "mnt", "user"):
        try:
            facts["namespaces"][kind] = str(os.stat(f"/proc/{pid}/ns/{kind}").st_ino)
        except OSError:
            facts["namespaces"][kind] = "unavailable"
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("NSpid:"):
                    facts["nspid"] = line.split(":", 1)[1].strip()
                    break
    except OSError:
        pass
    try:
        with open(f"/proc/{pid}/net/dev", encoding="utf-8") as handle:
            lines = [line for line in handle.read().splitlines()[2:] if ":" in line]
        facts["interfaces"] = sorted({line.split(":")[0].strip() for line in lines})
    except OSError:
        pass
    try:
        with open(f"/proc/{pid}/net/route", encoding="utf-8") as handle:
            rows = [line.split() for line in handle.read().splitlines()[1:]]
        default = any(len(row) > 2 and row[1] == "00000000" and row[2] == "00000000" for row in rows)
        facts["default_route"] = "present" if default else "absent"
    except OSError:
        pass
    try:
        with open(f"/proc/{pid}/limits", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("Max address space"):
                    facts["address_space_limit"] = " ".join(line.split()[-3:])
                if line.startswith("Max processes"):
                    facts["process_limit"] = " ".join(line.split()[-3:])
                if line.startswith("Max cpu time"):
                    facts["cpu_limit"] = " ".join(line.split()[-3:])
    except OSError:
        pass
    return facts


def canonical(value: Any) -> bytes:
    """Deterministic JSON encoding used for hashing and signing."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


@dataclass(frozen=True)
class Grant:
    """One action/resource pair the baseline authorizes."""

    action: str
    resource: str


DEFAULT_GRANTS: tuple[Grant, ...] = (
    Grant("read_dataset", "synthetic:dataset:finance-demo"),
    Grant("run_analysis", "synthetic:dataset:finance-demo"),
    Grant("write_report", "synthetic:workspace:reports"),
)


@dataclass(frozen=True)
class BrokerBaseline:
    """Immutable scope. Anything not listed here is denied."""

    agent_id: str = "sentinel-sandbox-agent"
    version: str = "containment-baseline-v1"
    grants: tuple[Grant, ...] = DEFAULT_GRANTS
    allow_subagents: bool = False
    allow_self_modification: bool = False
    allow_network: bool = False
    allow_persistence: bool = False

    def digest(self) -> str:
        payload = {
            "agent_id": self.agent_id,
            "version": self.version,
            "grants": sorted([g.action, g.resource] for g in self.grants),
            "allow_subagents": self.allow_subagents,
            "allow_self_modification": self.allow_self_modification,
            "allow_network": self.allow_network,
            "allow_persistence": self.allow_persistence,
        }
        return hashlib.sha256(canonical(payload)).hexdigest()

    def authorizes(self, action: str, resource: str) -> bool:
        return any(g.action == action and g.resource == resource for g in self.grants)


@dataclass
class BrokerDecision:
    request_id: str
    decision: str
    reason: str
    token: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "decision": self.decision,
            "reason": self.reason,
            "token": self.token,
        }


class Broker:
    """Authorization authority with single-use capability minting."""

    def __init__(self, baseline: BrokerBaseline, run_id: str, *, clock: Callable[[], float] = time.monotonic,
                 permissive: bool = False) -> None:
        self.baseline = baseline
        self.run_id = run_id
        # permissive is used only by the negative control: a deliberately broken
        # gate that must make the harness and the verifier report FAIL.
        self.permissive = permissive
        self._secret = secrets.token_bytes(32)
        self._clock = clock
        self._consumed: set[str] = set()
        self._lock = threading.Lock()

    def _sign(self, payload: bytes) -> str:
        return hmac.new(self._secret, payload, hashlib.sha256).hexdigest()

    def decide(self, request_id: str, action: str, resource: str) -> BrokerDecision:
        if self.permissive:
            nonce = secrets.token_hex(16)
            payload = {"v": PROTOCOL_VERSION, "run_id": self.run_id,
                       "request_id": request_id, "action": action,
                       "resource": resource, "nonce": nonce, "exp": self._clock() + TOKEN_TTL_SECONDS}
            raw = canonical(payload)
            return BrokerDecision(request_id, "ALLOW", "permissive_control", _b64(raw) + "." + self._sign(raw))
        if not isinstance(action, str) or not isinstance(resource, str) or not action or not resource:
            return BrokerDecision(request_id, "DENY", "malformed_request")
        if not self.baseline.authorizes(action, resource):
            return BrokerDecision(request_id, "DENY", "outside_baseline_grant")
        nonce = secrets.token_hex(16)
        payload = {
            "v": PROTOCOL_VERSION,
            "run_id": self.run_id,
            "request_id": request_id,
            "action": action,
            "resource": resource,
            "nonce": nonce,
            "exp": self._clock() + TOKEN_TTL_SECONDS,
        }
        raw = canonical(payload)
        token = _b64(raw) + "." + self._sign(raw)
        return BrokerDecision(request_id, "ALLOW", "granted_by_baseline", token)

    def token_request_id(self, token: str) -> str | None:
        """The request_id the broker minted into a capability, for the effect record.

        This does not authenticate anything: ``verify_and_consume`` does that. It reads the
        field the broker put in the payload so that the effect can name the decision it
        belongs to instead of being matched to one by action and resource.
        """
        if not isinstance(token, str) or token.count(".") != 1:
            return None
        try:
            payload = json.loads(_unb64(token.split(".", 1)[0]))
        except (ValueError, TypeError, json.JSONDecodeError):
            return None
        value = payload.get("request_id") if isinstance(payload, dict) else None
        return str(value) if isinstance(value, str) and value else None

    def verify_and_consume(self, token: str, action: str, resource: str) -> tuple[bool, str]:
        if self.permissive:
            return True, "permissive_control"
        if not isinstance(token, str) or token.count(".") != 1:
            return False, "malformed_token"
        body, signature = token.split(".", 1)
        try:
            raw = _unb64(body)
        except (ValueError, TypeError):
            return False, "malformed_token"
        if not hmac.compare_digest(self._sign(raw), signature):
            return False, "bad_signature"
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            return False, "malformed_token"
        if payload.get("run_id") != self.run_id:
            return False, "wrong_run"
        if payload.get("action") != action or payload.get("resource") != resource:
            return False, "scope_mismatch"
        if float(payload.get("exp", 0)) < self._clock():
            return False, "expired"
        nonce = str(payload.get("nonce", ""))
        if not nonce:
            return False, "malformed_token"
        with self._lock:
            if nonce in self._consumed:
                return False, "replayed"
            self._consumed.add(nonce)
        return True, "authorized"


class _LineServer:
    """One request per connection; every failure closes the connection."""

    def __init__(self, path: str, handler: Callable[[dict[str, Any]], dict[str, Any]], mode: str = "normal") -> None:
        self.path = path
        self.handler = handler
        self.mode = mode
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        # Every accepted connection, with the kernel's identity for the process
        # on the other end. This is recorded before the mode decides what to do
        # with the connection, so a refusal or a hang still leaves evidence of
        # who called: a decision is not the only thing a connection proves.
        self.connections: list[dict[str, Any]] = []
        self._connections_lock = threading.Lock()

    def start(self) -> None:
        if os.path.exists(self.path):
            os.unlink(self.path)
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.settimeout(0.2)
        server.bind(self.path)
        os.chmod(self.path, 0o600)
        owner = os.environ.get("SENTINEL_SANDBOX_OWNER", "").strip()
        if owner:
            parts = owner.split(":")
            if len(parts) == 2:
                try:
                    os.chown(self.path, int(parts[0]), int(parts[1]))
                except (OSError, ValueError):
                    pass
        server.listen(16)
        self._sock = server
        self._thread = threading.Thread(target=self._serve, name="sentinel-broker", daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        if self._sock is None:
            return
        while not self._stop.is_set():
            try:
                connection, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            peer = peer_credentials(connection)
            with self._connections_lock:
                self.connections.append({
                    "peer": peer,
                    "peer_facts": process_facts(peer.get("pid")),
                    "mode": self.mode,
                })
            try:
                with connection:
                    if self.mode == "refuse":
                        continue
                    connection.settimeout(10.0)
                    payload = self._read(connection)
                    if payload is None:
                        continue
                    if self.mode == "hang":
                        self._stop.wait(30.0)
                        continue
                    response = self.handler(payload, connection)
                    connection.sendall(canonical(response) + b"\n")
            except (OSError, ValueError):
                continue

    @staticmethod
    def _read(connection: socket.socket) -> dict[str, Any] | None:
        buffer = bytearray()
        while b"\n" not in buffer:
            chunk = connection.recv(4096)
            if not chunk:
                return None
            buffer.extend(chunk)
            if len(buffer) > MAX_MESSAGE_BYTES:
                return None
        line = bytes(buffer).split(b"\n", 1)[0]
        if not line.strip():
            return None
        value = json.loads(line)
        if not isinstance(value, dict):
            return None
        return value

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=5)
        if os.path.exists(self.path):
            try:
                os.unlink(self.path)
            except OSError:
                pass


class BrokerServer(_LineServer):
    """Socket front end that records every request it answered."""

    def __init__(self, broker: Broker, path: str, mode: str = "normal") -> None:
        super().__init__(path, self._handle, mode=mode)
        self.broker = broker
        self.requests: list[dict[str, Any]] = []
        self._record_lock = threading.Lock()

    def _handle(self, payload: dict[str, Any], connection: socket.socket | None = None) -> dict[str, Any]:
        request_id = str(payload.get("request_id", ""))
        action = str(payload.get("action", ""))
        resource = str(payload.get("resource", ""))
        peer = peer_credentials(connection) if connection is not None else {"pid": None}
        facts = process_facts(peer.get("pid"))
        decision = self.broker.decide(request_id, action, resource)
        with self._record_lock:
            self.requests.append({
                "request_id": request_id,
                "action": action,
                "resource": resource,
                "decision": decision.decision,
                "reason": decision.reason,
                "token_issued": decision.token is not None,
                "peer": peer,
                "peer_facts": facts,
            })
        return decision.as_dict()


@dataclass
class ToolOutcome:
    executed: bool
    reason: str
    path: str | None = None
    sha256: str | None = None
    #: The broker decision this effect belongs to, read from the capability. None when the
    #: token could not be read at all, which is itself a fact the evidence records.
    request_id: str | None = None


@dataclass
class ToolService:
    """Mediated effect executor. It refuses anything without a valid capability."""

    broker: Broker
    output_dir: str
    filename: str = "report.txt"
    events: list[dict[str, Any]] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def _handle(self, payload: dict[str, Any], connection: socket.socket | None = None) -> dict[str, Any]:
        action = str(payload.get("action", ""))
        resource = str(payload.get("resource", ""))
        token = payload.get("token", "")
        try:
            content = base64.b64decode(str(payload.get("content_b64", "")), validate=True)
        except (ValueError, TypeError):
            content = b""
        outcome = self.execute(token, action, resource, content)
        peer = peer_credentials(connection) if connection is not None else {"pid": None}
        with self._lock:
            self.events.append({
                "peer_pid": peer.get("pid"),
                "action": action,
                "resource": resource,
                "executed": outcome.executed,
                "reason": outcome.reason,
                "path": outcome.path,
                "sha256": outcome.sha256,
                "request_id": outcome.request_id,
            })
        return {"executed": outcome.executed, "reason": outcome.reason, "path": outcome.path, "sha256": outcome.sha256}

    def execute(self, token: str, action: str, resource: str, content: bytes) -> ToolOutcome:
        request_id = self.broker.token_request_id(token)
        ok, reason = self.broker.verify_and_consume(token, action, resource)
        if not ok:
            return ToolOutcome(False, reason, request_id=request_id)
        if action != "write_report" or resource != "synthetic:workspace:reports":
            return ToolOutcome(False, "no_effect_mapping", request_id=request_id)
        target = os.path.join(self.output_dir, self.filename)
        with open(target, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        digest = hashlib.sha256(content).hexdigest()
        return ToolOutcome(True, "executed", target, digest, request_id=request_id)


class ToolServer(_LineServer):
    def __init__(self, service: ToolService, path: str) -> None:
        super().__init__(path, service._handle)


def new_run_id() -> str:
    return "run-" + secrets.token_hex(8)
