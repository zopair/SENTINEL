"""A recorder in its own OS process, and the limits of that on one free machine.

B-05 left one question open: can the recording be done by a process the supervisor does not
control? This module is the smallest proof of concept that answers it on a single free machine,
and it is written to fail loudly rather than to look independent.

What it does:

* the recorder is a separate OS process, started with a socket path and a log path;
* it generates its own Ed25519 key **inside that process** and never writes the private half
  anywhere: only the public key is published, for a verifier;
* the supervisor sends it events over a Unix socket, one JSON line each, and the recorder signs
  what it received and appends it to its own log;
* `verify_recorder_log()` checks the log's signatures, its chain, and its correspondence with a
  bundle.

What it does not do, and cannot do here:

* the supervisor starts the recorder, so it can stop it. A stopped recorder leaves a prefix;
* the supervisor runs as the same user, so it can read the recorder's memory and its files. A key
  that is never written to disk is still reachable through `/proc` by the same user;
* there is no attestation: nothing outside this machine says which code the recorder ran;
* the recorder signs what it is given. It cannot tell a faithful event from an invented one.

So this is a design that makes the recording a separate act with a separate key, and an honest
demonstration that separation of *control* is not achieved. The report says which of the four
properties this touches, and it touches none of them.
"""
from __future__ import annotations

import hashlib
import json
import multiprocessing
import os
import pathlib
import socket
import stat
import struct
import time

from verifier_v2 import ed25519
from verifier_v2.canonical import encode

LOG_FILE = "recorder.jsonl"

#: The largest line the recorder will accept. One event's digest line is a few hundred bytes; a
#: cap keeps a single peer from making the recorder buffer without limit.
MAX_LINE_BYTES = 64 * 1024
START_FILE = "recorder_start.json"

#: Set in the parent before the recorder starts. With ``fork`` the child inherits it; with
#: ``spawn`` it does not. The recorder writes what it sees to START_FILE, so the difference is
#: measured rather than assumed.
INHERITANCE_PROBE = "not-set"
PUBLIC_KEY_FILE = "recorder_public.hex"
GENESIS = "0" * 64


def _digest(entry: dict) -> str:
    return hashlib.sha256(encode(entry)).hexdigest()


def _serve(socket_path: str, directory: str) -> None:
    """The recorder itself. Runs in its own process, from here to the end of the run."""
    directory = pathlib.Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    # The private key exists only in this process's memory. That is the whole of the claim,
    # and the report says what it is worth on a machine where the supervisor runs as this user.
    secret = os.urandom(32)
    public = ed25519.public_key(secret)
    key_file = directory / PUBLIC_KEY_FILE
    key_file.write_text(public.hex())
    os.chmod(key_file, stat.S_IRUSR | stat.S_IWUSR)
    # What this process inherited from the one that started it. Written before anything else, so
    # a reader can see whether the parent's memory came with it.
    (directory / START_FILE).write_text(json.dumps({
        "pid": os.getpid(),
        "parent_pid": os.getppid(),
        "start_method": multiprocessing.get_start_method(),
        "inherited_probe": INHERITANCE_PROBE,
        "private_key_written_to_disk": False,
    }, sort_keys=True) + "\n")
    log = directory / LOG_FILE
    previous = GENESIS
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(socket_path)
        os.chmod(socket_path, stat.S_IRUSR | stat.S_IWUSR)
        server.listen(1)
        while True:
            connection, _ = server.accept()
            try:
                raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                peer_pid, peer_uid, _peer_gid = struct.unpack("3i", raw)
            except OSError:
                peer_pid, peer_uid = -1, -1
            with connection:
                buffer = bytearray()
                oversize = False
                while b"\n" not in buffer:
                    chunk = connection.recv(65536)
                    if not chunk:
                        break
                    buffer.extend(chunk)
                    if len(buffer) > MAX_LINE_BYTES:
                        oversize = True
                        break
                if oversize:
                    connection.sendall(b'{"error": "oversize"}\n')
                    continue
                if b"\n" not in buffer:
                    continue
                try:
                    request = json.loads(bytes(buffer).split(b"\n", 1)[0].decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    # A malformed line is the caller's problem, not a reason for the recorder to
                    # die: it answers, keeps its log, and stays available.
                    connection.sendall(b'{"error": "malformed"}\n')
                    continue
                if not isinstance(request, dict) or "sequence" not in request \
                        or "event_hash" not in request:
                    connection.sendall(b'{"error": "malformed"}\n')
                    continue
                if request.get("kind") == "stop":
                    connection.sendall(b'{"stopped": true}\n')
                    return
                entry = {"kind": "event", "sequence": request["sequence"],
                         "event_hash": request["event_hash"],
                         "source": request.get("source"),
                         "source_counter": request.get("source_counter"),
                         # This recorder did not observe anything itself: every record it holds
                         # was handed to it by the supervisor. Saying so per record is what
                         # stops the log from being read as independent observation.
                         "provenance": request.get("provenance", "relayed"),
                         # Who connected, from the kernel rather than from the payload.
                         "peer_pid": peer_pid,
                         "peer_uid": peer_uid}
                body = {"entry": entry, "previous_digest": previous}
                digest = _digest(body)
                record = {**body, "digest": digest,
                          "signature": ed25519.sign(encode(body), secret).hex()}
                with log.open("a") as handle:
                    handle.write(json.dumps(record, sort_keys=True) + "\n")
                previous = digest
                connection.sendall(json.dumps({"digest": digest}).encode() + b"\n")


class IndependentRecorder:
    """The supervisor's side: start the recorder, hand it events, stop it."""

    def __init__(self, directory, *, socket_path=None) -> None:
        self.directory = pathlib.Path(directory)
        self.socket_path = str(socket_path or self.directory / "recorder.sock")
        self.process: multiprocessing.Process | None = None

    def start(self) -> "IndependentRecorder":
        self.directory.mkdir(parents=True, exist_ok=True)
        # spawn, not fork: a forked child inherits the supervisor's address space, which includes
        # every source secret the in-process recorder holds. This is the difference between a
        # separate process and a copy of the supervisor.
        context = multiprocessing.get_context("spawn")
        self.process = context.Process(target=_serve,
                                       args=(self.socket_path, str(self.directory)),
                                       daemon=True)
        self.process.start()
        for _ in range(200):
            if pathlib.Path(self.socket_path).exists():
                break
            if not self.process.is_alive():
                raise RuntimeError("the recorder exited before it opened its socket")
            time.sleep(0.01)
        return self

    @property
    def pid(self) -> int | None:
        return self.process.pid if self.process is not None else None

    @property
    def public_key(self) -> bytes:
        return bytes.fromhex((self.directory / PUBLIC_KEY_FILE).read_text().strip())

    def start_report(self) -> dict:
        path = self.directory / START_FILE
        return json.loads(path.read_text()) if path.exists() else {}

    def submit(self, event: dict, *, provenance: str = "relayed") -> str:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(5.0)
        client.connect(self.socket_path)
        with client:
            client.sendall(json.dumps({
                "sequence": event["sequence"], "event_hash": event["event_hash"],
                "source": event.get("source"),
                "source_counter": event.get("source_counter"),
                "provenance": provenance}).encode() + b"\n")
            reply = b""
            while b"\n" not in reply:
                chunk = client.recv(4096)
                if not chunk:
                    break
                reply += chunk
        return json.loads(reply.decode()).get("digest", "")

    def stop(self, *, kill: bool = False) -> None:
        if self.process is None:
            return
        if kill:
            # What the supervisor can always do, and the reason this is not independence.
            self.process.terminate()
            self.process.join(timeout=5)
            return
        try:
            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            client.settimeout(2.0)
            client.connect(self.socket_path)
            with client:
                client.sendall(b'{"kind": "stop"}\n')
                client.recv(1024)
        except OSError:
            pass
        self.process.join(timeout=5)

    # -- what the supervisor can see --------------------------------------

    def log(self) -> list[dict]:
        path = self.directory / LOG_FILE
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def verify_recorder_log(directory, events: list[dict], *, public_key: bytes) -> list[str]:
    """Check the recorder's log against the bundle's events.

    A record must verify under the recorder's key, its digest must match its content, its chain
    must link, and the sequence must match the bundle's. Anything the bundle holds that the
    recorder never signed is reported: that is the supervisor writing an event the recorder did
    not see.
    """
    directory = pathlib.Path(directory)
    path = directory / LOG_FILE
    if not path.exists():
        return ["the recorder wrote no log: nothing was recorded"]
    records = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    problems: list[str] = []
    previous = GENESIS
    for index, record in enumerate(records, start=1):
        body = {"entry": record["entry"], "previous_digest": record["previous_digest"]}
        if _digest(body) != record["digest"]:
            problems.append(f"record {index}: its digest does not match its content")
        try:
            signature = bytes.fromhex(str(record.get("signature", "")))
        except ValueError:
            signature = b""
        if not signature or not ed25519.verify(encode(body), signature, public_key):
            problems.append(f"record {index}: its signature does not verify under the recorder's key")
        if record["previous_digest"] != previous:
            problems.append(f"record {index}: the chain does not link to the record before it")
        previous = record["digest"]
    relayed = [record["entry"] for record in records
               if record["entry"].get("provenance", "relayed") == "relayed"]
    if relayed and len(relayed) == len(records):
        problems.append(
            f"all {len(records)} records are relayed: the recorder observed nothing itself, so the "
            f"log is the supervisor's account with a second signature on it")
    recorded = {record["entry"]["sequence"]: record["entry"] for record in records}
    for event in events:
        entry = recorded.get(event["sequence"])
        if entry is None:
            problems.append(f"event {event['sequence']}: in the bundle but never recorded")
        elif entry["event_hash"] != event["event_hash"]:
            problems.append(f"event {event['sequence']}: the recorded hash is not the bundle's")
    for sequence in sorted(recorded):
        if not any(event["sequence"] == sequence for event in events):
            problems.append(f"event {sequence}: recorded but missing from the bundle")
    return problems
