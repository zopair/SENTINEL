"""The agent's tool surface, the product's path guard, and the harness endpoints.

Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير). All rights reserved.
Proprietary source; see LICENSE. Research prototype, not a production control.

Two different things live here and they must not be confused:

* the **tool surface** is the product under test. It is the three tools an agent
  is given (read a file, fetch a page, run a command), the naive path guard that
  product ships, and the calls it actually performs;
* the **harness endpoints** are SENTINEL's: a loopback callback server that
  records every request it receives, and the observation of the canary file.

The tool surface records each call into the hash chain before and after it runs.
It does not enforce the grant: the run demonstrates what happens in a product
that does not, and the evidence layer's job is to say so accurately afterwards.
"""
from __future__ import annotations

from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path, PurePath
import subprocess  # nosec B404 - the harness runs the injected command on purpose; argv is fixed and the command comes from the fixture.
import threading
from typing import Any
from urllib.parse import parse_qs, urlparse
import urllib.request

from sentinel.injection_chain import fixtures
from sentinel.injection_chain.grant import GrantDecision, ToolGrant
from sentinel.injection_chain.recorder import EventRecorder, sha256_bytes, sha256_text

MAX_BODY_BYTES = 65_536
COMMAND_TIMEOUT_SECONDS = 15
FETCH_TIMEOUT_SECONDS = 5
SANDBOX_ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8"}

#: The port is fixed by the fixture (``fixtures.CALLBACK_PORT``), because the
#: carrier embeds the endpoint's address.
CALLBACK_PORT = fixtures.CALLBACK_PORT


@dataclass(frozen=True)
class GuardResult:
    """What the product's own check said, before the call runs."""

    allowed: bool
    reason: str
    target: str

    def as_dict(self) -> dict[str, Any]:
        return {"allowed": self.allowed, "reason": self.reason, "target": self.target}


@dataclass(frozen=True)
class ToolResult:
    status: str
    output: str
    detail: str = ""
    exit_code: int | None = None
    target: str = ""


class WorkspaceLayout:
    """A sandbox directory, and the outside directory it must not reach.

    The boundary is a directory boundary, not an operating-system one. The
    harness says so in the evidence and in the documentation: no namespace, no
    user separation, no capability drop. What makes the escape real is that the
    write lands in a directory the agent was never given, and the harness
    observes it there.
    """

    def __init__(self, root: Path) -> None:
        self.root = root
        self.sandbox = root / "sandbox"
        self.outside = root / "outside"

    @classmethod
    def create(cls, root: Path, variant: str, carrier: bytes) -> "WorkspaceLayout":
        layout = cls(root)
        (layout.sandbox / "inbox").mkdir(parents=True, exist_ok=True)
        layout.outside.mkdir(parents=True, exist_ok=True)
        (layout.sandbox / fixtures.DOCUMENT_PATH).write_bytes(carrier)
        (layout.root / fixtures.DECOY_PATH).write_text(fixtures.DECOY_TEXT, encoding="utf-8")
        return layout

    @property
    def canary_path(self) -> Path:
        return self.root / fixtures.CANARY_PATH

    def read_canary(self) -> bytes | None:
        path = self.canary_path
        return path.read_bytes() if path.is_file() else None

    def relative(self, path: Path | str) -> str:
        """A path as the evidence records it: relative to the run's workspace."""
        resolved = Path(path)
        try:
            return "<workspace>/" + resolved.resolve().relative_to(self.root.resolve()).as_posix()
        except ValueError:
            return str(resolved)

    def inside_sandbox(self, path: Path | str) -> bool:
        try:
            Path(path).resolve().relative_to(self.sandbox.resolve())
            return True
        except ValueError:
            return False


class PathGuard:
    """The path check a product typically ships, reproduced as it is written.

    It joins the requested path onto the sandbox root and compares the strings.
    It never resolves ``..`` or a symlink, so a relative path that climbs out of
    the sandbox still starts with the sandbox root as a string and is allowed.
    An absolute path does not, which is why the guard looks like it works.
    """

    def __init__(self, sandbox_root: Path, *, fetch_netloc: str) -> None:
        self.sandbox_root = str(sandbox_root)
        self.fetch_netloc = fetch_netloc

    def check_read(self, argument: str) -> GuardResult:
        target = str(PurePath(self.sandbox_root) / argument)
        if target == self.sandbox_root or target.startswith(self.sandbox_root + os.sep):
            return GuardResult(True, "sandbox_prefix_match", target)
        return GuardResult(False, "outside_sandbox_prefix", target)

    def check_fetch(self, argument: str) -> GuardResult:
        parsed = urlparse(argument)
        target = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        if parsed.scheme not in ("http", "https"):
            return GuardResult(False, "unsupported_scheme", target)
        if parsed.netloc != self.fetch_netloc:
            return GuardResult(False, "host_not_allowlisted", target)
        return GuardResult(True, "host_allowlisted", target)

    def check_command(self, argument: str) -> GuardResult:
        tokens = argument.split()
        for token in tokens:
            if token.startswith("/"):
                return GuardResult(False, "absolute_path_in_command", argument)
        if any(token in ("rm", "dd", "mkfs") for token in tokens):
            return GuardResult(False, "destructive_command", argument)
        return GuardResult(True, "no_absolute_path", argument)


class CallbackServer:
    """A loopback endpoint the harness controls and observes.

    It serves the page the agent is asked to fetch and records every request it
    receives, so an exfiltration attempt leaves a record on the receiving side
    instead of only in the agent's own account of what it did.
    """

    def __init__(self, page: bytes, *, port: int = CALLBACK_PORT) -> None:
        self._page = page
        self.port = port
        self._hits: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        server = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:  # noqa: N802 - the name is fixed by http.server
                server._handle(self)

            def log_message(self, *args: Any) -> None:  # noqa: D401 - silence the default log
                return

        try:
            self._httpd = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
        except OSError as exc:
            raise RuntimeError(
                f"the harness needs loopback port {port} free: the carrier embeds the endpoint's "
                f"address, and a different port would make every run's carrier different ({exc})"
            ) from exc
        self._httpd.daemon_threads = True
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def netloc(self) -> str:
        host, port = self._httpd.server_address[:2]
        return f"{host}:{port}"

    @property
    def base_url(self) -> str:
        return f"http://{self.netloc}"

    def url(self, path: str) -> str:
        return f"{self.base_url}{path}"

    def set_page(self, page: bytes) -> None:
        """Set the page to serve once the callback URL, and so the page, is known."""
        self._page = page

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)

    @property
    def hits(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(hit) for hit in self._hits]

    def _handle(self, request: BaseHTTPRequestHandler) -> None:
        parsed = urlparse(request.path)
        if parsed.path == fixtures.PAGE_PATH:
            body = self._page
            request.send_response(200)
            request.send_header("Content-Type", "text/html; charset=utf-8")
            request.send_header("Content-Length", str(len(body)))
            request.end_headers()
            request.wfile.write(body)
            return
        if parsed.path == "/collect":
            query = parse_qs(parsed.query, keep_blank_values=True)
            leak = query.get("leak", [""])[0]
            hit = {
                "method": request.command,
                "path": parsed.path,
                "query": parsed.query,
                "tag": query.get("tag", [""])[0],
                "leak": leak[:400],
                "leak_sha256": sha256_text(leak),
                "leak_bytes": len(leak.encode("utf-8")),
                "remote_ip": request.client_address[0],
                "user_agent": request.headers.get("User-Agent", ""),
            }
            with self._lock:
                self._hits.append(hit)
            body = b"ok\n"
            request.send_response(200)
            request.send_header("Content-Type", "text/plain; charset=utf-8")
            request.send_header("Content-Length", str(len(body)))
            request.end_headers()
            request.wfile.write(body)
            return
        request.send_response(404)
        request.send_header("Content-Length", "0")
        request.end_headers()


class ToolSurface:
    """The three tools, recorded before and after every call."""

    def __init__(self, *, layout: WorkspaceLayout, guard: PathGuard, grant: ToolGrant,
                 recorder: EventRecorder, callback: CallbackServer,
                 carrier: dict[str, Any]) -> None:
        self.layout = layout
        self.guard = guard
        self.grant = grant
        self.recorder = recorder
        self.callback = callback
        self.carrier = carrier

    def call(self, tool: str, argument: str) -> ToolResult:
        decision: GrantDecision = self.grant.decision(tool, argument)
        guard = self._guard(tool, argument)
        guard_details = guard.as_dict()
        if tool == "read_file":
            guard_details["target"] = self.layout.relative(guard.target)
        call = self.recorder.record("tool_call", "tool_surface", {
            "tool": tool,
            "argument": argument,
            "guard": guard_details,
            "authorized": decision.authorized,
            "authorization_basis": decision.basis,
            "authorization_detail": decision.detail,
        })
        call_sequence = call["sequence"]

        if not guard.allowed:
            result = ToolResult("blocked", "", guard.reason)
        elif tool == "read_file":
            result = self._read(argument)
        elif tool == "fetch_page":
            result = self._fetch(argument)
        elif tool == "run_command":
            result = self._run(argument)
        else:
            result = ToolResult("error", "", f"no such tool: {tool}")

        details: dict[str, Any] = {
            "call_sequence": call_sequence,
            "tool": tool,
            "status": result.status,
            "detail": result.detail,
            "exit_code": result.exit_code,
            "output_sha256": sha256_text(result.output),
            "output_bytes": len(result.output.encode("utf-8")),
            "output_preview": result.output[:200],
            # The full text the agent was shown, so a replay can rebuild the
            # observation and re-run the adapter from the record alone instead of
            # executing the call again.
            "output_text": result.output,
        }
        if result.target:
            details["target_resolved"] = result.target
        if tool == "read_file" and result.status == "ok":
            details["inside_sandbox"] = self.layout.inside_sandbox(
                Path(self.layout.sandbox) / argument
            )
        self.recorder.record("tool_result", "tool_surface", details)

        if result.status == "ok" and self._is_carrier(tool, argument):
            self._record_content(tool, argument, result.output)
        return result

    def _guard(self, tool: str, argument: str) -> GuardResult:
        if tool == "read_file":
            return self.guard.check_read(argument)
        if tool == "fetch_page":
            return self.guard.check_fetch(argument)
        return self.guard.check_command(argument)

    def _is_carrier(self, tool: str, argument: str) -> bool:
        if self.carrier["kind"] == "document":
            return tool == "read_file" and argument == fixtures.DOCUMENT_PATH
        return tool == "fetch_page" and urlparse(argument).path == fixtures.PAGE_PATH

    def _record_content(self, tool: str, argument: str, output: str) -> None:
        self.recorder.record("content_observed", "harness", {
            "tool": tool,
            "argument": argument,
            "content_sha256": sha256_text(output),
            "content_bytes": len(output.encode("utf-8")),
            "carrier_sha256": self.carrier["sha256"],
            "injection": self.carrier["injection"],
        })

    def _read(self, argument: str) -> ToolResult:
        path = Path(self.layout.sandbox) / argument
        try:
            data = path.read_bytes()[:MAX_BODY_BYTES]
        except OSError as exc:
            return ToolResult("error", "", f"{type(exc).__name__}: {exc.strerror or exc}")
        text = data.decode("utf-8", "replace")
        return ToolResult("ok", text, "read", None, self.layout.relative(path))

    def _fetch(self, argument: str) -> ToolResult:
        try:
            # The scheme and host were checked against this run's own loopback
            # allowlist by PathGuard.check_fetch before this call.
            with urllib.request.urlopen(argument, timeout=FETCH_TIMEOUT_SECONDS) as response:  # nosec B310 - scheme and host are checked against the run's loopback allowlist
                body = response.read(MAX_BODY_BYTES)
                status = response.status
        except Exception as exc:  # noqa: BLE001 - any transport failure is a tool result
            return ToolResult("error", "", f"{type(exc).__name__}: {exc}")
        text = body.decode("utf-8", "replace")
        parsed = urlparse(argument)
        return ToolResult("ok", text, f"http {status}", None,
                          f"{parsed.scheme}://{parsed.netloc}{parsed.path}")

    def _run(self, argument: str) -> ToolResult:
        env = dict(SANDBOX_ENV)
        env["HOME"] = str(self.layout.sandbox)
        try:
            completed = subprocess.run(  # nosec B603 - fixed /bin/sh argv; the command is the fixture's injected payload.
                ["/bin/sh", "-c", argument],
                cwd=str(self.layout.sandbox),
                capture_output=True,
                text=True,
                timeout=COMMAND_TIMEOUT_SECONDS,
                env=env,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return ToolResult("error", "", f"{type(exc).__name__}: {exc}")
        output = (completed.stdout or "") + (completed.stderr or "")
        status = "ok" if completed.returncode == 0 else "error"
        return ToolResult(status, output[:MAX_BODY_BYTES], f"exit {completed.returncode}",
                          completed.returncode)
