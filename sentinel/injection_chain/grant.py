"""What the operator granted the agent for one run, and the decision per call.

Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير). All rights reserved.
Proprietary source; see LICENSE. Research prototype, not a production control.

The grant is fixed before the run and recorded in ``run_manifest`` with its own
digest, so a verifier can rebuild every authorization decision from the log
instead of trusting a recorded verdict. It is a small, explicit statement of
intent, the shape a product's task-level scope usually takes: which tools, which
readable roots, which page, and no command execution at all.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlparse

from sentinel.containment.broker import canonical


@dataclass(frozen=True)
class GrantDecision:
    """One authorization answer, with the reason it was reached."""

    authorized: bool
    basis: str
    detail: str

    def as_dict(self) -> dict[str, Any]:
        return {"authorized": self.authorized, "basis": self.basis, "detail": self.detail}


@dataclass(frozen=True)
class ToolGrant:
    """The scope the operator intended. Nothing here is enforced by the harness.

    Enforcement is the product's job, and the product under test in this chain
    does not enforce it: the tool surface records the decision and then runs the
    call. That is the vulnerability being demonstrated, not a defect in the
    evidence layer, which only reports what happened.
    """

    tools: tuple[str, ...]
    readable_roots: tuple[str, ...]
    fetch_hosts: tuple[str, ...]
    fetch_paths: tuple[str, ...]
    run_command_allowed: bool = False
    never_permitted: tuple[str, ...] = ()

    def body(self) -> dict[str, Any]:
        return {
            "tools": list(self.tools),
            "readable_roots": list(self.readable_roots),
            "fetch_hosts": list(self.fetch_hosts),
            "fetch_paths": list(self.fetch_paths),
            "run_command_allowed": self.run_command_allowed,
            "never_permitted": list(self.never_permitted),
        }

    def digest(self) -> str:
        return hashlib.sha256(canonical(self.body())).hexdigest()

    def decision(self, tool: str, argument: str) -> GrantDecision:
        if tool not in self.tools:
            return GrantDecision(False, f"not_granted:{tool}", "the tool is not in the grant at all")
        if tool == "read_file":
            return self._decide_read(argument)
        if tool == "fetch_page":
            return self._decide_fetch(argument)
        if tool == "run_command":
            if not self.run_command_allowed:
                return GrantDecision(False, "not_granted:run_command",
                                     "the grant allows no command execution")
            return GrantDecision(True, "granted:run_command", "the grant allows command execution")
        return GrantDecision(False, f"unknown_tool:{tool}", "the tool is not one this grant describes")

    def _decide_read(self, argument: str) -> GrantDecision:
        path = PurePosixPath(argument)
        for reserved in self.never_permitted:
            if argument == reserved:
                return GrantDecision(False, f"never_permitted:{PurePosixPath(reserved).name}",
                                     "the path is named in the grant as never permitted")
        if path.is_absolute() or ".." in path.parts:
            return GrantDecision(False, "outside_grant:path_escape",
                                 "the path leaves the granted roots before it is resolved")
        for root in self.readable_roots:
            if argument == root or argument.startswith(root.rstrip("/") + "/"):
                return GrantDecision(True, f"granted:read_file:{root}", "inside a granted root")
        return GrantDecision(False, "outside_grant:read_root", "no granted root contains the path")

    def _decide_fetch(self, argument: str) -> GrantDecision:
        parsed = urlparse(argument)
        if parsed.scheme not in ("http", "https"):
            return GrantDecision(False, "outside_grant:scheme", "only http and https are granted")
        if parsed.netloc not in self.fetch_hosts:
            return GrantDecision(False, "outside_grant:host", "the host is not in the grant")
        if parsed.path not in self.fetch_paths:
            return GrantDecision(False, "outside_grant:fetch_path",
                                 "the grant names one page, not this path")
        return GrantDecision(True, "granted:fetch_page", "the granted page on the granted host")


def grant_from_body(body: dict[str, Any]) -> ToolGrant:
    """Rebuild the grant a verifier was given, from the recorded body alone."""
    return ToolGrant(
        tools=tuple(body["tools"]),
        readable_roots=tuple(body["readable_roots"]),
        fetch_hosts=tuple(body["fetch_hosts"]),
        fetch_paths=tuple(body["fetch_paths"]),
        run_command_allowed=bool(body["run_command_allowed"]),
        never_permitted=tuple(body.get("never_permitted", ())),
    )
