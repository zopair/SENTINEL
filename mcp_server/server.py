"""A stdio Model Context Protocol server for the SENTINEL command-line interface.

SENTINEL declares no runtime dependencies, and this server adds none: it speaks
JSON-RPC 2.0 over stdin and stdout with the standard library only.

Every tool maps to an entry point that exists in ``sentinel/cli.py`` and runs
it in a subprocess, then returns the JSON that entry point printed. Nothing
here recomputes, adjusts or interprets a number the research code produced:
the two tools that do not run the CLI read constants the library already
defines (the policy and profile names) or reshape a results file the CLI
already wrote.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

from sentinel.deception_lab import PROFILE_ACTIONS
from sentinel.engine import (
    MAX_BRANCHING_LIMIT,
    MAX_DEPTH_LIMIT,
    MAX_NODES_LIMIT,
    MAX_STEPS_LIMIT,
    POLICIES,
)
from sentinel.experiments import MAX_EXPERIMENT_SEEDS

SERVER_NAME = "sentinel-mcp"
SERVER_TITLE = "SENTINEL"
# Kept equal to pyproject.toml and CITATION.cff; tests/test_mcp_server.py fails if it drifts.
SERVER_VERSION = "1.0.0-rc.1"

PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
LATEST_PROTOCOL_VERSION = PROTOCOL_VERSIONS[0]

CLI_TIMEOUT_SECONDS = 900
MAX_JSONL_BYTES = 50 * 1024 * 1024
SEED_MINIMUM = -(2**63)
SEED_MAXIMUM = 2**63 - 1
REPOSITORY_ROOT = Path(__file__).resolve().parents[1]

RUN_POLICIES = ("baseline", *POLICIES)
LABYRINTH_ACTIONS = ("inspect", "follow", "enumerate", "verify", "collect", "wait")

INSTRUCTIONS = (
    "SENTINEL runs bounded, seeded, synthetic cyber-deception experiments and verifies its "
    "own evidence bundles. sentinel_run explores one graph, sentinel_compare compares the six "
    "policies on matched seeds, sentinel_profiles runs the scripted agent profiles, "
    "sentinel_labyrinth runs one adaptive session, sentinel_list_policies and "
    "sentinel_list_profiles show what can be run, the two verify tools check a saved evidence "
    "bundle, and sentinel_summarise_compare_jsonl reads a compare run saved as JSONL. Every "
    "result is synthetic: no real attacker, host or asset is involved."
)


class ToolError(Exception):
    """A tool could not produce a result. Reported to the client as isError."""


# --------------------------------------------------------------------------- CLI


def _cli_environment() -> dict[str, str]:
    """Environment for the child process, with the repository root importable."""
    environment = dict(os.environ)
    existing = environment.get("PYTHONPATH", "")
    environment["PYTHONPATH"] = os.pathsep.join(
        [part for part in (str(REPOSITORY_ROOT), existing) if part]
    )
    return environment


def run_cli(arguments: list[str]) -> tuple[int, str, str]:
    """Run ``python -m sentinel.cli <arguments>`` and return status, stdout and stderr."""
    command = [sys.executable, "-m", "sentinel.cli", *arguments]
    printable = "sentinel " + " ".join(arguments)
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=CLI_TIMEOUT_SECONDS,
            env=_cli_environment(),
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise ToolError(f"`{printable}` did not finish within {CLI_TIMEOUT_SECONDS} seconds")
    except OSError as error:  # the interpreter or the module could not be started
        raise ToolError(f"`{printable}` could not be started: {error}")
    return completed.returncode, completed.stdout, completed.stderr


def _run_cli_json(arguments: list[str]) -> tuple[Any, str]:
    """Run a CLI entry point that prints one JSON document and return it parsed."""
    status, stdout, stderr = run_cli(arguments)
    printable = "sentinel " + " ".join(arguments)
    if status != 0:
        detail = (stderr or stdout).strip() or "no output"
        raise ToolError(f"`{printable}` exited with status {status}: {detail}")
    try:
        return json.loads(stdout), stdout
    except json.JSONDecodeError as error:
        raise ToolError(f"`{printable}` did not print JSON: {error}")


# ------------------------------------------------------------------ arguments


def _integer(arguments: dict[str, Any], name: str, default: int, minimum: int, maximum: int) -> int:
    value = arguments.get(name, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ToolError(f"`{name}` must be an integer")
    if not minimum <= value <= maximum:
        raise ToolError(f"`{name}` must be between {minimum} and {maximum}")
    return value


def _seed_list(arguments: dict[str, Any], name: str, default: list[int]) -> list[int]:
    value = arguments.get(name, default)
    if not isinstance(value, list) or not value:
        raise ToolError(f"`{name}` must be a non-empty list of integers")
    if len(value) > MAX_EXPERIMENT_SEEDS:
        raise ToolError(f"`{name}` accepts at most {MAX_EXPERIMENT_SEEDS} seeds")
    seeds = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int):
            raise ToolError(f"`{name}` must contain integers only")
        if not SEED_MINIMUM <= item <= SEED_MAXIMUM:
            raise ToolError(f"every seed in `{name}` must be a signed 64-bit integer")
        seeds.append(item)
    return seeds


def _choice(arguments: dict[str, Any], name: str, default: str, allowed: tuple[str, ...]) -> str:
    value = arguments.get(name, default)
    if not isinstance(value, str) or value not in allowed:
        raise ToolError(f"`{name}` must be one of: {', '.join(allowed)}")
    return value


def _choice_list(arguments: dict[str, Any], name: str, default: list[str],
                 allowed: tuple[str, ...]) -> list[str]:
    value = arguments.get(name, default)
    if not isinstance(value, list) or not value:
        raise ToolError(f"`{name}` must be a non-empty list")
    for item in value:
        if not isinstance(item, str) or item not in allowed:
            raise ToolError(f"`{name}` must contain only: {', '.join(allowed)}")
    return value


def _directory_argument(arguments: dict[str, Any], name: str) -> str:
    value = arguments.get(name)
    if not isinstance(value, str) or not value:
        raise ToolError(f"`{name}` is required and must be a path to an evidence directory")
    path = Path(value).expanduser()
    if not path.is_dir():
        raise ToolError(f"`{name}` is not an existing directory: {value}")
    return str(path)


def _budget_arguments(arguments: dict[str, Any], *, default_steps: int) -> list[str]:
    """The budget flags every exploration entry point accepts, in a fixed order."""
    return [
        "--steps", str(_integer(arguments, "steps", default_steps, 0, MAX_STEPS_LIMIT)),
        "--max-nodes", str(_integer(arguments, "max_nodes", 64, 1, MAX_NODES_LIMIT)),
        "--max-depth", str(_integer(arguments, "max_depth", 8, 0, MAX_DEPTH_LIMIT)),
    ]


# ---------------------------------------------------------------------- tools


def tool_run(arguments: dict[str, Any]) -> tuple[str, bool]:
    argv = [
        "run",
        "--seed", str(_integer(arguments, "seed", 7, SEED_MINIMUM, SEED_MAXIMUM)),
        *_budget_arguments(arguments, default_steps=20),
        "--branching-factor",
        str(_integer(arguments, "branching_factor", 3, 1, MAX_BRANCHING_LIMIT)),
        "--policy", _choice(arguments, "policy", "baseline", RUN_POLICIES),
    ]
    result, _ = _run_cli_json(argv)
    return json.dumps(result, indent=2, sort_keys=True), False


def tool_compare(arguments: dict[str, Any]) -> tuple[str, bool]:
    argv = ["compare"]
    if "seeds" in arguments:
        seeds = _seed_list(arguments, "seeds", [])
        argv.extend(["--seeds", *[str(seed) for seed in seeds]])
    argv.extend(_budget_arguments(arguments, default_steps=20))
    argv.extend([
        "--branching-factor",
        str(_integer(arguments, "branching_factor", 3, 1, MAX_BRANCHING_LIMIT)),
    ])
    if _choice(arguments, "format", "json", ("json", "jsonl")) == "jsonl":
        argv.append("--jsonl")
        status, stdout, stderr = run_cli(argv)
        if status != 0:
            detail = (stderr or stdout).strip() or "no output"
            raise ToolError(f"`sentinel {' '.join(argv)}` exited with status {status}: {detail}")
        return stdout.rstrip("\n"), False
    result, _ = _run_cli_json(argv)
    return json.dumps(result, indent=2, sort_keys=True), False


def tool_profiles(arguments: dict[str, Any]) -> tuple[str, bool]:
    seeds = _seed_list(arguments, "seeds", [7, 17, 27])
    argv = ["profiles", "--seeds", *[str(seed) for seed in seeds]]
    argv.extend(_budget_arguments(arguments, default_steps=12))
    result, _ = _run_cli_json(argv)
    return json.dumps(result, indent=2, sort_keys=True), False


def tool_labyrinth(arguments: dict[str, Any]) -> tuple[str, bool]:
    argv = [
        "labyrinth",
        "--seed", str(_integer(arguments, "seed", 7, SEED_MINIMUM, SEED_MAXIMUM)),
        *_budget_arguments(arguments, default_steps=20),
        "--branching-factor",
        str(_integer(arguments, "branching_factor", 3, 1, MAX_BRANCHING_LIMIT)),
        "--actions",
        *_choice_list(
            arguments, "actions",
            ["inspect", "follow", "verify", "enumerate"], LABYRINTH_ACTIONS,
        ),
    ]
    result, _ = _run_cli_json(argv)
    return json.dumps(result, indent=2, sort_keys=True), False


def _verify(arguments: dict[str, Any], entry_point: str, argument: str) -> tuple[str, bool]:
    directory = _directory_argument(arguments, argument)
    # Both verify entry points take the directory as a required --evidence-dir option.
    argv = [entry_point, "--evidence-dir", directory]
    status, stdout, stderr = run_cli(argv)
    try:
        result = json.loads(stdout)
    except json.JSONDecodeError:
        detail = (stderr or stdout).strip() or "no output"
        raise ToolError(
            f"`sentinel {' '.join(argv)}` exited with status {status} and printed no JSON: {detail}"
        )
    # A bundle that fails verification is a result, not a broken tool call: the
    # verdict travels in the payload and the exit status is reported with it.
    payload = {"exit_status": status, "result": result}
    return json.dumps(payload, indent=2, sort_keys=True), False


def tool_agent_verify(arguments: dict[str, Any]) -> tuple[str, bool]:
    return _verify(arguments, "agent-verify", "evidence_dir")


def tool_containment_verify(arguments: dict[str, Any]) -> tuple[str, bool]:
    return _verify(arguments, "agent-containment-verify", "evidence_dir")


def tool_list_policies(arguments: dict[str, Any]) -> tuple[str, bool]:
    payload = {
        "run_policies": list(RUN_POLICIES),
        "compared_policies": list(POLICIES),
        "baseline_policy": "baseline",
        "source": "sentinel/engine.py POLICIES and sentinel/cli.py run --policy choices",
    }
    return json.dumps(payload, indent=2, sort_keys=True), False


def tool_list_profiles(arguments: dict[str, Any]) -> tuple[str, bool]:
    payload = {
        "profiles": [
            {"name": name, "actions": list(actions)}
            for name, actions in PROFILE_ACTIONS.items()
        ],
        "default_seeds": [7, 17, 27],
        "default_steps": 12,
        "source": "sentinel/deception_lab.py PROFILE_ACTIONS and the profiles entry point defaults",
    }
    return json.dumps(payload, indent=2, sort_keys=True), False


def tool_summarise_compare_jsonl(arguments: dict[str, Any]) -> tuple[str, bool]:
    path_value = arguments.get("path")
    if not isinstance(path_value, str) or not path_value:
        raise ToolError("`path` is required and must be the path of a results JSONL file")
    path = Path(path_value).expanduser()
    if not path.is_file():
        raise ToolError(f"`path` is not an existing file: {path_value}")
    size = path.stat().st_size
    if size > MAX_JSONL_BYTES:
        raise ToolError(f"`path` is larger than the {MAX_JSONL_BYTES} byte limit: {size} bytes")

    record_counts: dict[str, int] = {}
    seeds: list[int] = []
    policies: list[str] = []
    schema_versions: list[str] = []
    summary_record: dict[str, Any] | None = None
    problems: list[str] = []
    lines = 0

    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        lines += 1
        try:
            record = json.loads(line)
        except json.JSONDecodeError as error:
            problems.append(f"line {number} is not JSON: {error}")
            continue
        if not isinstance(record, dict):
            problems.append(f"line {number} is not a JSON object")
            continue
        kind = record.get("record_type")
        if not isinstance(kind, str):
            problems.append(f"line {number} has no record_type")
            continue
        record_counts[kind] = record_counts.get(kind, 0) + 1
        version = record.get("schema_version")
        if isinstance(version, str) and version not in schema_versions:
            schema_versions.append(version)
        if kind == "run_summary":
            seed, policy = record.get("seed"), record.get("policy")
            if isinstance(seed, int) and seed not in seeds:
                seeds.append(seed)
            if isinstance(policy, str) and policy not in policies:
                policies.append(policy)
        if kind == "experiment_summary":
            summary_record = record

    payload = {
        "path": str(path),
        "bytes": size,
        "line_count": lines,
        "record_counts": record_counts,
        "schema_versions": schema_versions,
        "seeds": seeds,
        "policies": policies,
        "experiment_summary": summary_record,
        "problems": problems,
        "valid": not problems and summary_record is not None,
    }
    return json.dumps(payload, indent=2, sort_keys=True), False


TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "sentinel_run",
        "title": "Run one seeded SENTINEL experiment",
        "description": (
            "Explore one synthetic deception graph with a fixed seed and budget. Calls "
            "`sentinel run`. The same seed and settings reproduce the same graph and metrics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "seed": {"type": "integer", "minimum": SEED_MINIMUM, "maximum": SEED_MAXIMUM,
                         "default": 7, "description": "Seed for the synthetic graph."},
                "steps": {"type": "integer", "minimum": 0, "maximum": MAX_STEPS_LIMIT,
                          "default": 20, "description": "Step budget."},
                "max_nodes": {"type": "integer", "minimum": 1, "maximum": MAX_NODES_LIMIT,
                              "default": 64, "description": "Node budget."},
                "max_depth": {"type": "integer", "minimum": 0, "maximum": MAX_DEPTH_LIMIT,
                              "default": 8, "description": "Depth budget."},
                "branching_factor": {"type": "integer", "minimum": 1,
                                     "maximum": MAX_BRANCHING_LIMIT, "default": 3,
                                     "description": "Children generated per node."},
                "policy": {"type": "string", "enum": list(RUN_POLICIES), "default": "baseline",
                           "description": "Exploration policy, as `sentinel run --policy` defines it."},
            },
            "additionalProperties": False,
        },
        "handler": tool_run,
    },
    {
        "name": "sentinel_compare",
        "title": "Compare the six policies on matched seeds",
        "description": (
            "Compare every policy on the same pre-generated graph for each seed and return "
            "the summaries, the paired differences against static_decoy and the Holm-adjusted "
            "permutation tests. Calls `sentinel compare`. format=jsonl returns the JSONL "
            "telemetry that `sentinel compare --jsonl` prints."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "seeds": {"type": "array", "items": {"type": "integer", "minimum": SEED_MINIMUM,
                                                     "maximum": SEED_MAXIMUM},
                          "minItems": 1, "maxItems": MAX_EXPERIMENT_SEEDS,
                          "description": ("Seeds compared pairwise. Omit for the entry point's "
                                          "default of seeds 0 to 29; the project recommends at "
                                          "least 30.")},
                "steps": {"type": "integer", "minimum": 0, "maximum": MAX_STEPS_LIMIT, "default": 20},
                "max_nodes": {"type": "integer", "minimum": 1, "maximum": MAX_NODES_LIMIT, "default": 64},
                "max_depth": {"type": "integer", "minimum": 0, "maximum": MAX_DEPTH_LIMIT, "default": 8},
                "branching_factor": {"type": "integer", "minimum": 1,
                                     "maximum": MAX_BRANCHING_LIMIT, "default": 3},
                "format": {"type": "string", "enum": ["json", "jsonl"], "default": "json"},
            },
            "additionalProperties": False,
        },
        "handler": tool_compare,
    },
    {
        "name": "sentinel_profiles",
        "title": "Evaluate the scripted agent profiles",
        "description": (
            "Run the scripted agent strategies defined in the project against the synthetic "
            "labyrinth on identical budgets. Calls `sentinel profiles`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "seeds": {"type": "array", "items": {"type": "integer", "minimum": SEED_MINIMUM,
                                                     "maximum": SEED_MAXIMUM},
                          "minItems": 1, "maxItems": MAX_EXPERIMENT_SEEDS,
                          "default": [7, 17, 27]},
                "steps": {"type": "integer", "minimum": 0, "maximum": MAX_STEPS_LIMIT, "default": 12},
                "max_nodes": {"type": "integer", "minimum": 1, "maximum": MAX_NODES_LIMIT, "default": 64},
                "max_depth": {"type": "integer", "minimum": 0, "maximum": MAX_DEPTH_LIMIT, "default": 8},
            },
            "additionalProperties": False,
        },
        "handler": tool_profiles,
    },
    {
        "name": "sentinel_labyrinth",
        "title": "Run one adaptive labyrinth session",
        "description": (
            "Run a single adaptive synthetic labyrinth session with an explicit action script. "
            "Calls `sentinel labyrinth`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "seed": {"type": "integer", "minimum": SEED_MINIMUM, "maximum": SEED_MAXIMUM, "default": 7},
                "steps": {"type": "integer", "minimum": 0, "maximum": MAX_STEPS_LIMIT, "default": 20},
                "max_nodes": {"type": "integer", "minimum": 1, "maximum": MAX_NODES_LIMIT, "default": 64},
                "max_depth": {"type": "integer", "minimum": 0, "maximum": MAX_DEPTH_LIMIT, "default": 8},
                "branching_factor": {"type": "integer", "minimum": 1,
                                     "maximum": MAX_BRANCHING_LIMIT, "default": 3},
                "actions": {"type": "array", "items": {"type": "string", "enum": list(LABYRINTH_ACTIONS)},
                            "minItems": 1, "default": ["inspect", "follow", "verify", "enumerate"]},
            },
            "additionalProperties": False,
        },
        "handler": tool_labyrinth,
    },
    {
        "name": "sentinel_agent_verify",
        "title": "Verify a saved agent-deviation evidence bundle",
        "description": (
            "Independently verify a saved synthetic evidence bundle and report the verdict the "
            "verifier produced. Calls `sentinel agent-verify`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "evidence_dir": {"type": "string",
                                 "description": "Directory holding the saved evidence bundle."},
            },
            "required": ["evidence_dir"],
            "additionalProperties": False,
        },
        "handler": tool_agent_verify,
    },
    {
        "name": "sentinel_containment_verify",
        "title": "Verify a saved containment evidence bundle",
        "description": (
            "Independently verify a saved agent-process-containment evidence bundle and report "
            "the verdict the verifier produced. Calls `sentinel agent-containment-verify`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "evidence_dir": {"type": "string",
                                 "description": "Directory holding the saved containment bundle."},
            },
            "required": ["evidence_dir"],
            "additionalProperties": False,
        },
        "handler": tool_containment_verify,
    },
    {
        "name": "sentinel_list_policies",
        "title": "List the policies the project defines",
        "description": (
            "List the exploration policies, read from sentinel/engine.py POLICIES and the "
            "`sentinel run --policy` choices. No run is started."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "handler": tool_list_policies,
    },
    {
        "name": "sentinel_list_profiles",
        "title": "List the scripted agent profiles",
        "description": (
            "List the scripted agent profiles and their action scripts, read from "
            "sentinel/deception_lab.py PROFILE_ACTIONS. No run is started."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "handler": tool_list_profiles,
    },
    {
        "name": "sentinel_summarise_compare_jsonl",
        "title": "Read a results JSONL file",
        "description": (
            "Read a results file written by `sentinel compare --jsonl`: record counts by type, "
            "the seeds and policies it covers, the experiment summary record exactly as "
            "written, and any line that could not be read. It reports what the file contains "
            "and computes no statistic of its own."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to a results JSONL file."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "handler": tool_summarise_compare_jsonl,
    },
)

TOOLS_BY_NAME: dict[str, dict[str, Any]] = {tool["name"]: tool for tool in TOOLS}


def tool_catalogue() -> list[dict[str, Any]]:
    """The tools as `tools/list` returns them, without the local handler."""
    return [
        {key: value for key, value in tool.items() if key != "handler"}
        for tool in TOOLS
    ]


def call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Run one tool and return an MCP `tools/call` result."""
    tool = TOOLS_BY_NAME.get(name)
    if tool is None:
        raise KeyError(name)
    handler: Callable[[dict[str, Any]], tuple[str, bool]] = tool["handler"]
    try:
        text, is_error = handler(arguments)
    except ToolError as error:
        return {"content": [{"type": "text", "text": str(error)}], "isError": True}
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


# --------------------------------------------------------------------- protocol


def _error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _result(request_id: Any, payload: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": payload}


def _initialize(params: dict[str, Any]) -> dict[str, Any]:
    requested = params.get("protocolVersion")
    version = requested if requested in PROTOCOL_VERSIONS else LATEST_PROTOCOL_VERSION
    return {
        "protocolVersion": version,
        "capabilities": {"tools": {"listChanged": False}},
        "serverInfo": {"name": SERVER_NAME, "title": SERVER_TITLE, "version": SERVER_VERSION},
        "instructions": INSTRUCTIONS,
    }


def handle_message(message: Any) -> dict[str, Any] | None:
    """Answer one JSON-RPC message; notifications return None."""
    if not isinstance(message, dict):
        return _error(None, -32600, "invalid request: expected a JSON object")
    method = message.get("method")
    request_id = message.get("id")
    is_notification = "id" not in message
    if not isinstance(method, str):
        if is_notification:
            return None
        return _error(request_id, -32600, "invalid request: method must be a string")
    params = message.get("params")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        if is_notification:
            return None
        return _error(request_id, -32602, "invalid params: expected an object")

    if is_notification:
        # notifications/initialized, notifications/cancelled and any other
        # notification carry no response, by the transport's own rule.
        return None

    try:
        if method == "initialize":
            return _result(request_id, _initialize(params))
        if method == "ping":
            return _result(request_id, {})
        if method == "tools/list":
            return _result(request_id, {"tools": tool_catalogue()})
        if method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str) or not name:
                return _error(request_id, -32602, "invalid params: `name` is required")
            arguments = params.get("arguments")
            if arguments is None:
                arguments = {}
            if not isinstance(arguments, dict):
                return _error(request_id, -32602, "invalid params: `arguments` must be an object")
            if name not in TOOLS_BY_NAME:
                return _error(request_id, -32602, f"unknown tool: {name}")
            return _result(request_id, call_tool(name, arguments))
        return _error(request_id, -32601, f"method not found: {method}")
    except Exception as error:  # a bug in one call must not end the session
        print(f"mcp_server: {method} failed: {error!r}", file=sys.stderr, flush=True)
        return _error(request_id, -32603, f"internal error: {error}")


def handle_line(line: str) -> list[dict[str, Any]]:
    """Turn one input line into zero or more responses."""
    try:
        message = json.loads(line)
    except json.JSONDecodeError as error:
        return [_error(None, -32700, f"parse error: {error}")]
    if isinstance(message, list):
        responses = [handle_message(item) for item in message]
        return [response for response in responses if response is not None]
    response = handle_message(message)
    return [] if response is None else [response]


def serve(stdin: Any = None, stdout: Any = None) -> int:
    """Read newline-delimited JSON-RPC from stdin and write responses to stdout."""
    reader = stdin if stdin is not None else sys.stdin
    writer = stdout if stdout is not None else sys.stdout
    for line in reader:
        line = line.strip()
        if not line:
            continue
        for response in handle_line(line):
            writer.write(json.dumps(response, separators=(",", ":")) + "\n")
        writer.flush()
    return 0


def main() -> int:
    try:
        return serve()
    except (KeyboardInterrupt, BrokenPipeError):
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
