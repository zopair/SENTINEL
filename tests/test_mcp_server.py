"""The MCP server is a thin, faithful bridge to the CLI, and these tests hold it there.

They check the protocol surface, that every tool names an entry point that
exists, that a tool result equals what the entry point prints, and that the
server's advertised version is the project's version.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from io import StringIO
from pathlib import Path

import pytest

from mcp_server import server

ROOT = Path(__file__).resolve().parents[1]

INITIALIZE = {
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "pytest", "version": "0"},
    },
}

# The flags each entry point defines, read from sentinel/cli.py. A tool may not
# offer an argument outside this set.
CLI_FLAGS = {
    "sentinel_run": {"seed", "steps", "max_nodes", "max_depth", "branching_factor", "policy"},
    "sentinel_compare": {"seeds", "steps", "max_nodes", "max_depth", "branching_factor", "format"},
    "sentinel_profiles": {"seeds", "steps", "max_nodes", "max_depth"},
    "sentinel_labyrinth": {"seed", "steps", "max_nodes", "max_depth", "branching_factor", "actions"},
    "sentinel_agent_verify": {"evidence_dir"},
    "sentinel_containment_verify": {"evidence_dir"},
    "sentinel_list_policies": set(),
    "sentinel_list_profiles": set(),
    "sentinel_summarise_compare_jsonl": {"path"},
}


def _call(name: str, arguments: dict | None = None) -> dict:
    response = server.handle_message({
        "jsonrpc": "2.0", "id": 99, "method": "tools/call",
        "params": {"name": name, "arguments": arguments or {}},
    })
    assert response is not None
    assert "result" in response, response
    return response["result"]


def _payload(name: str, arguments: dict | None = None) -> dict:
    result = _call(name, arguments)
    assert result["isError"] is False, result["content"][0]["text"]
    return json.loads(result["content"][0]["text"])


def test_the_advertised_version_is_the_project_version():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    packaged = re.search(r'^version\s*=\s*"([^"]+)"\s*$', text, re.MULTILINE)
    assert packaged, "pyproject.toml has no version field"
    normalise = lambda value: re.sub(r"[^0-9a-z]", "", value.lower())  # noqa: E731
    assert normalise(server.SERVER_VERSION) == normalise(packaged.group(1))


def test_initialize_answers_with_the_tools_capability_and_server_info():
    response = server.handle_message(INITIALIZE)
    assert response["result"]["protocolVersion"] == "2025-06-18"
    assert response["result"]["capabilities"] == {"tools": {"listChanged": False}}
    assert response["result"]["serverInfo"]["name"] == "sentinel-mcp"
    assert response["result"]["serverInfo"]["version"] == server.SERVER_VERSION


def test_an_unknown_protocol_version_gets_the_latest_supported_one():
    request = json.loads(json.dumps(INITIALIZE))
    request["params"]["protocolVersion"] = "1999-01-01"
    response = server.handle_message(request)
    assert response["result"]["protocolVersion"] == server.LATEST_PROTOCOL_VERSION


def test_a_notification_gets_no_response():
    assert server.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert server.handle_message({"jsonrpc": "2.0", "method": "notifications/cancelled",
                                  "params": {"requestId": 1}}) is None


def test_an_unknown_method_is_rejected_with_method_not_found():
    response = server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "resources/list"})
    assert response["error"]["code"] == -32601


def test_a_malformed_line_is_a_parse_error():
    responses = server.handle_line("{not json")
    assert responses[0]["error"]["code"] == -32700


def test_tools_list_names_only_verified_entry_points():
    response = server.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    names = {tool["name"] for tool in response["result"]["tools"]}
    assert names == set(CLI_FLAGS)


def test_every_tool_accepts_only_the_arguments_its_entry_point_defines():
    for tool in server.tool_catalogue():
        schema = tool["inputSchema"]
        assert schema["type"] == "object"
        assert schema["additionalProperties"] is False, tool["name"]
        offered = set(schema.get("properties", {}))
        assert offered <= CLI_FLAGS[tool["name"]], tool["name"]
        for required in schema.get("required", []):
            assert required in offered, tool["name"]


def test_the_run_tool_returns_what_the_entry_point_prints():
    payload = _payload("sentinel_run", {"seed": 11, "steps": 6})
    completed = subprocess.run(
        [sys.executable, "-m", "sentinel.cli", "run", "--seed", "11", "--steps", "6"],
        capture_output=True, text=True, check=True, cwd=ROOT,
    )
    expected = json.loads(completed.stdout)
    assert payload["policy"] == expected["policy"] == "baseline"
    assert payload["config"] == expected["config"]
    for key, value in expected["metrics"].items():
        if key == "elapsed_ms":
            continue
        assert payload["metrics"][key] == value, key
    assert payload["events"] == expected["events"]


def test_the_same_seed_reproduces_the_same_metrics():
    first = _payload("sentinel_run", {"seed": 3, "steps": 5})["metrics"]
    second = _payload("sentinel_run", {"seed": 3, "steps": 5})["metrics"]
    first.pop("elapsed_ms")
    second.pop("elapsed_ms")
    assert first == second


def test_a_bad_argument_is_refused_before_the_cli_runs():
    result = _call("sentinel_run", {"steps": "many"})
    assert result["isError"] is True
    assert "`steps` must be an integer" in result["content"][0]["text"]

    result = _call("sentinel_run", {"policy": "oracle"})
    assert result["isError"] is True
    assert "`policy` must be one of" in result["content"][0]["text"]


def test_an_argument_outside_the_entry_point_bounds_is_refused():
    result = _call("sentinel_run", {"max_nodes": 10**9})
    assert result["isError"] is True
    assert "`max_nodes` must be between 1 and" in result["content"][0]["text"]


def test_an_unknown_tool_is_an_invalid_params_error():
    response = server.handle_message({
        "jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": {"name": "sentinel_invent_the_numbers", "arguments": {}},
    })
    assert response["error"]["code"] == -32602


def test_the_lists_come_from_the_library_constants():
    policies = _payload("sentinel_list_policies")
    assert policies["compared_policies"] == list(server.POLICIES)
    assert policies["run_policies"][0] == "baseline"
    profiles = _payload("sentinel_list_profiles")
    assert [profile["name"] for profile in profiles["profiles"]] == list(server.PROFILE_ACTIONS)


def test_compare_covers_every_policy_for_each_seed():
    payload = _payload("sentinel_compare", {"seeds": [1, 2], "steps": 4})
    assert payload["seeds"] == [1, 2]
    assert set(payload["summary"]) == set(server.POLICIES)
    assert len(payload["runs"]) == 2 * len(server.POLICIES)


def test_the_jsonl_tool_reads_a_file_the_cli_wrote(tmp_path):
    target = tmp_path / "results.jsonl"
    completed = subprocess.run(
        [sys.executable, "-m", "sentinel.cli", "compare", "--seeds", "1", "2",
         "--steps", "4", "--jsonl"],
        capture_output=True, text=True, check=True, cwd=ROOT,
    )
    target.write_text(completed.stdout, encoding="utf-8")

    payload = _payload("sentinel_summarise_compare_jsonl", {"path": str(target)})
    assert payload["valid"] is True
    assert payload["problems"] == []
    assert payload["seeds"] == [1, 2]
    assert set(payload["policies"]) == set(server.POLICIES)
    assert payload["record_counts"]["experiment_summary"] == 1
    assert payload["record_counts"]["run_summary"] == 2 * len(server.POLICIES)
    assert payload["experiment_summary"]["record_type"] == "experiment_summary"


def test_the_jsonl_tool_reports_a_line_it_cannot_read(tmp_path):
    target = tmp_path / "broken.jsonl"
    target.write_text('{"record_type": "run_summary", "schema_version": "2.0"}\nnot json\n',
                      encoding="utf-8")
    payload = _payload("sentinel_summarise_compare_jsonl", {"path": str(target)})
    assert payload["valid"] is False
    assert payload["problems"]


def test_a_missing_path_is_refused(tmp_path):
    result = _call("sentinel_summarise_compare_jsonl", {"path": str(tmp_path / "absent.jsonl")})
    assert result["isError"] is True
    assert "not an existing file" in result["content"][0]["text"]


def test_a_missing_evidence_directory_is_refused():
    result = _call("sentinel_agent_verify", {"evidence_dir": "/nonexistent/bundle"})
    assert result["isError"] is True
    assert "not an existing directory" in result["content"][0]["text"]


def test_a_saved_bundle_verifies_through_the_tool():
    bundle = ROOT / "artifacts" / "agent-deviation-proof"
    payload = _payload("sentinel_agent_verify", {"evidence_dir": str(bundle)})
    assert payload["exit_status"] == 0
    assert payload["result"]["verified"] is True


def test_the_stdio_loop_writes_one_response_per_line():
    stdin = StringIO(
        json.dumps(INITIALIZE) + "\n"
        + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/list"}) + "\n"
    )
    stdout = StringIO()
    assert server.serve(stdin, stdout) == 0
    lines = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    assert [line["id"] for line in lines] == [1, 5]


@pytest.mark.parametrize("tool_name", sorted(CLI_FLAGS))
def test_every_tool_has_a_description_and_a_title(tool_name):
    tool = server.TOOLS_BY_NAME[tool_name]
    assert tool["title"]
    assert len(tool["description"]) > 20
