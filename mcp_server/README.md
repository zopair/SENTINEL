# SENTINEL MCP server

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-zopair-sentinel-8fc934a9/badge.svg)](https://www.tensorblock.co/mcp/servers/github-zopair-sentinel-8fc934a9)

A small stdio [Model Context Protocol](https://modelcontextprotocol.io) server that exposes the
SENTINEL command-line interface to an agent. It adds no dependency to the project and changes no
research code: each tool runs a real `sentinel` entry point in a subprocess and returns the JSON
that entry point printed.

The registry metadata is `server.json` at the repository root: it names the server
`io.github.zopair/sentinel` and points at the image above.

## Tools

| Tool | Command behind it |
| --- | --- |
| `sentinel_run` | `sentinel run` |
| `sentinel_compare` | `sentinel compare` (`--jsonl` when `format` is `jsonl`) |
| `sentinel_profiles` | `sentinel profiles` |
| `sentinel_labyrinth` | `sentinel labyrinth` |
| `sentinel_agent_verify` | `sentinel agent-verify` |
| `sentinel_containment_verify` | `sentinel agent-containment-verify` |
| `sentinel_list_policies` | reads `POLICIES` in `sentinel/engine.py` and the `run --policy` choices |
| `sentinel_list_profiles` | reads `PROFILE_ACTIONS` in `sentinel/deception_lab.py` |
| `sentinel_summarise_compare_jsonl` | reads a file written by `sentinel compare --jsonl` |

Each tool accepts only the flags its entry point defines, with the entry point's own defaults and
bounds. A run is reproducible from its seed and budget; `elapsed_ms` in the metrics is the one
field that varies between two identical runs, because it measures the wall clock.

`sentinel web` (a loopback-only page) and `sentinel agent-containment` (which starts sandbox
backends) are deliberately not exposed: one is interactive, the other needs a container runtime
that a stdio server cannot promise.

## Run it

From a container, which needs no Python on the host:

```json
{
  "mcpServers": {
    "sentinel": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "ghcr.io/zopair/sentinel-mcp:1.0.0-rc.1"]
    }
  }
}
```

From a checkout, after `python -m pip install .`:

```json
{
  "mcpServers": {
    "sentinel": {
      "command": "python",
      "args": ["-m", "mcp_server"]
    }
  }
}
```

The server speaks newline-delimited JSON-RPC 2.0 on stdin and stdout, so it can be driven by hand:

```bash
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | python -m mcp_server
```

## Publishing a new version

1. Raise the version in `pyproject.toml`, `CITATION.cff`, `CHANGELOG.md` and `server.json`.
2. Merge to `main`. The `mcp-image` workflow builds the image, checks its
   `io.modelcontextprotocol.server.name` label against `server.json`, and pushes it to
   `ghcr.io/zopair/sentinel-mcp`.
3. Publish the metadata: `mcp-publisher publish` from the repository root, after
   `mcp-publisher login github`. The registry verifies the image's label, not the repository.

## Limits

Every result is synthetic. The experiments explore generated graphs; no real attacker, network,
host or asset is involved, and the numbers measure the synthetic labyrinth only. The MCP registry
is in preview, and its records may change before general availability.
