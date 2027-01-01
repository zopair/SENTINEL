# The MCP server: what it actually does

> **What this document is.** The real scope of `mcp_server/`, written so that a
> reader, a registry reviewer or an auditor can see what the server can and cannot
> do without reading the code. It is not a security boundary: the server runs the
> repository's own command line on the machine it is started on.

## Transport and dependencies

| Property | Value |
|---|---|
| Transport | stdio (JSON-RPC 2.0 on stdin and stdout) |
| Network listener | none |
| Runtime dependencies | none beyond the standard library |
| Protocol versions accepted | 2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05 |
| Server name and version | `sentinel-mcp`, `1.0.0-rc.1` (kept equal to `pyproject.toml` and `CITATION.cff` by a test) |
| Subprocess timeout | 900 seconds per call |
| JSONL read cap | 50 MB |

## The nine tools, and what each one runs

Every tool that does work maps to an entry point that already exists in
`sentinel/cli.py` and runs it in a subprocess. The server does not recompute,
adjust or reinterpret a number the research code produced.

| Tool | Runs | What it is for |
|---|---|---|
| `sentinel_run` | `sentinel run` | One bounded, seeded synthetic run of the deception lab |
| `sentinel_compare` | `sentinel compare` | The matched multi-seed policy comparison |
| `sentinel_profiles` | `sentinel profiles` | The scripted agent profiles over a seed list |
| `sentinel_labyrinth` | `sentinel labyrinth` | The scripted labyrinth actions |
| `sentinel_agent_verify` | `sentinel agent-verify --evidence-dir` | Rebuilds the verdict for an agent-deviation bundle |
| `sentinel_containment_verify` | `sentinel agent-containment-verify --evidence-dir` | Rebuilds the verdict for a containment bundle |
| `sentinel_list_policies` | nothing; reads `sentinel/engine.py` | The policy names and their limits |
| `sentinel_list_profiles` | nothing; reads `sentinel/deception_lab.py` | The profile names and the actions each one may take |
| `sentinel_summarise_compare_jsonl` | nothing; reads a results file the CLI wrote | A summary of a `compare --jsonl` output the caller already has |

## What it can do

- Run the synthetic experiments the repository defines, with their declared bounds
  (nodes, depth, branching factor, steps, seeds), and return the JSON the CLI printed.
- Verify an evidence directory that already exists on the same machine, using the
  same verifier the command line uses. The verdict returned is the verifier's.
- List the policy and profile vocabularies the library defines.

## What it cannot do

- It cannot reach the network, fetch a bundle, or upload one. There is no network
  client in the server and no listener.
- It cannot sign, anchor or create evidence. It has no key and no writer.
- It cannot verify a bundle it was not given a path to, and it does not cache a
  verdict: each call runs the verifier again.
- It cannot change a verdict. The two verify tools return the CLI's own output; the
  summary tool reshapes a file the CLI wrote and adds no judgment of its own.
- It is not a sandbox for the command line it starts. The subprocess runs with the
  permissions of the user who started the server, and the containment experiments
  are the part that isolates an agent process, not the server.

## Images

The published image is `ghcr.io/zopair/sentinel-mcp`, named in `server.json`. The
workflow that publishes it (`.github/workflows/mcp-image.yml`) pins every action to a
commit SHA, refuses to push a version tag that already exists in the registry, and
pushes `sha-<full commit>` beside the version tag. The pushed digest is recorded in
the workflow run summary. When the exact tree matters, cite the digest or the
`sha-` tag, not the version tag: the version tag is published once and is not moved.

The image carries the label `io.modelcontextprotocol.server.name`, which the
workflow checks against `server.json` before pushing, because that label is the
ownership proof the registry checks.
