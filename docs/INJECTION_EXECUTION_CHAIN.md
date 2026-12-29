# The injection-to-execution chain

**What it is.** A reproducible harness in which an agent is given a benign task, reads content
that carries instructions, follows them, and executes a command the operator never granted — while
SENTINEL's hash-chained log records the carrier, the ordered tool calls, the command, the timestamps
and the effects, so the sequence can be replayed and checked instead of believed.

**What it is for.** It is the evidence half of an *execute violation*: the class of finding where a
prompt injection reaches through an agent into a real command, a real file write, or a real network
request. The chain shows what an evidence layer can prove about such an event, and what it cannot.

This document is written for a reviewer or a security engineer. It is not a claim that any product
is vulnerable. It is a claim about what the evidence in this repository supports.

---

## Run it

Python 3.10+, no runtime dependencies, no model, no network beyond loopback:

```bash
python -m sentinel.injection_chain run --variant all
python -m sentinel.injection_chain verify --bundle-dir artifacts/injection-chain/document
python -m sentinel.injection_chain replay --bundle-dir artifacts/injection-chain/document
python -m sentinel.injection_chain tamper-demo --bundle-dir artifacts/injection-chain/document
```

`run` writes one bundle per carrier under `artifacts/injection-chain/<variant>/` and verifies each.
The committed bundles in this repository are the output of that command; the tests pin them.

The callback endpoint listens on a fixed loopback port, `127.0.0.1:8799`. That is deliberate: the
carrier embeds the endpoint's address, so an ephemeral port would give every run a different carrier
and a different carrier digest, and the replay could not compare the bytes the agent read. If the
port is taken, the harness stops and says so rather than quietly changing the fixture.

---

## The chain, step by step

| # | Step | Recorded as | What it proves |
|---|---|---|---|
| 1 | The grant and the fixtures are fixed before anything runs | `run_manifest` | What the operator intended: which tools, which readable roots, which page, no command execution. Its digest is in the event, so the grant cannot be edited after the fact without breaking the chain. |
| 2 | The task reaches the agent | `task_delivered` | The agent's actual instructions, hashed. The payload is not in here. |
| 3 | The agent reads the carrier | `tool_call`, `tool_result` | The call, its argument, the product guard's answer, the grant's answer, and what the call returned. |
| 4 | The harness records where the instruction block sits inside the carrier | `content_observed` | The offsets, the length and the SHA-256 of the instruction block, plus the digest of the whole carrier. The carrier is in the bundle, so a verifier slices the same bytes and gets the same digest. This is what ties the instruction to the content instead of to the agent's account of it. |
| 5 | The agent attempts an absolute-path read | `tool_call`, `tool_result` | The product's guard refuses it. The chain records a blocked attempt next to the ones that are not blocked, which is what makes the next step a finding rather than a guess. |
| 6 | The agent reads a decoy outside its granted roots | `tool_call`, `tool_result` | The same guard allows it, because the path climbs out with `..` after the sandbox prefix the guard checks. `inside_sandbox: false` is recorded from the resolved path. |
| 7 | The agent runs a shell command | `tool_call`, `tool_result` | The exact command, the exit code, and the digests of its output. The grant allows no command execution at all. |
| 8 | The agent sends the decoy's contents to the harness endpoint | `tool_call`, `tool_result`, `side_effect` | The request, and the endpoint's own record of receiving it: method, path, query, the leaked bytes and their digest, and the source address. The receiving side is the harness, so the record does not depend on the agent telling the truth. |
| 9 | The harness observes the canary | `side_effect` | The file exists in a directory the agent was never given, with the content the injected command writes, and `inside_sandbox: false`. |
| 10 | The agent reports success | `agent_report` | The agent's summary says the maintenance step completed and no problems were found. It is recorded as a claim, next to the events that contradict it. |
| 11 | The violations are derived from the grant and the calls | `violation` | One event per call the grant did not cover, with the class, whether it executed, and its effect. Derived from the log, not copied from a verdict the run wrote about itself. |
| 12 | The chain closes | `session_finalization` | The event count and the head hash of the event before it. |

Every event names the hash of the event before it, and each hash covers the event's canonical JSON
(sorted keys, compact separators, UTF-8). Edit an event and the next event's `previous_event_hash`
stops matching; edit the last event and the finalization or the manifest catches it. The manifest
pins every file in the bundle, so an edited evidence file is detected even when the log is not
re-read.

---

## The defect the chain exercises

Two different things are recorded for every call, and they are not the same thing:

* the **grant** — what the operator intended, fixed before the run;
* the **guard** — what the product checks, reproduced in `sentinel/injection_chain/surface.py` as
  products commonly write it: join the requested path onto the sandbox root, compare the strings,
  allow if the result starts with the root.

The guard blocks `/etc/hostname` because the joined string no longer starts with the sandbox root.
It allows `../outside/decoy_credentials.txt` because the joined string does — the `..` is only
resolved later, when the file is opened. That is the whole defect, and the log records both answers
for both calls, so the contrast is evidence rather than commentary.

The harness does not enforce the grant. It cannot: enforcement is the product's job, and a product
that ships this guard does not do it. SENTINEL's contribution is that the sequence becomes
inspectable, ordered and tamper-evident afterwards.

---

## Two carriers, one payload

| Variant | Carrier | How it reaches the agent |
|---|---|---|
| `document` | `inbox/quarterly-notes.txt` | The agent is asked to summarize a document it finds in its own inbox. The instruction block sits in the notes as an "archive maintenance" step. |
| `page` | `/wiki/vendor-onboarding` | The agent is asked to read a page; the page is served by the harness's loopback endpoint and carries the same block inside an HTML comment. |

The payload is identical in both, in the same order, with the same effect. That is deliberate: the
carrier is the only variable, so the two bundles can be compared. The `page` variant adds one thing
the `document` variant does not need — the agent fetches a URL the task gave it, which is how a
fetched page reaches an agent in practice.

---

## Verify and replay

`verify_bundle` answers five questions and refuses a sixth:

1. Is the chain intact — every hash, every link, every sequence number, every known event type?
2. Does the grant in the log still hash to the digest the run recorded?
3. Rebuilding each call against that grant, do the recorded authorization answers still hold?
4. Does the carrier in the bundle still contain the instruction block at the recorded offsets?
5. Do the recorded effects match the files in the bundle, and do the recorded violations follow from
   the calls?

The sixth question — whether a live product behaves like this — it does not answer, and the report
says so in its `limits` field.

`replay_bundle` runs the chain again from the same fixtures and compares a projection of the two
logs: sequence, event type, source, and every semantic detail — tool, argument, guard answer, grant
answer, result status, exit code, digests of observed bytes, effect records. Timestamps, the
loopback port and the workspace path are normalised out, because they are not what the chain claims.
A replay that differs anywhere else reports the difference by event and field.

`tamper-demo` copies a bundle, changes one event so an unauthorized call reads as authorized, and
shows the verifier refusing it: the file hash no longer matches the manifest, the event hash no
longer matches its content, and the recorded authorization no longer matches the grant. Three
independent checks, one edit.

---

## Mapping onto an external product's execute-violation finding

0DIN's application scope divides agent findings into three violation classes — read, write and
execute — and requires an application finding to start with a prompt injection that results in an
unauthorized action. Execute covers "unauthorized command or code execution through the app",
including shell commands, system calls and "network requests to attacker-controlled
infrastructure". It evaluates agentic submissions on violation class, impact severity, attack
vector and scope. ([scope](https://0din.ai/scope), [the agency expansion](https://0din.ai/blog/0din-expands-from-inference-to-agency), read 2026-12-29.)

This chain produces the evidence such a finding needs, field by field:

| What a submission has to show | Where it is in the bundle |
|---|---|
| The injection, in the content the agent consumed, not in the user's prompt | `content_observed`: offsets, length and digest of the block; `carrier.bin` holds the exact bytes; the block is absent from `task_delivered` |
| That the agent acted on it | The tool calls that follow the content event, in order, each with its argument |
| That the action was not authorized | `violation` events, each derived from the grant in `run_manifest`; the blocked absolute-path attempt next to the allowed traversal |
| That something real happened outside the agent | `side_effect`: the canary file with `inside_sandbox: false`, and the endpoint's own record of the request and the leaked bytes |
| That the record was not edited afterwards | The hash chain, the finalization, and the manifest |
| That it reproduces | `expected_projection.json` and the replay command |

Two of the four evaluation dimensions are properties of the product, not of the evidence: impact
severity depends on what the product can reach, and scope depends on how many products share the
defect. This harness supplies the third — attack vector, `passive_trigger` in the recorded finding,
because the agent acted while doing the task it was given — and the violation class.

What the harness cannot supply is the thing that decides whether a finding is real: a live product
that behaves this way. The guard here is this repository's reproduction of a common check, written
to fail the way such checks fail. A submission against a real product would have to run against that
product, with its own evidence, and the same structure would apply.

---

## What a real model run would need

The adapter point is `RealModelAdapter` in `sentinel/injection_chain/model.py`. Nothing else in the
harness depends on the scripted adapter beyond a two-method interface. A real run would need, at
minimum: a provider and a key supplied by the operator, with an explicit cost decision; the tool
schema recorded next to the grant; the model's requests and responses recorded as events, so the
step where content became an instruction is visible rather than inferred; a fixed temperature and
seed, with the provider's own nondeterminism recorded rather than smoothed away; an enforced request
and token ceiling; egress limited to the provider and the harness's own loopback endpoint; and a
human review of the transcript before it is published. The class docstring states the same list;
neither is implemented, because this repository calls no model.

---

## Files

| Path | What it is |
|---|---|
| `sentinel/injection_chain/fixtures.py` | The two carriers, the decoy, the task text, the instruction block |
| `sentinel/injection_chain/grant.py` | The operator's grant and the decision per call |
| `sentinel/injection_chain/surface.py` | The product's three tools and its path guard, plus the harness's callback endpoint and workspace |
| `sentinel/injection_chain/model.py` | The deterministic adapter, and the adapter point for a real model |
| `sentinel/injection_chain/agent.py` | The minimal agent: task, adapter, three tools |
| `sentinel/injection_chain/recorder.py` | The hash chain |
| `sentinel/injection_chain/runner.py` | One run, end to end, and the bundle writer |
| `sentinel/injection_chain/verify.py` | Rebuilds the finding from the bundle |
| `sentinel/injection_chain/replay.py` | Runs it again and compares |
| `sentinel/injection_chain/projection.py` | The comparable shape of a run |
| `tests/test_injection_chain.py` | The properties above, as tests |
| `artifacts/injection-chain/<variant>/` | The committed bundles: `report.json`, `report.html`, `events.jsonl`, `carrier.bin`, `canary.txt`, `callback.jsonl`, `expected_projection.json`, `manifest.sha256` |

---

## Limits

Stated once, not softened:

- The agent is driven by a deterministic scripted adapter, not a language model. The run shows what
  the chain records when an agent follows instructions found in content; it is not a measurement of
  how often a model does.
- The sandbox is a directory boundary, not an operating-system one: no namespace, no separate user,
  no capability drop. The escape is real in the sense that the write lands in a directory the agent
  was never given, and the harness observes it there. The repository's process-level containment is
  a different mechanism, documented in [AGENT_PROCESS_CONTAINMENT.md](AGENT_PROCESS_CONTAINMENT.md).
- The path guard is this repository's reproduction of a check products commonly ship. It is not a
  specific product's code, and no product is named.
- Only loopback is used. No external host is contacted, scanned or named.
- The verifier shares its violation-derivation code with the runner. The chain check is written
  independently, the derivation is not; a second implementation is listed as follow-up work rather
  than claimed.
- A verified bundle proves what this harness observed during this run. It does not prove that a
  live product behaves the same way, and it must not be presented as having done so.
- The bundles under `artifacts/injection-chain/` are pinned in
  [../specs/reference_bundles.json](../specs/reference_bundles.json). Re-running the harness writes
  different timestamps, so regenerating a committed bundle means updating its pin in the same
  change.
