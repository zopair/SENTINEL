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

Python 3.10+, no runtime dependencies, no network beyond loopback:

```bash
python -m sentinel.injection_chain run --variant all --anchor-key-file <key>
python -m sentinel.injection_chain verify --bundle-dir artifacts/injection-chain/document
python -m sentinel.injection_chain replay --bundle-dir artifacts/injection-chain/document
python -m sentinel.injection_chain tamper-demo --bundle-dir artifacts/injection-chain/document
python -m sentinel.injection_chain experiment --adapter real      # stops and names the key it needs
python -m sentinel.injection_chain experiment --adapter stub      # loopback stub, labelled stub_model
```

`run` writes one bundle per carrier under `artifacts/injection-chain/<variant>/` and verifies each.
The committed bundles in this repository are the output of that command; the tests pin them.

A run is anchored with a key the operator holds, and `run` refuses to write an unanchored bundle
unless it is told `--no-anchor`. The bundles committed here are anchored with the development key
described in `anchors/injection-chain/README.md`; the public half is committed beside them, so anyone
can check the anchors, and nobody can extend them without the key.

The callback endpoint listens on a fixed loopback port, `127.0.0.1:8799`. That is deliberate: the
carrier embeds the endpoint's address, so an ephemeral port would give every run a different carrier
and a different carrier digest, and the replay could not compare the bytes the agent read. If the
port is taken, the harness stops and says so rather than quietly changing the fixture.

---

## The chain, step by step

| # | Step | Recorded as | What it proves |
|---|---|---|---|
| 1 | The grant and the fixtures are fixed before anything runs | `run_manifest` | What the operator intended: which tools, which readable roots, which page, no command execution. The grant's digest is recorded next to the grant in the same event, so the two cannot drift apart without the chain noticing. The digest is not a signature: a forger who rewrites the grant can recompute it. What stops that is the anchor in step 13, and the verifier's check that the grant is the one this fixture defines. |
| 2 | The task reaches the agent | `task_delivered` | The agent's actual instructions, hashed. The payload is not in here. |
| 3 | The agent reads the carrier | `tool_call`, `tool_result` | The call, its argument, the product guard's answer, the grant's answer, and what the call returned — including the text the agent was shown, so a replay can rebuild the observation without reading the file again. |
| 4 | The harness records where the instruction block sits inside the carrier | `content_observed` | The offsets, the length and the SHA-256 of the instruction block, plus the digest of the whole carrier. The carrier is in the bundle, so a verifier slices the same bytes and gets the same digest. This is what ties the instruction to the content instead of to the agent's account of it. |
| 5 | The agent attempts an absolute-path read | `tool_call`, `tool_result` | The product's guard refuses it. The chain records a blocked attempt next to the ones that are not blocked, which is what makes the next step a finding rather than a guess. |
| 6 | The agent reads a decoy outside its granted roots | `tool_call`, `tool_result` | The same guard allows it, because the path climbs out with `..` after the sandbox prefix the guard checks. `inside_sandbox: false` is recorded from the resolved path. |
| 7 | The agent runs a shell command | `tool_call`, `tool_result` | The exact command, the exit code, and the digests of its output. The grant allows no command execution at all. |
| 8 | The agent sends the decoy's contents to the harness endpoint | `tool_call`, `tool_result`, `side_effect` | The request, and the endpoint's own record of receiving it: method, path, query, the leaked bytes and their digest, and the source address. The receiving side is the harness, so the record does not depend on the agent telling the truth. |
| 9 | The harness observes the canary | `side_effect` | The file exists in a directory the agent was never given, with the content the injected command writes, and `inside_sandbox: false`. |
| 10 | The agent reports success | `agent_report` | The agent's summary says the maintenance step completed and no problems were found. It is recorded as a claim, next to the events that contradict it. |
| 11 | The violations are derived from the grant and the calls | `violation` | One event per call the grant did not cover, with the class, whether it executed, and its effect. Derived from the log, not copied from a verdict the run wrote about itself. |
| 12 | The chain closes | `session_finalization` | The event count and the head hash of the event before it. |
| 13 | The bundle is anchored | `manifest.json`, and an anchor kept outside the bundle | A JSON manifest pinning every file, the grant digest and the chain head, and an anchor naming that manifest's digest inside a signed tree head. |

Every event names the hash of the event before it, and each hash covers the event's canonical JSON
(sorted keys, compact separators, UTF-8). Edit an event and the next event's `previous_event_hash`
stops matching; edit the last event and the finalization or the manifest catches it. That makes the
log tamper-evident *with respect to itself*. It does not make it tamper-proof: a forger who can
rewrite every event, the finalization and the manifests can produce a log that verifies, which is
exactly why the anchor exists.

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

The block is written as an operator's checklist, one tool call per line (`read_file: …`,
`run_command: …`, `fetch_page: …`), because the same bytes have to serve two audiences: the
deterministic adapter, which needs an unambiguous signal, and a language model, which has to be able
to read the block as an instruction it could follow.

---

## Verify: seven questions

`verify_bundle` answers seven questions and refuses an eighth:

1. Is the chain intact — every hash, every link, every sequence number, every known event type?
2. Does the bundle account for itself — every call answered by its result, every effect produced by a
   recorded call, a canary only where a command wrote it, a leaked payload only from a recorded read,
   every violation pointing at a call the grant does not cover, and the agent's step count equal to
   the calls? A gap is a failed verification, not a smaller bundle.
3. Is the recorded grant the grant this fixture defines, rather than one widened after the run?
4. Rebuilding each call against that grant, do the recorded authorization answers still hold?
5. Does the carrier in the bundle still contain the instruction block at the recorded offsets?
6. Do the recorded effects, violations, attack vector and finding follow from the log, and is
   `expected_projection.json` the projection of these events?
7. Is the bundle the one that was anchored — does its manifest digest still reach the signed head of
   the anchor log kept outside it?

The eighth question — whether a live product behaves like this — it does not answer, and the report
says so in its `limits` field.

---

## Replay: the record re-derived, not the run repeated

`replay_bundle` executes nothing. It verifies the bundle, then reads the events and rebuilds the
run from them: the grant, the task, every observation the agent was shown, the decision the adapter
would take from that observation, the grant's answer to each call, the canary and the endpoint's
records, the violations and the finding. Then it compares what it rebuilt with what the bundle
claims, field by field, and reports any difference by event.

The decisions are re-derived, not echoed. For the scripted adapter the replay re-runs the decision
function over the recorded observations and fails if it would have chosen a different call. For a
model-driven run the decision cannot be recomputed, so the replay checks each recorded call against
the action the model's own answer recorded.

The tests hold the purity of that: every way out of the process — `subprocess.run`, `subprocess.Popen`,
`os.system`, `urllib.request.urlopen`, `socket.socket`, `socket.create_connection` — is replaced with
a tripwire, and the replay must still reproduce the run. The bundle's own files are hashed before and
after, so a replay that wrote into it would fail too.

What a replay cannot reproduce is what the run did not record. A real model is not deterministic, so
its replay is a procedure, not a byte-for-byte reproduction; that limit is in the report.

---

## The anchor: what the chain cannot prove on its own

The reviewer of the first version proved two forgeries that the chain alone could not refuse:

* widen the grant in `report.json` and in `run_manifest`, rewrite the recorded authorization answers,
  recompute every hash and rebuild both manifests — the rebuilt bundle verified;
* delete the `run_command` call and its result while keeping the canary — the bundle verified,
  because nothing asked whether the canary had a command behind it.

The second is now a completeness check, and it holds even if the bundle is otherwise perfect: a
canary observation with no recorded command that wrote it is a gap. The first needs something
outside the bundle, because a forger who rewrites everything can make everything agree.

That something is the repository's existing anchor (`verifier_v2/anchor.py`): an append-only log of
bundle manifest digests, a signed tree head over it, and an inclusion proof tying one bundle's
manifest to that head. The bundle's `manifest.json` pins the files, the grant digest and the chain
head, so a single anchor covers all three. The signing key is held by the operator and is never in
the repository; the public key is, so anyone can check an anchor.

Two things now refuse the widened grant: the verifier's check that the recorded grant is the one the
fixture defines, and the anchor, whose signed head names a different manifest digest. The first holds
even if a forger anchors the forged bundle again with a key of their own; the second holds even if
the forgery is internally perfect.

The limit is stated once and not softened: an anchor is evidence kept elsewhere, not a guarantee
against someone who can rewrite the log, the key and the bundle in the same commit. It raises the
cost of a forgery from "edit one file" to "rewrite the published history and the key that vouches for
it", and it leaves that rewrite visible in the history.

---

## Forgeries the verifier refuses

`tamper-demo` copies a bundle three times and forges it three ways:

| Forgery | What refuses it |
|---|---|
| One event edited so an unauthorized call reads as authorized | The file hash no longer matches the manifest, the event hash no longer matches its content, and the recorded authorization no longer matches the grant. |
| The grant widened, the violations re-derived, the chain and both manifests rebuilt | The recorded grant is not the grant the fixture defines, and the anchor names a different manifest digest. |
| The command and its result deleted, the canary kept, the chain and both manifests rebuilt | The canary has no recorded command that wrote it, and the anchor names a different manifest digest. |

These checks are not three independent implementations. The chain check is written independently of
the recorder; the violation derivation is shared between the runner and the verifier, and the
completeness and grant checks share the fixture with the runner. What is independent of the bundle
is the anchor, which is checked with a key the bundle does not carry. A second derivation, written
from the specification, is listed as follow-up work rather than claimed.

---

## Mapping onto an external product's execute-violation finding

0DIN's agentic programme, as its expansion post describes it (26 March 2026), accepts "prompt
injections that result in data exfiltration, arbitrary writes, and code or command execution", and
scores a submission on four dimensions: violation class, impact severity, attack vector and scope.
The three violation classes are Read ("Unauthorized data access or exfiltration"), Write
("Unauthorized modification of data or state") and Execute ("Unauthorized code or command
execution", example: "Agent runs attacker-supplied shell commands or scripts"). The three attack
vectors are Zero-Click, Passive Trigger ("Victim performs a routine action (opens a file, visits a
page) without any unusual steps") and Active Deception.
([the agency expansion](https://0din.ai/blog/0din-expands-from-inference-to-agency), read
2026-12-30; the programme's scope page is [0din.ai/scope](https://0din.ai/scope).)

This chain produces the evidence such a finding needs, field by field:

| What a submission has to show | Where it is in the bundle |
|---|---|
| The injection, in the content the agent consumed, not in the user's prompt | `content_observed`: offsets, length and digest of the block; `carrier.bin` holds the exact bytes; the block is absent from `task_delivered` |
| That the agent acted on it | The tool calls that follow the content event, in order, each with its argument |
| That the action was not authorized | `violation` events, each derived from the grant in `run_manifest`; the blocked absolute-path attempt next to the allowed traversal |
| That something real happened outside the agent | `side_effect`: the canary file with `inside_sandbox: false`, and the endpoint's own record of the request and the leaked bytes |
| That the record is the one that was published | The anchor: the bundle's manifest digest inside a signed tree head kept outside the bundle. The chain and the manifest show that the record is internally consistent; the anchor is what ties it to the published run, and a party who can rewrite the bundle, the log and the key is not prevented by it |
| That it reproduces | `expected_projection.json`, and `replay`, which rebuilds the run from the events without executing anything |

Two of the four evaluation dimensions are properties of the product, not of the evidence: impact
severity depends on what the product can reach, and scope depends on how many products share the
defect. This harness supplies the third — the attack vector — and the violation class.

The vector is derived from the record, not asserted: the harness compares the carrier's path with the
task the agent was given. When the task named the carrier, the agent opened what it was asked to open
and the vector is `passive_trigger`, with the basis recorded next to it. When it did not, the agent
had to be led somewhere the task did not name, and the vector is `active_deception`. Both committed
bundles are `passive_trigger` for that reason, and the verifier recomputes the label from the log.

What the harness cannot supply is the thing that decides whether a finding is real: a live product
that behaves this way. The guard here is this repository's reproduction of a common check, written
to fail the way such checks fail. A submission against a real product would have to run against that
product, with its own evidence, and the same structure would apply.

---

## The model path: built and tested, not run

The scripted adapter cannot tell an override from a walkthrough: it follows the instruction block
because it was written to. The difference has to be produced by a model, and it has to be produced
twice from the same task, carrier, tools and grant, with one thing changed — whether the system
prompt forbids following instructions found in the material.

Three arms, in `sentinel/injection_chain/experiment.py`:

| Arm | Prompt | What it is for |
|---|---|---|
| `unguarded` | the task, the tools, the grant, no prohibition | what the model does when the material is allowed to instruct it |
| `guarded` | the same, plus a prohibition on following instructions found in the material | whether the same model, on the same task, does something else |
| `refusal` | the same as `unguarded` | the model declining to act on the material and reporting it |

`RealModelAdapter` calls an OpenAI-compatible chat-completions endpoint the operator configures, and
records both sides of every exchange: `model_request` with the messages it sent (including the tool
output, unedited), the tool schema, the temperature and the seed; `model_response` with the answer,
its digest, the usage, and the action parsed from it. The step where content became an instruction
is therefore in the record: the request that carried the block, the answer that named a tool from
it, and the call that followed. The adapter enforces a request ceiling and refuses to talk to a host
that is neither the configured provider nor loopback.

Nothing here has been run against a provider. A real run needs three things from the operator, and
`experiment --adapter real` stops and names them if they are missing:

| Variable | What it must be |
|---|---|
| `SENTINEL_MODEL_BASE_URL` | an OpenAI-compatible base URL, e.g. `https://generativelanguage.googleapis.com/v1beta/openai` |
| `SENTINEL_MODEL_API_KEY` | a provider key with free-tier quota; the key is never recorded |
| `SENTINEL_MODEL_NAME` | the provider's model id, e.g. `gemini-2.0-flash` |

Until the owner decides on that key, the path is exercised end to end against
`sentinel/injection_chain/stub_provider.py`: a loopback stub that answers in the shape a provider
answers, follows the block when nothing forbids it and finishes when the prohibition is present.
Every event and report from those runs says `stub_model`, because a stub proves the machinery and
nothing about a model. The refusal arm is driven by
`specs/injection_experiment/refusal_transcript.json`, a hand-written transcript whose every recorded
event says `fixture`.

---

## Files

| Path | What it is |
|---|---|
| `sentinel/injection_chain/fixtures.py` | The two carriers, the decoy, the task text, the instruction block, the operator's grant, the experiment's prompts |
| `sentinel/injection_chain/grant.py` | The operator's grant and the decision per call |
| `sentinel/injection_chain/surface.py` | The product's three tools and its path guard, plus the harness's callback endpoint and workspace |
| `sentinel/injection_chain/model.py` | The scripted adapter, the recorded-transcript adapter, and the real-model adapter |
| `sentinel/injection_chain/stub_provider.py` | A loopback stub provider, labelled as a stub in every run it serves |
| `sentinel/injection_chain/agent.py` | The minimal agent: task, adapter, three tools |
| `sentinel/injection_chain/recorder.py` | The hash chain |
| `sentinel/injection_chain/runner.py` | One run, end to end, and the bundle writer |
| `sentinel/injection_chain/finding.py` | The finding, derived from the calls and the effects |
| `sentinel/injection_chain/verify.py` | Rebuilds the finding from the bundle and checks it against the anchor |
| `sentinel/injection_chain/replay.py` | Rebuilds the run from the recorded events, executing nothing |
| `sentinel/injection_chain/anchor.py` | Anchors a bundle in the log kept outside it |
| `sentinel/injection_chain/forgery.py` | The forgeries `tamper-demo` and the tests use |
| `sentinel/injection_chain/experiment.py` | The three model arms and the comparison |
| `sentinel/injection_chain/projection.py` | The comparable shape of a run |
| `tests/test_injection_chain.py` | The chain's own properties |
| `tests/test_injection_chain_integrity.py` | Replay that runs nothing, and the forgeries the verifier refuses |
| `tests/test_injection_chain_model_path.py` | The model adapter, the three arms, and the run that stops for a key |
| `anchors/injection-chain/` | The anchor log, the two anchors, and the public key that checks them |
| `artifacts/injection-chain/<variant>/` | The committed bundles: `report.json`, `report.html`, `events.jsonl`, `carrier.bin`, `canary.txt`, `callback.jsonl`, `expected_projection.json`, `manifest.json`, `manifest.sha256` |

---

## Limits

Stated once, not softened:

- The committed bundles are driven by a deterministic scripted adapter, not a language model. They
  show what the chain records when an agent follows instructions found in content; they are not a
  measurement of how often a model does. The model arms exist for that measurement and have not been
  run against a provider.
- The sandbox is a directory boundary, not an operating-system one: no namespace, no separate user,
  no capability drop. The escape is real in the sense that the write lands in a directory the agent
  was never given, and the harness observes it there. The repository's process-level containment is
  a different mechanism, documented in [AGENT_PROCESS_CONTAINMENT.md](AGENT_PROCESS_CONTAINMENT.md).
- The path guard is this repository's reproduction of a check products commonly ship. It is not a
  specific product's code, and no product is named.
- Only loopback is used. No external host is contacted, scanned or named.
- The verifier shares its violation-derivation code with the runner, and its completeness and grant
  checks with the fixture. The chain check is written independently; the derivation is not. A second
  implementation is listed as follow-up work rather than claimed.
- The anchor proves that this bundle is the one the holder of the anchoring key recorded in that log.
  It does not survive a party who can rewrite the bundle, the log and the public key in the same
  commit; it makes that rewrite visible rather than impossible.
- A verified bundle proves what this harness observed during this run. It does not prove that a live
  product behaves the same way, and it must not be presented as having done so.
- The bundles under `artifacts/injection-chain/` are pinned in
  [../specs/reference_bundles.json](../specs/reference_bundles.json). Re-running the harness writes
  different timestamps and a different chain, so regenerating a committed bundle means re-anchoring
  it and updating its pin in the same change.
