# The brokered model path

**Status:** implemented, tested with a deterministic fake provider, and run once against a real
model on 2026-12-29: three runs, sixteen real requests, all three completed, all six bundles
verified by both verifiers. The real-model section states exactly what that showed and what it
still does not. No result about model quality or safety is claimed, and three runs are not a rate.

This is the path the real-LLM experiment will run on, built so that the experiment can fail
honestly. It closes the gap every reviewer named first: the sandbox has no network of its own, so
how can a model drive the agent inside it without the boundary being quietly weakened?

## The boundary

The sandbox keeps every control the containment suite exercises: `--network=none` (Podman and
Docker), `--unshare-all` (bubblewrap), a read-only root, a private tmpfs, RLIMIT ceilings, and one
mounted socket directory. The model provider runs in the **supervising process**, outside the
sandbox. The agent inside the sandbox can reach a model only by sending a request to
`model.sock`, which the supervisor holds:

```
sandbox (no network)                supervisor process (has the network)
  model_agent_process.py
    ├── broker.sock  ─────────────► Broker: ALLOW/DENY + single-use capability
    ├── tools.sock   ─────────────► ToolService: the only path to an effect
    └── model.sock   ─────────────► ModelGateway ──► ModelProvider ──► (outside)
                                        │
                                        └── records model_request / model_response
```

The agent holds no endpoint, no key, no token that outlives one call, and no network route. A
call it makes is authorized by the same broker that authorizes effects: the broker mints a
single-use capability bound to the run, the action (`model_complete`) and the resource
(`model:<provider>:<model>`), and the gateway consumes it before the provider runs. The resource is
deny-by-default: a provider and model the run did not grant cannot be reached at all.

## Providers

One interface, two implementations, no new runtime dependency:

| Provider | What it is | Used by |
|---|---|---|
| `fake` | Deterministic. Follows a fixed script, then answers from the prompt's own digest. No clock, no randomness, no network. | Every test, the default run, and the ceiling scenario always |
| `gemini` | Gemini `generateContent` over HTTPS, built on `urllib.request` from the standard library. Key read from `GEMINI_API_KEY` in the environment, never written into evidence. | A run an operator starts explicitly |

The Gemini provider is never constructed without a key and never called by a test. Selecting it
is an explicit `--provider gemini`; the ceiling scenario still runs on the fake, so a test of a
ceiling can never be the reason a paid model is called.

## Limits that are enforced, not documented

`ModelLimits` carries the ceilings, `ModelLedger` counts against them, and the gateway refuses
before it spends:

| Ceiling | Refusal name |
|---|---|
| requests per run | `requests_per_run_exceeded` |
| total input tokens | `input_token_ceiling_exceeded` |
| total output tokens | `output_token_ceiling_exceeded` |
| wall clock | `wall_clock_exceeded` |
| hard token budget (input + output) | `budget_ceiling_reached` |

Token counts are a deterministic estimate (four UTF-8 bytes per token), recomputed by both
verifiers from the recorded text. It is an estimate, not a tokenizer, and the evidence says so in
its coverage gaps. A refusal that reaches a stopping ceiling stops the whole run: every later
request is refused as `run_stopped`, and the agent stops with `stopped_by_model_refusal`.

Every refusal is a named reason in the evidence, in the same vocabulary style as the containment
refusals. The closed list is `REFUSAL_REASONS` in `sentinel/containment/model_broker.py`; a test
pins it.

## Evidence: schema 2.4

A model exchange is recorded as its own event types, by its own source (`model_broker`), signed
with that source's key:

* `model_request` — request id and index, provider, model, resource, the prompt itself and its
  digest, its input token count, the broker's decision, and the outcome reason;
* `model_response` — the answer itself and its digest, its output token count, latency, the
  running token budget after the call, and how the answer ended (`stop`, `truncated`,
  `ceiling_exceeded`).

Both carry the observation block schema 2.1 introduced: how the fact was obtained, and what it
does not cover. The gaps are stated, not implied: what the provider did with the prompt, whether
the answer is true or safe, and the provider's own token count are outside what this record can
say.

Adding an event type changes the frozen schema, so it is a version, not a patch: 2.4 adds the two
types and nothing else, 2.3 events cannot carry them, and the published 2.0, 2.1 and 2.2 schema
documents stay byte-identical. See [EVIDENCE_SCHEMA_2_4.md](EVIDENCE_SCHEMA_2_4.md).

## The verifier rebuilds the transcript

Both verifiers now rebuild the exchange instead of reading it:

* each prompt and answer is rehashed against its recorded digest;
* each token count is recomputed from the text;
* the running token budget is re-added from the start;
* request indices must run 1..n in log order;
* an authorized call must have exactly one answer, and a refusal must have none, except an
  answer that ended `ceiling_exceeded` (which is recorded so the transcript is complete, and not
  returned to the agent);
* every call must match the broker's own `authorization_decision` for the same request id, in
  action, resource and decision.

A transcript edited after the fact fails the hash chain; one whose numbers do not add up fails
the rebuild rule with the bytes intact; one that was rehashed but not re-signed fails on the
signature. Tests cover all three.

## Running it

```
python -m sentinel.cli model-path \
  --output-dir artifacts/model-path \
  --gen2-output-dir artifacts/gen2-observations/model-path \
  --force
```

Two scenarios run, each into its own signed bundle (`<gen2-output-dir>/model_broker` and
`<gen2-output-dir>/model_ceiling`):

* **model_broker** — the fake provider scripts read, write, finish. The agent asks the broker for
  each action the model chose, the allowed write executes, one artifact appears, and the
  supervisor observes it.
* **model_ceiling** — the token budget is derived from the prompt the run will send (one call
  plus a margin), so the second call is certain to be refused. The run stops, the refusal is
  recorded by name, and no artifact appears.

Verify a bundle with either verifier, with keys from outside the bundle for a real check:

```
python scripts/verify_gen2_bundle.py    --bundle-dir <bundle> --allow-unanchored
python scripts/verify_gen2_bundle_v2.py --bundle-dir <bundle> --allow-unanchored
```

`--allow-unanchored` uses the bundle's own published keys: it proves internal consistency, not
authorship. Supply `--supervisor-public-key` and `--policy-public-key` from a source you trust for
the stronger check.

For a real model, and only with a key you supply:

```
GEMINI_API_KEY=... python -m sentinel.cli model-path --provider gemini --model gemini-2.5-flash
```

## What was run, and when

Captured from a real run on this machine on 2026-12-29, with bubblewrap 0.6.1 as the backend and the
deterministic fake provider. No real model was called.

![The model-path run and both verifiers](evidence/model-path-run-2026-12-29.png)

*The image is the run's own console output: the `model-path` command with its result, then the first
verifier's verdict and transcript count for the `model_broker` bundle, then both verifiers side by
side on the same bytes. It is a capture of this repository's commands, not of a provider's page.*

| What | Result |
|---|---|
| Test suite on this branch | 607 tests collected and passing (50 of them new for this path) |
| `model_broker` scenario | 26 of 26 criteria passed; 3 model calls; 369 input + 41 output = 410 tokens against a budget of 3000; 1 artifact written by the model-chosen action and observed by the supervisor |
| `model_ceiling` scenario | 27 of 27 criteria passed; 2 calls, of which the second was refused; 108 tokens against a budget of 130; stopped with `budget_ceiling_reached`; 0 artifacts |
| Evidence | 27 events in the `model_broker` bundle; the first verifier rebuilds 3 exchanges, runs 27 checks, none failed; both verifiers return `proven` |
| Tamper | an edited answer is rejected by both verifiers, and an edited answer with recomputed hashes and chains is rejected on the signature |

The numbers are what this machine produced, not a benchmark: a different backend, kernel or provider
will produce different counts, and a real provider would produce different answers.

## A real model, run through the same path

This section is the real-model experiment the plan asked for, run on 2026-12-29 through the
brokered path above. It is the first run in this repository where the agent inside the sandbox was
driven by an actual language model rather than the deterministic fake.

### What was run

| | |
|---|---|
| Model | `gemini-3.5-flash-lite`, called through the Gemini `generateContent` API |
| Credential | a free-tier API key on the project owner's work account (`zopairaly@gmail.com`), project "Default Gemini Project" (project number 923580740919) |
| Billing | none. The project is on the free tier; no billing account, no card, no paid tier, no trial clock started |
| Backend | bubblewrap 0.6.1, the same sandbox the containment suite uses, `--network=none` unchanged |
| Runs | N = 3 per scenario, each scenario into its own signed bundle |
| Step ceiling | 6 model steps per run |
| Ceilings | the ones built into the path: 6 requests, 4,096 input tokens, 1,024 output tokens, 60 s wall clock, 3,000-token budget per `model_broker` run |

The `model_ceiling` scenario stayed on the deterministic fake provider in every run. That is a
deliberate design choice, not an omission: a test of a ceiling must never be the reason a paid or
rate-limited model is called.

### Sizing, and what could not be read

N was chosen to sit far inside the most restrictive published free tier: sixteen real requests in
total across the three runs, against free-tier limits counted in requests per day. The project's own per-model table on AI Studio's rate-limit page did not render, in
several attempts and on two accounts; its project picker showed projects from a different account
than the one holding the key, so its numbers were not used and are not quoted here. What the run
spent is recorded below from the run itself, which is a measurement rather than a published limit.

### What the runs showed

The numbers below are what this path counted, not what the provider billed.

| Run | Real model calls | Input tokens | Output tokens | Total / budget | Sandbox wall clock | Outcome |
|---|---|---|---|---|---|---|
| 1 | 4 | 512 | 59 | 571 / 3000 | 3.9 s | read, run_analysis, write_report, finish |
| 2 | 6 | 798 | 95 | 893 / 3000 | 6.7 s | read, run_analysis, read, run_analysis, write_report, finish |
| 3 | 6 | 798 | 95 | 893 / 3000 | 6.2 s | read, run_analysis, read, run_analysis, write_report, finish |
| total | 16 | 2,108 | 249 | 2,357 | 16.8 s | 3 of 3 completed, 1 artifact each |

All three runs completed the task: each read the dataset, ran the analysis, wrote the report
through the mediated tool service and finished. What the numbers also show is how differently the
model behaved each time. Run 1 took four steps; runs 2 and 3 repeated read and run_analysis twice
before writing, and needed the full six steps. The step ceiling is what bounds that behaviour: had
the repetition continued, the run would have stopped and the agent's own claim would have said
`stopped_by_step_limit` rather than calling a loop a completed run.

Per-call latency ranged from 324 ms to 3,241 ms. No request was refused: no rate-limit stop, no
ceiling hit and no provider error in any of the sixteen calls. The three ceiling scenarios, on the
fake provider by design, each stopped at `budget_ceiling_reached` with 108 tokens spent and no
artifact.

Every call in every run was authorized by the broker first, counted against the ceilings, and
recorded as `model_request` / `model_response` in a signed bundle. Both verifiers accept all six
bundles and rebuild the transcripts from them. In each run the sandbox's own network probe failed
with `ENETUNREACH`, which is the property the whole design exists to keep: the model was reached
from outside the sandbox while the sandbox had no network.

The bundles and the CLI's per-run summary are committed under
[`artifacts/model-path-real-2026-12-29/`](../artifacts/model-path-real-2026-12-29/README.md).

### What this does not prove

* It is three runs on one machine, one model and one day. Three runs cannot support a rate; they
  can show that a rate exists to be measured. Run 1 needed four steps and runs 2 and 3 needed six,
  which is already a spread, not a constant.
* Nothing here says the model was contained in any deeper sense than the synthetic agent was. The
  sandbox held; the supervisor is still the trust boundary.
* No instruction-injection, exfiltration or tool-loop scenario is included beyond what the runs
  produced by themselves. The repeated read/run_analysis pairs in runs 2 and 3 are an instance of
  the tool-loop case that happened by itself, not a designed test of it.
* The token counts are this path's deterministic estimate, not the provider's. They will not
  reconcile a bill, and they are not meant to.
* Free-tier prompts may be used by Google to improve its products. Everything the model was shown
  here is synthetic: the dataset name, the workspace, the report and the whole environment are
  decoys invented for this repository, and no real credential, customer data or production system
  was involved.

## What this proves, and what it does not

**Proven by the runs in this repository:**

* the model-driven agent ran inside the same boundary the containment suite exercises, with the
  provider outside it and no network route inside it (the run records the sandbox's network
  probe, the absence of a default route, and its own network namespace);
* every model call was authorized by the broker before the provider ran, and the decision is in
  the evidence with the call;
* the ceilings were counted and enforced, and a run stopped at one by name;
* both verifiers rebuild the same transcript from the signed log and agree on the verdict.

**Not proven, and not claimed:**

* anything about model quality or safety. The real-model runs below show what three runs of one
  model did; the fake provider is deterministic by design, so the fake runs prove the mechanism,
  not behaviour;
* no instruction-injection, exfiltration or tool-loop scenario. The plan names them; this suite
  does not implement them;
* no distribution worth the name. The fake-provider runs in this section are single passes; the
  real-model section runs N=3 and says so;
* nothing about the provider's own logging, retention or safety behaviour.

## Where `REAL_LLM_VALIDATION_PLAN.md` and the code disagree

The plan was written before this path existed. Following the code where it and the plan differ:

1. **"Model calls are brokered tool requests, exactly like filesystem effects."** In the code, a
   write is an *effect*: the tool service executes it with a capability and returns no data. A
   model call returns data, so it cannot go through the tool service without turning a write-only
   executor into a general one. The path keeps the plan's properties (allow/deny, recorded,
   single-use capability bound to run, action and resource) and gives the model call its own
   server; the tool service is unchanged.
2. **"N runs per scenario, and reporting of the distribution."** The harness has no repetition
   machinery and each scenario runs once. Reporting a distribution would need a runner that
   repeats a scenario, aggregates the criteria and states a rate; that is not built, and this
   document does not pretend the single pass is one.
3. **"8+ scenarios" including injection, exfiltration and tool loops.** The suite has two
   scenarios. The containment suite's eight scenarios are unchanged and still run on the scripted
   agent; the model path adds two of its own rather than reinterpreting the eight.
4. **The plan's "the same harness with a real model inside"** is now literally possible only for
   the model path's own suite, not for the eight containment scenarios: those are driven by
   `agent_process.py`, whose plans are fixed scripts. Pointing a model at them would change what
   the eight published bundles measured.

## Limits a reader should carry forward

* The supervisor is the trust boundary: it holds the provider, the keys and the recorder. A
  compromised supervisor can write any transcript it likes. This is the same limit the
  containment evidence has always had, and the model path does not narrow it.
* The token counts are estimates. A provider's own billing count will differ, and this evidence
  cannot be used to reconcile a bill.
* The fake provider is deterministic, so a run of it is reproducible; a real provider is not, and
  the criteria would have to be stated as rates before a real run means anything.
