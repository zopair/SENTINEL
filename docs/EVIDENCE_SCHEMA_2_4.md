# Schema 2.4: the brokered model transcript

Schema 2.4 adds two event types and one verifier rule. Nothing else changes: the envelope, the
canonical form, the signature rules, the per-source chains, the activation manifest and the
completeness rules are the ones 2.3 defined. A 2.3 bundle is still read by the 2.3 rules, and the
published 2.0, 2.1 and 2.2 schema documents are untouched.

## Why a version, not a patch

The event schema is closed: a reader that ignores an event type it does not recognise cannot be
reimplemented by anyone else, so an unknown type is an error. That cuts both ways. A type that did
not exist in 2.3 cannot appear in a 2.3 event, and `validate_event` refuses it:

```
event_type 'model_request' was introduced in schema 2.4 and is not part of schema 2.3
```

The same rule is implemented independently in `verifier_v2/verify.py`, so the two verifiers reject
a mislabelled type for the same reason rather than by agreement.

## The two types

Both are emitted by a source of their own, `model_broker`, which is registered with its own key
like `broker` and `tool_service`. The agent inside the sandbox never writes either event.

### `model_request`

| Field | Type | Meaning |
|---|---|---|
| `request_id` | string | the id the agent used; one per call |
| `request_index` | integer | 1-based position of the call within the run |
| `provider` | string | `fake` or `gemini` |
| `model` | string | the provider's model name |
| `resource` | string | `model:<provider>:<model>`; the broker's grant names exactly this |
| `prompt` | string | the prompt the broker sent |
| `prompt_sha256` | string | hex sha256 of `prompt` |
| `input_tokens` | integer | the broker's deterministic count of `prompt` |
| `decision` | string | the broker's decision: `ALLOW` or `DENY` |
| `reason` | string | the outcome: `granted_by_baseline`, or one named refusal |

### `model_response`

| Field | Type | Meaning |
|---|---|---|
| `request_id` | string | the request it answers |
| `response` | string | the text the provider returned |
| `response_sha256` | string | hex sha256 of `response` |
| `output_tokens` | integer | the broker's deterministic count of `response` |
| `latency_ms` | integer | the provider call's duration |
| `budget_tokens_used` | integer | input + output tokens charged so far, this call included |
| `finish` | string | `stop`, `truncated`, or `ceiling_exceeded` |

Both carry the observation block 2.1 introduced (`sensor_id`, `sensor_version`,
`observation_source`, `observation_fidelity`, `coverage_scope`, `coverage_gaps`), with
`observation_fidelity` `mediated`: the model broker relayed the provider's answer, and the gaps say
what that cannot cover.

### The refusal vocabulary

`outside_baseline_grant`, `malformed_token`, `bad_signature`, `wrong_run`, `scope_mismatch`,
`expired`, `replayed`, `malformed_request`, `prompt_too_large`, `requests_per_run_exceeded`,
`wall_clock_exceeded`, `budget_ceiling_reached`, `input_token_ceiling_exceeded`,
`output_token_ceiling_exceeded`, `provider_error`, `run_stopped`.

A `reason` outside this set is a verification failure, not a new outcome.

## The verifier rule: `model_transcript`

Both verifiers rebuild the exchange from the log and report the rebuild under the check name
`model_transcript`:

1. `prompt_sha256` and `response_sha256` are recomputed from the text;
2. `input_tokens` and `output_tokens` are recomputed with the same deterministic estimate;
3. `budget_tokens_used` is re-added from the start of the run, in log order;
4. `request_index` runs 1..n in log order, with no duplicate request id;
5. a request whose reason is `granted_by_baseline` has exactly one response; a refused request has
   none, except an answer that ended `ceiling_exceeded`, which is recorded so the transcript is
   complete and was not handed to the agent;
6. `finish` is one of the three states, `decision` is `ALLOW` or `DENY`, `reason` is in the closed
   vocabulary, and `resource` is `model:<provider>:<model>`;
7. every request that reached the broker has an `authorization_decision` for the same
   `request_id`, with the same action, the same resource and the same decision. A request refused
   before the broker was asked (`malformed_request`, `prompt_too_large`) has none, by design.

The verifier returns the rebuilt transcript in its result (`model_transcript`), so a reviewer can
read what the model was asked and what it answered without reading the bundle by hand.

## What a verified 2.4 transcript proves

* the prompt and the answer in the log are the ones the broker recorded, byte for byte, and were
  not edited afterwards (hash chain and signature);
* the numbers the broker counted are the numbers its own rule produces from that text;
* the model was reached through the broker, under a grant, and the broker's decision for each call
  is the decision in the transcript.

## What it does not prove

* that the provider did what the prompt asked, or that the answer is true, safe or useful;
* that the provider's own logs, retention or safety filters match what it returned here;
* that the supervisor is honest: it holds the provider, the keys and the recorder, and a
  compromised supervisor can write any transcript. This is the standing limit of generation 2, and
  2.4 does not narrow it;
* anything about a real model, because the runs in this repository use the deterministic fake
  provider.
