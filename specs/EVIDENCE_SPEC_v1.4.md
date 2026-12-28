# SENTINEL evidence specification, version 1.4

Status: **frozen**. This document supersedes 1.3 in one place only: it defines the **brokered
model transcript**, the record of a model call made through the broker on behalf of a sandboxed
agent, and the rule a verifier applies to it. Everything else is unchanged: a bundle is still
judged by the version its events declare, and no rule of 1.1, 1.2 or 1.3 is relaxed here.

Versions 1.0 to 1.3 are kept unchanged beside this one.

## 14. The brokered model transcript

A model call is not an effect and not a read. The provider runs outside the sandbox, the call is
authorized like any other mediated action, and the exchange has to be rebuildable from the log
without the agent's account of it. Schema 2.4 adds two event types for that, and this section
defines what a verifier does with them.

### 14.1 The two event types

Both are emitted by the source `model_broker`, which is registered with its own key like any other
source. The event types do not exist in schema 2.3 or earlier; a bundle of an earlier version that
carries one is invalid, and a verifier MUST reject it.

`model_request` carries, in `details`: `request_id`, `request_index`, `provider`, `model`,
`resource`, `prompt`, `prompt_sha256`, `input_tokens`, `decision`, `reason`.

`model_response` carries: `request_id`, `response`, `response_sha256`, `output_tokens`,
`latency_ms`, `budget_tokens_used`, `finish`.

Both carry the observation fields of section 3.4.

### 14.2 The vocabulary

`reason` MUST be `granted_by_baseline` or one of the named refusals: `outside_baseline_grant`,
`malformed_token`, `bad_signature`, `wrong_run`, `scope_mismatch`, `expired`, `replayed`,
`malformed_request`, `prompt_too_large`, `requests_per_run_exceeded`, `wall_clock_exceeded`,
`budget_ceiling_reached`, `input_token_ceiling_exceeded`, `output_token_ceiling_exceeded`,
`provider_error`, `run_stopped`. `decision` MUST be `ALLOW` or `DENY`. `finish` MUST be `stop`,
`truncated` or `ceiling_exceeded`.

### 14.3 The token count

`input_tokens` MUST equal `max(1, ceil(len(utf8(prompt)) / 4))`, and `output_tokens` MUST equal the
same function of `response`. This is a deterministic estimate, not a tokenizer; it is specified so
that two independent verifiers compute the same number, and the observation block MUST record that
the count is an estimate.

### 14.4 The rule

Given a bundle whose events include `model_request` or `model_response` events, a verifier:

1. MUST recompute `prompt_sha256` and `response_sha256` and reject a mismatch;
2. MUST recompute both token counts per 14.3 and reject a mismatch;
3. MUST re-add `budget_tokens_used` from the first call in log order and reject a mismatch;
4. MUST require `request_index` to run 1..n in log order with no duplicate `request_id`;
5. MUST require exactly one `model_response` for a request whose `reason` is
   `granted_by_baseline`, and none for a refused request, except that a request whose answer ended
   `ceiling_exceeded` MAY carry one;
6. MUST require `resource` to equal `model:<provider>:<model>`;
7. MUST require, for every request that reached the broker, an `authorization_decision` with the
   same `request_id`, `action` `model_complete`, the same `resource` and the same `decision`. A
   request refused before the broker was asked (`malformed_request`, `prompt_too_large`) has none,
   and MUST NOT be required to have one.

A bundle that fails any of these is **not_proven**, and the verifier names the rule it failed. The
verifier SHOULD return the rebuilt transcript — request id, prompt, decision, reason, answer — in
its result.

### 14.5 What a verified transcript proves

That the prompt and the answer in the log are the ones the broker recorded and were not altered
afterwards; that the numbers in the log are the numbers the specified rule produces from that text;
and that each call was authorized by the broker, whose decision is in the log beside it.

### 14.6 What it does not prove

Nothing about the provider's behaviour, its logging or the quality of the answer; nothing about a
model the run did not call; and nothing about an honest supervisor, which holds the provider, the
keys and the recorder, and can write any transcript it likes. Section 3.4's observation gaps carry
the same statement per event.
