# ACS audit-record conformance suite

A runnable test suite for the audit-record family of the [OWASP GenAI Security
Project Agent Control Standard](https://owasp-genai-acs.org/docs/spec/conformance/)
(ACS) v0.1.0, release 0.1.6, and the run of it against SENTINEL's own committed
bundles in `artifacts/`.

The ACS specification defines an append-only audit chain: a Guardian writes one
`ContextEntry` per content-bearing step, each entry commits to its own content
and to the previous entry's hash, and the Guardian publishes the chain head on
every response so a later rewrite contradicts a head somebody may already hold
(`docs/spec/instrument/specification.md` §8.1, §8.2, §8.6). A wire-level test
can show that a deployment speaks JSON-RPC and honours an `ALLOW`. It cannot
tell you whether the record it leaves behind is worth anything six months
later. This suite tests the record and nothing else.

## What it asserts

Twelve assertions, each with the clause it comes from.

| id | assertion | source |
|---|---|---|
| `A1` | every record carries the fields the format requires, non-empty and correctly shaped; `previous_hash` is non-null on every record except the first | ACS §8.1, `context-entry.json` `required` |
| `A2` | a record that carries `request_hash` carries a digest of its own request content, and it recomputes as `sha256(JCS(params))` | ACS §8.1 SHOULD, §8.2, ACS-Audit profile (MUST) |
| `A2b` | the property `request_hash` exists for: edit the request content in place, leave the stored hashes alone, and the record's own hash must change | ACS §8.1 on why `request_hash` is needed |
| `A3a` | every record's hash recomputes from its content and its predecessor, across the whole sequence | ACS §8.2 chain hashing (normative) |
| `A3b` | one hash commits to the whole sequence, so there is one head to publish | ACS §8.6 chain head publication |
| `A4e` | an edited record is caught, and the failure names the position | ACS §8.6 integrity event |
| `A4d` | a deleted record is caught, and the failure names the position | ACS §8.6 (the rewrite the published head defeats) |
| `A4r` | a reordered record is caught, and the failure names the position | ACS §8.2 order commitment |
| `A5a` | an allowed authorisation is distinguishable from an executed effect from the record alone | ACS §6.4 decision honouring; `hooks.md` `toolCallResult` |
| `A5b` | an effect names the authorisation it belongs to, so the two can be joined without guessing | `hooks.md` `request_id_ref`: "the record is required because an unresolvable reference is evidence" |
| `A5c` | an execution with no observation is refused: no digest of what was produced, or no authorisation for its subject | `hooks.md` `toolCallResult`; ACS §8.6 |
| `A6` | when one party operates both ends, the result is INCONCLUSIVE, not PASS | Conformance Claim Template §2 (trust topology), §7; ACS §8.6 on the symmetric baseline |

`A6` is the claim template's trust topology block turned into a gate outcome.
ACS-Core's baseline integrity is HMAC-SHA256 under a per-session key both ends
hold, so "a valid HMAC shows that a holder of the session key produced the
message, not which holder". The template requires a claimant to say whether one
party operates both ends, and the suite refuses to return PASS when it does.
A signature that verifies does not upgrade the outcome.

## Outcomes

- **PASS** the record set satisfies the property.
- **FAIL** it does not, or the format has no field for it (`field-absent`).
- **INCONCLUSIVE** the evidence cannot settle it (`no-test`, `not-observed`,
  `not-established`, or the trust-topology gate).

INCONCLUSIVE is a result, not a soft failure. Where a format has no field for an
assertion, `A2`/`A5b` fail with `field-absent` and the property that field exists
to provide is measured separately (`A2b`), so a format gap is never reported as a
broken property, and a broken property is never hidden behind a format gap.

## Base commit

The branch is built on `a9febece5402842d68a6468a432b7c8b3082f950`, the tip of
`main` when the work started. The brief that asked for this work named `fac7430`;
that commit is two commits behind the tip (the explainer-video merge landed after
it), so it is stale. Every number in `REPORT.md` was produced against `a9febec`.

## Run it

```bash
# the suite against a canonical chain, and against six broken ones
python3 conformance/acs_audit/acs_audit.py selftest

# one bundle
python3 conformance/acs_audit/acs_audit.py run --bundle artifacts/gen2/agent-process-containment

# every bundle under artifacts/
python3 conformance/acs_audit/acs_audit.py run-all --root .

# the markdown report
python3 conformance/acs_audit/acs_audit.py report --root . > conformance/acs_audit/REPORT.md
```

Standard library only, Python 3.10 or newer. No third-party packages, no
network, and no import from the `sentinel` package: the suite must not borrow
the code it is checking.

Exit status is 1 when any assertion fails, so it can gate CI.

## Dialects

The suite reads two record dialects and asks the same questions of both.

### `acs` — native ACS ContextEntry records

`entries.jsonl`, one entry per line, plus two optional sidecars:

- `params.jsonl` — `{"step_id": ..., "params": {...}}`, the request params each
  entry commits to. Without it `A2` is INCONCLUSIVE (`no-test`) rather than PASS.
- `responses.jsonl` — `{"step_id": ..., "role": "authorisation"|"effect",
  "decision": ..., "executed": ..., "observed_digest": ..., "request_id_ref": ...}`,
  the decision and the effect each step produced. Without it `A5a`–`A5c` are
  INCONCLUSIVE.

Entry hashing is implemented exactly as §8.2 states:
`entry_hash = lowercase_hex(SHA-256(JCS(entry without entry_hash and
previous_hash) || previous_hash_bytes))`, with the empty byte string for the
first entry. `jcs.py` is the suite's own RFC 8785 canonicaliser.

### `sentinel-gen2` — SENTINEL evidence bundles

`events.jsonl` plus `keys.json`, `provenance.json`, `manifest.json` when present.

| family slot | SENTINEL field | native? |
|---|---|---|
| `entry_id` | `source` + `source_counter` (schema 2.x), `run_id` + `sequence` (1.0) | derived |
| `step_id` | `details.request_id` when the event type has one, else `run_id#sequence` | derived |
| `step_type` | `event_type` | native |
| `request_hash` | none: `event_hash` commits to `details` as part of the whole envelope | **absent** |
| `entry_hash` | `event_hash` = `sha256(canonical(event without event_hash and signature))` | native |
| `previous_hash` | `previous_event_hash`, per source in 2.x, per `run_id` in 1.0 | native |
| `decision` | `authorization_decision`, `policy_decision_request`, `read_authorization` | native |
| `effect` | `mediated_effect` (`executed`, `sha256`) | native |
| effect → authorisation reference | none | **absent** |

Three consequences, stated plainly:

1. The suite uses each generation's own chain rule, taken from
   `sentinel/containment/recorder.py` (2.x: one chain per source, global
   sequence) and `sentinel/legacy/verifier_v1.py` (1.0: one chain per `run_id`
   across every source). Whether one chain spans a session is `A3b`'s question,
   and the two generations answer it differently.
2. `A3a` recomputes SENTINEL's hash with SENTINEL's canonicalisation
   (sorted keys, tight separators), not JCS. The formula is the format's and the
   suite takes it as given; a hash formula the format does not use would be a
   different assertion, not a stricter one.
3. The suite holds the global `sequence` to the position the record occupies.
   SENTINEL's own verifier requires only that it strictly increases; requiring it
   to equal the position is the stricter reading of the same commitment. `A4`
   reports which rule caught what, so the two are never confused.

A bundle whose records are in neither dialect (for example
`artifacts/agent-deviation-proof`, which is the deviation-event format, not the
containment evidence format) is reported INCONCLUSIVE with `not-established`
rather than failed field by field.

## What this does not prove

- **It is not a conformance claim, and SENTINEL is not an ACS implementation.**
  SENTINEL has no Guardian, no JSON-RPC envelope, no handshake, no dispositions
  and no `ContextEntry`. It is a cyber-deception research lab whose evidence
  bundles happen to carry a signed, hash-chained record of a mediated run. The
  suite asks the audit-record questions of those records; a PASS says the
  property holds in that record set and nothing about ACS conformance.
- **No official ACS conformance suite exists.** `docs/spec/conformance.md` says
  so, and that "who verifies a conformance claim: nobody, in v0.1.6". This suite
  is not that suite and does not claim to be.
- **It does not check truth.** A record can satisfy all twelve assertions and be
  a faithful record of a run that proved nothing. `A6` is the assertion that
  keeps that visible.
- **The trust anchor question is not settled here.** The suite reads the anchor
  the bundle publishes. A verifier that accepts a bundle's own anchor is
  checking internal consistency, which is why `A6` returns INCONCLUSIVE for
  SENTINEL rather than PASS on 80 verifying signatures.
- **`jcs.py` is a small canonicaliser, not a certified one.** It handles what a
  `ContextEntry` holds, raises on anything it cannot serialise, and normalises
  the one exponent form where Python and ECMAScript disagree. It has not been
  run against the RFC 8785 test vectors.
- **`ed25519_verify.py` is an independent verifier, checked against the RFC 8032
  test vector and against all 80 signatures in the gen-2 bundle.** It verifies
  only; there is no signing path in the suite for bundle data.

## Files

| file | what it is |
|---|---|
| `acs_audit.py` | the suite: dialects, assertions, tamper harness, self-test, CLI |
| `jcs.py` | RFC 8785 canonicalisation |
| `ed25519_verify.py` | RFC 8032 verification, standard library only |
| `REPORT.md` | the run against `artifacts/`, generated by `acs_audit.py report` |

The suite's own self-test builds a canonical ACS chain by §8.2, checks that all
twelve assertions pass on it, and then checks that six broken chains (edited,
deleted, reordered, wrong `request_hash`, wrong `previous_hash`, missing field)
are each rejected. A suite that has never been shown to pass anything is not
evidence of anything.
