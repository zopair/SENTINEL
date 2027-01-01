# Security audit: SENTINEL at `5827278`

Branch `p8/security-audit`, cut from `5827278aaa579bdb514bf3a317d5e174a04dd249` (the accepted
B-07 documentation head). `main` is `f7ab04f8edac31d46040651c859ffe06b4e08b15`, untouched. No merge,
no tag, no release, no paid service, no new operational dependency. AEGIS and NEXVITA untouched;
historical evidence and its fingerprints unchanged; the approved A–F specification not reopened.

Scope: the whole repository as it stands on that head — the containment harness and broker, the
evidence recorder and verifier (both generations), the witness and independent recorder, the
verification scripts and the CI workflow.

Every finding below has the command or the file and line that shows it, the fix, and the test that
fails against the code before the fix. Where something was found and not fixed, it says so and why.

---

## 1. Findings

| # | Severity | Finding | Where | Fixed |
|---|---|---|---|---|
| 1 | **High** | Ed25519 accepts a small-order public key, the identity point included. With A = identity, `R + kA = R` for every k, so a signature whose R is sB verifies for **any** message. Whoever chooses the key a bundle names can sign arbitrary events with a key nobody holds. | `verifier_v2/ed25519.py`, `verify()` | yes |
| 2 | **High** | `scripts/verify_gen2_bundle_v2.py` declared `--allow-unanchored` and then ignored it: it always read the supervisor and policy keys out of the bundle's own `provenance.json`. A bundle that names its own key verified as `proven`. The flag's own help text says "reproducibility only", and no output line said which mode had run. | `scripts/verify_gen2_bundle_v2.py:90-97` | yes |
| 3 | Medium | Evidence bundles were written `0644` in a `0755` directory. Any other user on the machine could read a run's observations, its policy and the peer-credential records about the sandbox. | `sentinel/containment/recorder.py`, `write_bundle()` | yes |
| 4 | Medium | The independent recorder's socket read until a newline with no cap (one peer could make it buffer without limit), `json.loads` ran on whatever arrived (a malformed line raised out of the loop and killed the recorder), and no record said which process connected. | `sentinel/containment/independent_recorder.py`, `_serve()` | yes |
| 5 | Low | Starting the recorder with `spawn` from a `python -c` or stdin `__main__` fails: spawn re-imports the parent's main module, which does not exist on disk. It is a usability limit of `spawn`, not a vulnerability. | `sentinel/containment/independent_recorder.py`, `start()` | no — documented |
| 6 | Info | CI verifies bundles against the keys inside them (`--allow-unanchored`), because CI has no out-of-band copy of a per-run key. That is a consistency check, not an authorship check. | `.github/workflows/tests.yml` | no — by design, now labelled |

## 2. Evidence, fix and test, finding by finding

### Finding 1 — a signature under a key nobody holds

**Evidence.** `python -m pytest tests/test_signature_hardening.py -o addopts="" -q` against the
unfixed code:

```
2 failed, 2 passed in 0.31s
FAILED test_the_identity_key_cannot_be_used_to_sign_anything
FAILED test_a_small_order_public_key_is_rejected_even_for_a_matching_message
```

The first test builds the identity public key (`y = 1`, sign bit 0), picks `s = 7`, sets
`R = 7B`, and asserts that `verify(b"an event that nobody signed", R || s, identity)` is `False`.
Before the fix it returned `True`.

**Why it matters here.** `verify_bundle` takes the supervisor's public key as an argument, so the
library is only as strong as the caller's key source — and finding 2 shows the script was taking it
from the bundle. Together they were a forgery path: craft a bundle, name the identity point as the
supervisor key, sign nothing.

**Fix.** `verifier_v2/ed25519.py` rejects a small-order A or R, as RFC 8032 section 5.1.7 asks.

**Test.** `tests/test_signature_hardening.py`: `4 passed in 0.12s`, including two tests that an
honest signature still verifies and that a non-canonical scalar is still refused.

### Finding 2 — the verifier asked the bundle who wrote it

**Evidence.** `scripts/verify_gen2_bundle_v2.py` had `--allow-unanchored` in its parser and then
read `provenance.json` unconditionally; the flag was never consulted. The help text already said
"reproducibility only", which means the behaviour and the documentation disagreed.

**Fix.** Anchors come from `--supervisor-key` (and `--policy-key`), or from the bundle only when
`--allow-unanchored` is passed. Without either, the script exits 2 with a message that says what
each mode proves. The JSON result gains `"anchors": "supplied" | "from-bundle"`, so a reader of the
record cannot mistake one for the other. The four CI invocations already passed
`--allow-unanchored`, so no job changed behaviour.

**Test.** `tests/test_anchor_provenance.py`: `3 passed in 1.52s` — the flag is required, it is
recorded, and a supplied key is recorded as supplied.

### Finding 3 — evidence readable by every user on the machine

**Evidence.** A bundle built by the normal path listed:

```
activation_manifest.json 0o644
events.jsonl             0o644
keys.json                0o644
manifest.json            0o644
policy.json              0o644
provenance.json          0o644
run_manifest.json        0o644
dir                      0o755
```

**Fix.** `write_bundle()` creates the directory `0700` and tightens every file to `0600`, including
`manifest.json`, which is written last and therefore needed a second pass. Content and hashes are
untouched: the four published bundles are unchanged and still verify.

**Test.** `tests/test_bundle_permissions.py`: `2 passed in 0.20s`.

### Finding 4 — the recorder accepted anything, and died on a bad line

**Evidence.** In `_serve()`, the read loop was `while b"\n" not in buffer: buffer.extend(chunk)` with
no bound; `json.loads` ran outside a `try`; and the accept loop captured no peer identity.

**Fix.** A 64 KiB line cap (`MAX_LINE_BYTES`) with an `{"error": "oversize"}` answer; malformed JSON
answered with `{"error": "malformed"}` while the recorder keeps its log and stays alive; peer pid
and uid read from `SO_PEERCRED` and stored on every record, so a record can be attributed to a
process rather than to "someone".

**Test.** `tests/test_recorder_socket_hardening.py`: `3 passed in 15.35s` — a malformed line leaves
the recorder alive and the next event recorded, an oversize line is refused with nothing buffered,
and every record carries the peer's uid and pid.

## 3. What was found and not fixed

**Finding 5, `spawn` from an interactive main.** `multiprocessing.get_context("spawn")` re-imports
the parent's `__main__` module. Started from a file or a module it works, which is how the tests and
any real caller start it; started from `python -c` or stdin it raises. Fixing it would mean moving
the recorder into a module entry point and documenting a different start contract. It is a
usability limit, not a security one, and it is recorded here rather than patched in a way that
changes the start contract at the end of an audit.

**Finding 6, CI anchors.** CI cannot hold a per-run key from outside the bundle, so the four
containment jobs verify with `--allow-unanchored`. That is now visible in the result
(`"anchors": "from-bundle"`) instead of implicit. Closing it needs a key delivered out of band,
which is the same external requirement B-06 and B-07 recorded.

## 4. Residual risk, stated plainly

- The supervisor is the trust root. A supervisor that fabricates a whole run before anything is
  recorded is not detectable by this system, and no fix in this branch changes that.
- A verifier given its public keys by the same party that wrote the bundle is checking internal
  consistency. Finding 2 made that explicit; it did not and cannot make it independent.
- The independent recorder is started by the supervisor, runs as the same user and can be stopped or
  overwritten by it. Findings 4 and 5 harden its socket and its start path; neither makes it
  independent.
- The pure-Python Ed25519 is not constant-time. A local attacker who can measure signing or
  verification timing against the same process could in principle learn about the scalar. This is
  inherent to a pure-Python implementation and is a documented limit, not a defect introduced here.
- Denial of service by the supervisor against its own run is not a threat this design resists: the
  party that owns the run can stop it.

## 5. Tests and CI

The four fix commits' tests, run on their own:

```
pytest tests/test_signature_hardening.py tests/test_anchor_provenance.py tests/test_bundle_permissions.py tests/test_recorder_socket_hardening.py -o addopts="" -q
12 passed
```

The full suite and the CI run for the final head, with per-job conclusions and the test count from
the log, are in the delivery message: a full local run now takes longer than the tool window I run
in, so the CI log is the authoritative count for this branch.

## 6. Verdict

**The project is sound within its declared limits, and the four findings that could be fixed were
fixed and are pinned by tests.** Nothing in this audit changes what the project claims about
independence: the supervisor is still the trust root, the recorder is still not independent of it,
and no property grade moved.

The two findings that remain open are a usability limit of `spawn` and the absence of an
out-of-band key in CI; both are recorded, neither is hidden, and the second is the same external
requirement the closure report already lists.

What an enterprise reader should take from this: the evidence path now refuses a degenerate signing
key, refuses to verify a bundle against keys it chose for itself unless it says so, keeps its
evidence off other users' screens, and attributes every recorder entry to a process. Those are real
improvements, and they are the kind that a reviewer can re-run rather than take on trust.
