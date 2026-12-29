# Verify a SENTINEL bundle in 60 seconds

One workflow, end to end: the published browser verifier, the same verification on the command
line, and the exact values to compare so you can see the two are the same code. No account, no
upload, no service.

Everything below was run against the repository at commit `23367c3` before this document was
written; the values in step 4 are that run's real output, not an illustration.

## 1. Open the verifier (5 seconds)

<https://zopair.github.io/SENTINEL/verify/>

The page is static. The Python verifier runs in your browser through WebAssembly, and the bundle
you load is read from your disk and never leaves it.

## 2. Load the two published samples (15 seconds)

Click **Load the proven sample**, then **Load the not-proven sample**. Each button fetches one
bundle that is committed to this repository and runs the verifier over it:

| Button | Bundle | Schema | Verdict you should see |
|---|---|---|---|
| Proven sample | `artifacts/gen2/agent-process-containment-docker/` | 2.0 | `proven` |
| Not-proven sample | `artifacts/gen2-observations/agent-process-containment-docker/` | 2.1 | `not_proven` |

The second one is not a broken file. Its bytes are intact and it verifies; the verdict is
`not_proven` because the broker allowed four reads and no observation in that bundle records
whether they executed. The page shows the reason it stopped, in the verifier's own words.

The browser runs `scripts/verify_gen2_bundle_v2.py` from the deployment that served the page: it
fetches the verifier's own files from this site, so the code is the code at the commit that
published the page.

## 3. Run the same verification locally (30 seconds)

```bash
python -m pip install -e ".[dev]"

python scripts/verify_gen2_bundle_v2.py \
  --bundle-dir artifacts/gen2/agent-process-containment-docker \
  --allow-unanchored

python scripts/verify_gen2_bundle_v2.py \
  --bundle-dir artifacts/gen2-observations/agent-process-containment-docker \
  --allow-unanchored
```

`--allow-unanchored` is honest here: these two bundles are not anchored to a log outside
themselves, so the CLI would otherwise refuse to call the result final.

## 4. Compare the two runs (10 seconds)

The CLI prints JSON. Two fields are the ones to compare with the browser's result panel:

| Field | Proven sample | Not-proven sample |
|---|---|---|
| `v2_verdict` | `proven` | `not_proven` |
| `bundle_sha256.events.jsonl` | `20dd17db22379b0eac17bf1e3bf4af2e290a38a8f8a223262cf2f603e0cec00b` | `9f9a9436fb8e273c6fe793285a96ef3971e537297a4fcdbd19cd1f9acca2317a` |
| `verifier_sha256.v2` | `a9469320c622e18c50c1892320b6d22fd86be64f18d1e82a2e64f30139893fa9` | `a9469320c622e18c50c1892320b6d22fd86be64f18d1e82a2e64f30139893fa9` |

Same verdict, same bundle digest, same verifier digest. If any of the three differs between the
browser and your terminal, stop: one of the two did not run the code it claims to run.

## What a pass proves, and what it does not

**A pass proves** the bundle's bytes are intact under its own signed log, that the verifier rebuilt
the verdict from the events rather than from a summary, and that the recorded observations support
the claim under the verifier's published rules. That is internal integrity under the trust root the
bundle states.

**A pass does not prove:**

- **Authorship**, unless you supply a supervisor Ed25519 public key that came from outside the
  bundle. A key read out of the bundle is the bundle's word for itself.
- **Supervisor trust.** The supervisor holds the signing keys, makes the observations and writes the
  bundle, so the evidence is not independent of the party it is evidence against.
- **Process independence.** The broker and the tool service are threads inside the supervisor's
  process; the verifier reports that as `not_proven` and never folds it into the verdict.
- That nothing happened off the record. A read that never passes the observation path is invisible
  to the bundle.

The full list is in [WHAT_EVIDENCE_CAN_PROVE.md](WHAT_EVIDENCE_CAN_PROVE.md), and the four
properties with their current status are in the README section "Limits and the four properties".

## If the page cannot load the Python runtime

The browser verifier loads CPython for WebAssembly from a public CDN. On a restricted network that
request can fail. The page then says so in the status line, names the CDN as the cause, and tells
you the bundle was not touched, with the command to run the same check locally instead. Nothing is
uploaded in either case, and the local command in step 3 produces the same verdict.
