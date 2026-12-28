# Real-model run of the brokered model path, 2026-12-29

Six signed generation-2 bundles from one `sentinel model-path --provider gemini --runs 3` run:
`run-<i>/model_broker` drove the sandboxed agent with `gemini-3.5-flash-lite` on a free-tier key,
and `run-<i>/model_ceiling` ran the ceiling scenario on the deterministic fake provider, by design,
so a ceiling test can never spend a model call.

`summary.json` is the CLI's own per-run summary: calls, input and output tokens, budget, stop state
and artifacts.

Verify any bundle with either verifier, with keys from outside the bundle for a real check:

```
python scripts/verify_gen2_bundle.py    --bundle-dir <bundle> --allow-unanchored
python scripts/verify_gen2_bundle_v2.py --bundle-dir <bundle> --allow-unanchored
```

What these bundles prove, and what they do not, is stated in
[docs/REAL_MODEL_PATH.md](../../docs/REAL_MODEL_PATH.md). The short version: the exchange is
recorded and rebuildable, the ceilings were counted, and the sandbox had no network; nothing here
is a measurement of model quality, and three runs are not a rate.
