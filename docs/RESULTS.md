# Reproducible results: six-policy comparison (seeds 1-30)

Everything here comes from one command, run on the code in this branch:

~~~bash
sentinel compare --seeds $(seq 1 30) --steps 20 --jsonl > results/compare_seeds1-30_steps20.jsonl
~~~

Raw output: [`results/compare_seeds1-30_steps20.jsonl`](../results/compare_seeds1-30_steps20.jsonl) (11,777 records: 180 run summaries, 1 experiment summary, the rest events). Defaults used: 64 nodes, depth 8, branching factor 3, 20 steps, 10,000 sign-flip permutations. Six policies against Static Decoy, paired by seed.

## What was found

| Comparison vs Static Decoy | Result (30 paired seeds) |
|---|---|
| Adaptive (the SENTINEL heuristic) | **No measurable difference on any metric.** All raw and Holm-adjusted p-values are 1.0. Mean paired difference in deepest level reached: -0.033 (95% CI -0.269 to +0.202). |
| Greedy, Random Walk | No significant difference on any metric. |
| BFS, DFS | Reach a shallower deepest level: mean -0.8 levels (95% CI -0.94 to -0.66), Holm-adjusted p = 0.003. |
| All policies | Identical nodes created, nodes visited, steps, interaction rate and step-budget use (paired differences exactly 0). |

## Negative and null findings (stated plainly)

1. **The Adaptive heuristic did not change how the scripted explorer spent its 20-step budget, compared with the non-adaptive Static Decoy control, on these metrics and settings.** This is a null result for the current hypothesis, not a confirmation.
2. Nodes visited, steps and interaction rate do not differ between any policies. With a fixed 20-step budget and a fixed graph, these metrics cannot separate the policies. They are weak discriminators in this setup.
3. The only significant differences (BFS and DFS reach less depth than Static Decoy) show the metrics respond to traversal order. They say nothing about deception working.
4. The six scripted profiles and the policies were written by the same author, so results may reflect shared design assumptions.

## Reproducing

~~~bash
python -m pip install -e ".[dev]"
python scripts/check_reproducibility.py
~~~

The script re-runs the command and compares it with the stored file. Verified on this branch: all 11,777 records are identical except `elapsed_ms`, which depends on the host and is excluded. The workflow runs the same check when CI runs; the run recorded here is local.

## Verified status of this branch

The suite and the checks below ran locally on the commits named, and the same suite runs in CI:
run [53124594867](https://github.com/zopair/SENTINEL/actions/runs/53124594867) on `d62a1f4` passed
the `tests` job and all four containment jobs.

- `pytest`: **707 passed, 0 failed, 0 skipped** on Python 3.10.12 (pytest 9.2.0,
  hypothesis 6.168.5), local run.
- `scripts/check_reproducibility.py`: **passed**, reporting "11777 records identical to
  results/compare_seeds1-30_steps20.jsonl (excluding elapsed_ms)"; the same step passed in CI.
- `python scripts/verify_gen2_bundle.py --allow-unanchored`: **proven** for all four bundles under
  `artifacts/gen2-observations/`; the second verifier returns `not_proven` for the same four, which
  is its documented answer for schema 2.1. Both verifiers ran on fresh bundles in CI.
- `python -m sentinel.cli agent-containment-verify`: **verified** for the bubblewrap, podman and
  docker-userns-remap bundles; the rootful-docker bundle reports the single expected failure
  (`separate_user_namespace`) it was produced to record.
- `python scripts/inventory.py --check`: **matches**, so the counts in
  [PROJECT_INVENTORY.md](PROJECT_INVENTORY.md) are the tree's. CI caught a stale version of this
  document on the first head; the cause and the fix are in the acceptance report.
- `bandit -r sentinel`: **0 issues** over 12,280 lines, 0 `nosec` markers.
- The full acceptance record, including what was not executed and why, is
  [SENTINEL_REPAIR_AND_ACCEPTANCE_REPORT.md](../SENTINEL_REPAIR_AND_ACCEPTANCE_REPORT.md).
