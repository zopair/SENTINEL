"""Re-run the published comparison and check it matches results/ (elapsed_ms excluded: host-dependent)."""
import json, subprocess, sys

REF = "results/compare_seeds1-30_steps20.jsonl"
CMD = [sys.executable, "-m", "sentinel.cli", "compare", "--seeds", *map(str, range(1, 31)), "--steps", "20", "--jsonl"]


def norm(lines):
    out = []
    for line in lines:
        if not line.strip():
            continue
        d = json.loads(line)
        d.get("metrics", {}).pop("elapsed_ms", None)
        out.append(d)
    return out


new = norm(subprocess.run(CMD, check=True, capture_output=True, text=True).stdout.splitlines())
ref = norm(open(REF, encoding="utf-8").read().splitlines())
if new == ref:
    print(f"OK: {len(new)} records identical to {REF} (excluding elapsed_ms)")
else:
    print("MISMATCH vs", REF)
    sys.exit(1)
