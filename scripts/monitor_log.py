"""Compare a log against a head it published, and report a split view.

A log that shows one history to one observer and another history to another is the failure an
append-only log exists to make visible. Nothing inside a single bundle can catch it: only a
third party holding an older head can. This is that third party.

Usage:
  python scripts/monitor_log.py --log anchors/log.jsonl --head anchors/head-2.json
  python scripts/monitor_log.py --log anchors/log.jsonl --head-json '{"log_id": ...}'
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from verifier_v2 import merkle  # noqa: E402


def _leaves(entries: list[dict]) -> list[bytes]:
    return [merkle.leaf_hash(bytes.fromhex(entry["manifest_sha256"])) for entry in entries]


def compare_heads(log_path, head: dict) -> dict:
    """Recompute the root for the head's tree size from the log and compare."""
    path = pathlib.Path(log_path)
    entries = [json.loads(line) for line in path.read_text().splitlines() if line.strip()] \
        if path.is_file() else []
    leaves = _leaves(entries)
    size = int(head.get("tree_size", 0))
    result = {"log_id": head.get("log_id"), "head_tree_size": size,
              "log_tree_size": len(leaves), "split_view": False, "reason": ""}
    if size < 1:
        result.update(split_view=True, reason="the head claims an empty tree")
        return result
    if size > len(leaves):
        result.update(split_view=True,
                      reason="the log is shorter than the head it published")
        return result
    recomputed = merkle.root_hash(leaves[:size]).hex()
    result["recomputed_root"] = recomputed
    result["head_root"] = head.get("root_hash")
    if recomputed != head.get("root_hash"):
        result.update(split_view=True,
                      reason="the log no longer produces the root the head signed")
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", required=True)
    parser.add_argument("--head", default=None, help="a head file written by anchor_log.py")
    parser.add_argument("--head-json", default=None, help="the head inline, as JSON")
    args = parser.parse_args(argv)

    if args.head:
        head = json.loads(pathlib.Path(args.head).read_text())
    elif args.head_json:
        head = json.loads(args.head_json)
    else:
        parser.error("give --head or --head-json")

    result = compare_heads(args.log, head)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result["split_view"] else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
