"""Print the component table and the four property answers for one bundle.

The table is what the bundle and the code support, cell by cell: a cell the bundle does not
carry says "not recorded" rather than a plausible value. Run it on a published bundle to see
what a reviewer can check without trusting anything but the bundle and the code.

    python scripts/component_table.py artifacts/gen2-observations/bubblewrap
"""
from __future__ import annotations

import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from verifier_v2 import properties  # noqa: E402


def _events(directory: pathlib.Path) -> list[dict]:
    return [json.loads(line) for line in (directory / "events.jsonl").read_text().splitlines()
            if line.strip()]


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    directory = pathlib.Path(argv[1])
    events = _events(directory)
    registrations = [event["details"] for event in events
                     if event["event_type"] == "source_registration"]
    supervisor_pid = registrations[0].get("pid") if registrations else None
    answers = properties.evaluate(events, supervisor_pid=supervisor_pid, signature_ok=True)
    components = properties.component_table(events, supervisor_pid=supervisor_pid)
    if "--markdown" in argv:
        print(f"| Component | OS pid | Logical identity | Key | Observation source | "
              f"Boundary | Recorded by | Trust dependency |")
        print("|---|---|---|---|---|---|---|---|")
        for row in components:
            print(f"| {row['component']} | {row['os_pid']} | {row['logical_identity']} | "
                  f"{row['key_id']} | {row['observation_source']} | "
                  f"{row['execution_boundary']} | {row['recorded_by']} | "
                  f"{row['trust_dependency']} |")
        print()
        for name, answer in answers["properties"].items():
            print(f"- {name}: {answer['state']}")
        return 0
    print(json.dumps({"bundle": str(directory), "properties": answers,
                      "components": components}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
