"""Copy a bundle and change one already-recorded decision, leaving every hash in place."""
import json, pathlib, shutil, sys

src, dst = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
if dst.exists():
    shutil.rmtree(dst)
shutil.copytree(src, dst)
path = dst / "events.jsonl"
rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
changed = 0
for row in rows:
    details = row.get("details") or {}
    if row.get("event_type") == "authorization_decision" and details.get("decision") == "DENY":
        details["decision"] = "ALLOW"
        changed += 1
        print(f"event {rows.index(row)+1}: {details.get('action')} DENY -> ALLOW")
        break
path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows))
print(f"{changed} field changed in {path}")
