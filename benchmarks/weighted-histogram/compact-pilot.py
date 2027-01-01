"""Retain paired observations while removing repeated identical pilot fields."""
import json
import sys

for line in sys.stdin:
    d = json.loads(line)
    if "results" in d and all("obs" in r for r in d["results"].values()):
        for r in d["results"].values():
            obs = r["obs"]
            items = [{k: v for k, v in o.items() if k not in ("cpu_ns", "wall_ns")} for o in obs]
            assert all(x == items[0] for x in items)
            r["obs"] = dict(common=items[0], cpu_ns=[o["cpu_ns"] for o in obs],
                            wall_ns=[o["wall_ns"] for o in obs])
    print(json.dumps(d, separators=(",", ":")))
