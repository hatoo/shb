#!/usr/bin/env python3
"""Compact repeated weighted report observations without dropping measurements."""
import hashlib
import json
from pathlib import Path

dest = Path("compact")
dest.mkdir(exist_ok=True)
for p in sorted(Path(".").glob("*.jsonl")):
    if not p.name.startswith(("group-v1-", "group-aa", "dense-", "mimalloc-", "cohort-")):
        continue
    if p.name.endswith("screen.jsonl"):
        continue
    out = dest / ("weighted-" + p.name)
    with out.open("w") as f:
        f.write(json.dumps(dict(series=p.name, raw_sha256=hashlib.sha256(p.read_bytes()).hexdigest()), separators=(",", ":")) + "\n")
        for line in p.open():
            row = json.loads(line)
            if "results" in row:
                base = row["results"]["base"]["observations"][0]
                row["common"] = dict(groups=base["groups"], samples=base["samples"], summary_bits=base["summary_bits"])
                for v, r in row["results"].items():
                    obs = r["observations"]
                    assert all(x["summary_bits"] == base["summary_bits"] and x["groups"] == base["groups"] and x["samples"] == base["samples"] for x in obs)
                    r["observations"] = [{k: x[k] for k in ("cpu_ns", "wall_ns", "allocations", "allocated_bytes")} for x in obs]
            f.write(json.dumps(row, separators=(",", ":"))+"\n")
