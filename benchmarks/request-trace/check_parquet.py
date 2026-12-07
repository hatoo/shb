#!/usr/bin/env python3
"""Validate measure.py output with independent DuckDB: check_parquet.py OUTPUT."""
import json
from pathlib import Path
import sys
import duckdb

root = Path(sys.argv[1])
checks = []
con = duckdb.connect()
for run in json.loads((root / "results.json").read_text()):
    if run["variant"] != "on":
        continue
    path = root / f"{run['protocol']}-{run['mode']}-on-{run['trial']}.parquet"
    counts = dict(con.execute("SELECT outcome, count(*) FROM read_parquet(?) GROUP BY outcome", [str(path)]).fetchall())
    assert counts.get("success", 0) == run["result"]["requests"]["ok"], (path, counts)
    assert sum(counts.values()) == run["result"]["requestBudget"]["used"], (path, counts)
    invalid = con.execute("""SELECT count(*) FROM read_parquet(?) WHERE
        (latency_ns IS NOT NULL AND latency_ns != end_ns-start_ns) OR
        (queue_ns IS NOT NULL AND queue_ns != start_ns-scheduled_ns) OR
        (scheduled_latency_ns IS NOT NULL AND scheduled_latency_ns != end_ns-scheduled_ns) OR
        (outcome IN ('queued','unresolved','cancelled','aborted') AND end_ns IS NOT NULL)
        """, [str(path)]).fetchone()[0]
    assert invalid == 0, (path, invalid)
    meta = {k.decode(): v.decode() for k, v in con.execute("SELECT key,value FROM parquet_kv_metadata(?)", [str(path)]).fetchall()}
    assert abs(int(meta["shb.elapsed_ns"]) - run["result"]["durationSeconds"] * 1e9) < 2
    assert meta["shb.workers_ok"] == "true"
    checks.append(dict(file=path.name, outcomes=counts, invalid_derived_values=invalid, elapsed_metadata_matches_report=True))
print(json.dumps(dict(duckdb_version=duckdb.__version__, checks=checks), indent=2))
