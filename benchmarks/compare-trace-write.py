#!/usr/bin/env python3
"""Compare real Parquet exports of deterministic records with PyArrow."""
import argparse
import hashlib
import json
from pathlib import Path
import statistics
import subprocess
import tempfile

import pyarrow.compute as pc
import pyarrow.parquet as pq


def read_trace(path, n, mode):
    f = pq.ParquetFile(path)
    assert f.metadata.num_rows == n
    assert f.metadata.num_row_groups == (n + 8191) // 8192
    t = f.read()
    assert t.num_columns == 15
    assert pc.count_distinct(t["request_id"]).as_py() == n
    assert pc.all(pc.equal(t["worker_id"], 0)).as_py()
    for dest, lhs, rhs in [
        ("latency_ns", "end_ns", "start_ns"),
        ("scheduled_latency_ns", "end_ns", "scheduled_ns"),
        ("queue_ns", "start_ns", "scheduled_ns"),
    ]:
        expected = pc.subtract(t[lhs], t[rhs])
        assert expected.combine_chunks().equals(t[dest].combine_chunks())
    if mode == "unpaced":
        assert t["scheduled_ns"].null_count == n
    if mode == "mixed":
        assert len(pc.unique(t["outcome"])) == 5
    else:
        assert pc.all(pc.equal(t["outcome"], "success")).as_py()
    return t


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--rows", type=int, default=262144)
    parser.add_argument("--pairs", type=int, default=6)
    parser.add_argument("--seed", type=int, default=123)
    parser.add_argument("--cpu", type=int, default=4)
    parser.add_argument("--candidate-first", action="store_true")
    parser.add_argument("--modes", nargs="+", default=["unpaced", "paced", "mixed"])
    args = parser.parse_args()
    binaries = {"base": args.baseline.resolve(), "cand": args.candidate.resolve()}
    with tempfile.TemporaryDirectory() as tmp:
        for mode in args.modes:
            ratios = []
            for pair in range(-1, args.pairs):
                order = ["base", "cand"]
                if bool(pair % 2) != args.candidate_first:
                    order.reverse()
                results, tables = {}, {}
                for var in order:
                    path = Path(tmp) / f"trace-{var}.parquet"
                    cmd = ["taskset", "-c", str(args.cpu), str(binaries[var]),
                           str(args.rows), str(args.seed + max(pair, 0)), mode, str(path)]
                    result = subprocess.run(cmd, check=True, capture_output=True, text=True)
                    row = json.loads(result.stdout)
                    row["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
                    tables[var] = read_trace(path, args.rows, mode)
                    path.unlink()
                    results[var] = row
                # Exact logical values, schema, order, nulls and metadata.
                # Encoded bytes and unused null value buffer bits may differ.
                assert tables["base"].equals(tables["cand"], check_metadata=True)
                ratio = 100 * (results["cand"]["cpu_ns"] / results["base"]["cpu_ns"] - 1)
                if pair >= 0:
                    ratios.append(ratio)
                print(json.dumps(dict(mode=mode, pair=pair, n=args.rows,
                                      seed=args.seed + max(pair, 0), results=results,
                                      change=ratio)), flush=True)
            print(json.dumps(dict(mode=mode, n=args.rows, median=statistics.median(ratios),
                                  ratios=ratios)), flush=True)


if __name__ == "__main__":
    main()
