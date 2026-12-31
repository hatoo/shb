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


def read_trace(path, n, mode, group_size):
    f = pq.ParquetFile(path)
    assert f.metadata.num_rows == n
    assert f.metadata.num_row_groups == (n + group_size - 1) // group_size
    assert [f.metadata.row_group(i).num_rows for i in range(f.metadata.num_row_groups)] == [min(group_size, n-i*group_size) for i in range(f.metadata.num_row_groups)]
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
    if mode in ("unpaced", "h1"):
        assert t["scheduled_ns"].null_count == n
    if mode in ("mixed","mixed-reorder"):
        assert len(pc.unique(t["outcome"])) == 5
    else:
        assert pc.all(pc.equal(t["outcome"], "success")).as_py()
    return t


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--base-group",type=int,default=8192)
    parser.add_argument("--cand-group",type=int,default=8192)
    parser.add_argument("--reps",type=int,default=4)
    parser.add_argument("--rows", type=int, default=262144)
    parser.add_argument("--pairs", type=int, default=6)
    parser.add_argument("--seed", type=int, default=123)
    parser.add_argument("--cpu", type=int, default=4)
    parser.add_argument("--candidate-first", action="store_true")
    parser.add_argument("--modes", nargs="+", default=["unpaced", "paced", "mixed"])
    args = parser.parse_args()
    if args.reps < 2:
        parser.error("--reps must include one warmup plus at least one measurement")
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
                           str(args.rows), str(args.seed + max(pair, 0)), mode, str(path), str(args.reps)]
                    result = subprocess.run(cmd, check=True, capture_output=True, text=True)
                    observations = [json.loads(line) for line in result.stdout.splitlines()]
                    assert len(observations) == args.reps
                    files = [Path(str(path)+f".{i}") for i in range(args.reps)] if args.reps > 1 else [path]
                    hashes = [hashlib.sha256(f.read_bytes()).hexdigest() for f in files]
                    assert len(set(hashes))==1, hashes
                    tables[var] = read_trace(files[0], args.rows, mode, args.base_group if var=="base" else args.cand_group)
                    for f in files: f.unlink()
                    results[var] = dict(cpu_ns=statistics.median(x['cpu_ns'] for x in observations[1:]), bytes=observations[0]['bytes'], sha256=hashes[0], observations=observations)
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
