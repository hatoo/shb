#!/usr/bin/env python3
"""Compare exact production chunked summaries and temporary requested allocations."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import statistics
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
SOURCES = ["stats.rs", "stats/latencies.rs"]
DEFAULT_PATTERNS = ["random", "wide", "boundaries", "runs", "duplicates",
                    "wide-duplicates", "skewed", "sorted", "reverse",
                    "wide-sorted", "wide-reverse", "equal",
                    "overfull", "narrow-outliers", "misleading-narrow"]


def build(work, ref, binary):
    for name in SOURCES:
        dst = work / "src" / name
        dst.parent.mkdir(parents=True, exist_ok=True)
        if ref == "working":
            dst.write_bytes((ROOT / "src" / name).read_bytes())
        else:
            dst.write_bytes(subprocess.check_output(
                ["git", "show", f"{ref}:src/{name}"], cwd=ROOT))
    subprocess.run(["cargo", "build", "--locked", "--release"], cwd=work, check=True)
    shutil.copy2(work / "target/release/chunked-latency-summary", binary)


def hash_file(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline")
    p.add_argument("--candidate", default="working")
    p.add_argument("--pairs", type=int, default=6)
    p.add_argument("--repeats", type=int, default=3)
    p.add_argument("--size", type=int, default=1048576)
    p.add_argument("--workers", type=int, default=3)
    p.add_argument("--cpu", type=int, default=6)
    p.add_argument("--seed", type=int, default=124)
    p.add_argument("--reverse", action="store_true")
    p.add_argument("--patterns", nargs="+", choices=DEFAULT_PATTERNS)
    p.add_argument("--corpora", nargs="+", type=Path)
    a = p.parse_args()
    assert a.pairs > 0 and a.repeats > 0 and a.workers > 0 and a.seed > 0
    cases = []
    for path in a.corpora or []:
        path = path.resolve()
        assert path.stat().st_size % 8 == 0
        cases.append((path.stem, "random", path.stat().st_size // 8, path))
    for pattern in a.patterns or ([] if a.corpora else DEFAULT_PATTERNS):
        cases.append((pattern, pattern, a.size, None))
    assert len({x[0] for x in cases}) == len(cases)
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        (work / "src").mkdir()
        for suffix in ["Cargo.toml", "Cargo.lock"]:
            shutil.copy2(ROOT / f"benchmarks/chunked-latency-summary.{suffix}", work / suffix)
        shutil.copy2(ROOT / "benchmarks/chunked-latency-summary.rs", work / "src/main.rs")
        bins = {v: work / v for v in ["base", "cand"]}
        build(work, a.baseline, bins["base"])
        if a.baseline == a.candidate:
            shutil.copy2(bins["base"], bins["cand"])
        else:
            build(work, a.candidate, bins["cand"])
        print(json.dumps(dict(meta=True, args=vars(a),
                              rustc=subprocess.check_output(["rustc", "--version"], text=True).strip(),
                              binaries={v: hash_file(b) for v,b in bins.items()},
                              corpora={label: hash_file(path) for label, _, _, path in cases if path}),
                         default=str), flush=True)
        for label, pattern, n, path in cases:
            starts = [(i % 2 == 0) ^ a.reverse for i in range(a.pairs)]
            random.Random(a.seed).shuffle(starts)
            changes, peaks = [], []
            for i, start in enumerate(starts):
                order = ["base", "cand"] if start else ["cand", "base"]
                rr = {}
                for v in order:
                    env = os.environ.copy()
                    env.update(SUMMARY_WORKERS=str(a.workers), SUMMARY_WARMUPS="3")
                    env.pop("SUMMARY_INPUT", None)
                    env.pop("SUMMARY_SAVE_INPUT", None)
                    if path:
                        env["SUMMARY_INPUT"] = str(path)
                    cmd = ["taskset", "-c", str(a.cpu), str(bins[v]),
                           pattern, str(n), str(a.repeats), str(a.seed)]
                    vals = [json.loads(line) for line in subprocess.check_output(
                        cmd, text=True, env=env).splitlines()]
                    assert len(vals) == a.repeats
                    assert all(x["len"] == n and x["workers"] == a.workers for x in vals)
                    rr[v] = dict(cpu=statistics.median(x["cpu_ns"] for x in vals),
                                 peak=statistics.median(x["peak_bytes"] for x in vals),
                                 observations=vals)
                bits = rr["base"]["observations"][0]["summary_bits"]
                assert all(x["summary_bits"] == bits for r in rr.values() for x in r["observations"])
                change = 100 * (rr["cand"]["cpu"] / rr["base"]["cpu"] - 1)
                changes.append(change)
                peaks.append((rr["base"]["peak"], rr["cand"]["peak"]))
                print(json.dumps(dict(case=label, n=n, pair=i, order=order,
                                      results=rr, change=change)), flush=True)
            print(json.dumps(dict(case=label, n=n, median=statistics.median(changes),
                                  pairs=changes, peaks={v: statistics.median(x[j] for x in peaks)
                                                       for j,v in enumerate(["base","cand"])})), flush=True)


if __name__ == "__main__":
    main()
