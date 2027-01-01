#!/usr/bin/env python3
"""Build frozen copies of the production H2 parser and compare thread CPU."""
import argparse
import hashlib
import json
from pathlib import Path
import random
import shutil
import statistics
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
SOURCES = ["clock.rs", "inflight.rs", "status.rs", "huffman.rs", "http2/hpack.rs", "http2/conn.rs"]
CASES = [
    ("long127", "long", 127, 128), ("long1024", "long", 1024, 256),
    ("long4096", "long", 4096, 256), ("padded127", "padded", 127, 128),
    ("padded1024", "padded", 1024, 256), ("mixed", "mixed", 1024, 1024),
    ("ordinary", "ordinary", 16384, 4096), ("ordinary127", "ordinary", 127, 4096),
    ("ordinary10", "ordinary", 10, 2048),
    ("pair", "pair", 16384, 4096), ("pair127", "pair", 127, 4096),
    ("alternating", "alternating", 16384, 4096), ("alternating127", "alternating", 127, 2048),
    ("data127", "data", 127, 128), ("data4096", "data", 4096, 128),
]

def build(work, ref, binary):
    for name in SOURCES:
        target = work / "src" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if ref == "working":
            target.write_bytes((ROOT / "src" / name).read_bytes())
        else:
            target.write_bytes(subprocess.check_output(["git", "show", f"{ref}:src/{name}"], cwd=ROOT))
    subprocess.run(["cargo", "build", "--locked", "--release"], cwd=work, check=True)
    shutil.copy2(work / "target/release/h2-pending-replay", binary)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline")
    p.add_argument("--candidate", default="working")
    p.add_argument("--pairs", type=int, default=8)
    p.add_argument("--scale", type=int, default=4)
    p.add_argument("--cpu", type=int, default=6)
    p.add_argument("--reverse", action="store_true")
    p.add_argument("--seed", type=int, default=124)
    p.add_argument("--cases", nargs="+", choices=[x[0] for x in CASES])
    a = p.parse_args()
    assert a.pairs > 0 and a.scale > 0
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        (work / "src").mkdir()
        for suffix in ["Cargo.toml", "Cargo.lock"]:
            shutil.copy2(ROOT / f"benchmarks/h2-pending-replay.{suffix}", work / suffix)
        shutil.copy2(ROOT / "benchmarks/h2-pending-replay.rs", work / "src/main.rs")
        bins = {v: work / v for v in ["base", "cand"]}
        build(work, a.baseline, bins["base"])
        if a.baseline == a.candidate:
            shutil.copy2(bins["base"], bins["cand"])
        else:
            build(work, a.candidate, bins["cand"])
        print(json.dumps(dict(meta=True, config=vars(a), rustc=subprocess.check_output(["rustc", "--version"], text=True).strip(), hashes={v: hashlib.sha256(b.read_bytes()).hexdigest() for v,b in bins.items()})), flush=True)
        for label, case, frag, cohorts in CASES:
            if a.cases and label not in a.cases:
                continue
            starts = [(i % 2 == 0) ^ a.reverse for i in range(a.pairs)]
            random.Random(a.seed).shuffle(starts)
            ds = []
            for i in range(-1, a.pairs):
                order = ["base", "cand"] if (starts[i] if i >= 0 else not a.reverse) else ["cand", "base"]
                results = {v: tuple(map(int, subprocess.check_output(["taskset", "-c", str(a.cpu), str(bins[v]), case, str(frag), str(cohorts * a.scale)], text=True).split())) for v in order}
                assert len(set((n,d) for _,n,d in results.values())) == 1, results
                change = (results["cand"][0] / results["base"][0] - 1) * 100
                if i >= 0:
                    ds.append(change)
                print(json.dumps(dict(case=label, pair=i, order=order, results=results, change=change)), flush=True)
            print(json.dumps(dict(case=label, median=statistics.median(ds), pairs=ds)), flush=True)

if __name__ == "__main__":
    main()
