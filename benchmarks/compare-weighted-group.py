#!/usr/bin/env python3
"""Compare production weighted reports with alternating randomized process starts."""
import argparse
import hashlib
import json
from pathlib import Path
import random
import statistics
import subprocess

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("baseline", type=Path)
p.add_argument("candidate", type=Path)
p.add_argument("--pairs", type=int, default=6)
p.add_argument("--size", type=int, default=131072)
p.add_argument("--repeats", type=int, default=5)
p.add_argument("--seed", type=int, default=73)
p.add_argument("--reverse", action="store_true")
p.add_argument("--patterns", nargs="+", default=[
    "random-periodic", "random-all", "random-sparse", "random-boundary",
    "random-alternating", "sorted-periodic", "reverse-periodic",
    "equal-periodic", "duplicates-periodic", "runs-periodic", "skewed-periodic",
    "sorted-sparse", "equal-sparse", "duplicates-sparse",
])
a = p.parse_args()
bins = {"base": a.baseline.resolve(), "cand": a.candidate.resolve()}
print(json.dumps(dict(meta=True, binaries={k: hashlib.sha256(x.read_bytes()).hexdigest()
    for k,x in bins.items()}, pairs=a.pairs, size=a.size, seed=a.seed,
    reverse=a.reverse, repeats=a.repeats)), flush=True)
for pattern in a.patterns:
    starts = [(i % 2 == 0) ^ a.reverse for i in range(a.pairs)]
    random.Random(a.seed).shuffle(starts)
    changes = []
    for pair, base_first in enumerate(starts):
        order = ["base", "cand"] if base_first else ["cand", "base"]
        results = {}
        for variant in order:
            run = subprocess.run(["taskset", "-c", "4", str(bins[variant]),
                                  pattern, str(a.size), str(a.repeats), str(a.seed+pair)],
                                 capture_output=True, check=True, text=True)
            observations = [json.loads(line) for line in run.stdout.splitlines()]
            assert len(observations) == a.repeats
            results[variant] = dict(observations=observations,
                                    cpu_ns=statistics.median(x["cpu_ns"] for x in observations))
        expected = results["base"]["observations"][0]["summary_bits"]
        assert all(x["summary_bits"] == expected for r in results.values() for x in r["observations"])
        change = 100 * (results["cand"]["cpu_ns"] / results["base"]["cpu_ns"] - 1)
        changes.append(change)
        print(json.dumps(dict(pattern=pattern, pair=pair, order=order,
                              seed=a.seed+pair, results=results, change=change)), flush=True)
    print(json.dumps(dict(pattern=pattern, median=statistics.median(changes),
                          pairs=changes)), flush=True)
