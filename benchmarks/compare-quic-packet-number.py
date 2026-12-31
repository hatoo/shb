#!/usr/bin/env python3
"""Alternate immutable production QUIC short-header replay binaries."""
import argparse
import hashlib
import json
from pathlib import Path
import statistics
import subprocess


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline", type=Path)
    p.add_argument("candidate", type=Path)
    p.add_argument("--pairs", type=int, default=8)
    p.add_argument("--rounds", type=int, default=100)
    p.add_argument("--seed", type=int, default=317)
    p.add_argument("--cpu", type=int, default=6)
    p.add_argument("--reverse", action="store_true")
    p.add_argument("--modes", nargs="+", default=["pn1", "pn2", "pn3", "pn4", "mixed", "initial"])
    a = p.parse_args()
    binaries = {"base": a.baseline.resolve(), "cand": a.candidate.resolve()}
    print(json.dumps(dict(meta=True, bins={k: [str(v), hashlib.sha256(v.read_bytes()).hexdigest()]
        for k, v in binaries.items()}, pairs=a.pairs, rounds=a.rounds, seed=a.seed,
        cpu=a.cpu, reverse=a.reverse)), flush=True)
    for mode in a.modes:
        ratios = []
        for pair in range(a.pairs):
            order = ["base", "cand"]
            if bool(pair % 2) != a.reverse:
                order.reverse()
            results = {}
            for variant in order:
                r = subprocess.run(["taskset", "-c", str(a.cpu), str(binaries[variant]),
                                    mode, str(a.rounds), str(a.seed + pair)],
                                   capture_output=True, text=True, check=True)
                rows = [json.loads(line) for line in r.stdout.splitlines()]
                assert len(rows) == 5 and all(x["packets"] == 32768*a.rounds for x in rows)
                results[variant] = rows
            change = 100 * (statistics.median(x["cpu_ns"] for x in results["cand"])
                           / statistics.median(x["cpu_ns"] for x in results["base"]) - 1)
            ratios.append(change)
            print(json.dumps(dict(mode=mode, pair=pair, rows=results, change=change)), flush=True)
        print(json.dumps(dict(mode=mode, median=statistics.median(ratios), ratios=ratios)), flush=True)


if __name__ == "__main__":
    main()
