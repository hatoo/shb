#!/usr/bin/env python3
"""Run separate, immutable status-decoding harness binaries in paired order."""
import argparse
import csv
import hashlib
from pathlib import Path
import statistics
import subprocess

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline", type=Path)
    p.add_argument("candidate", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--pairs", type=int, default=12)
    p.add_argument("--cpu", type=int)
    p.add_argument("--reverse", action="store_true")
    a = p.parse_args()
    assert a.pairs > 0
    binaries = {"baseline": a.baseline.resolve(), "candidate": a.candidate.resolve()}
    hashes = {v: hashlib.sha256(path.read_bytes()).hexdigest() for v, path in binaries.items()}
    assert hashes["baseline"] != hashes["candidate"], "identical binaries; rebuild in separate target directories"
    rows = []
    with a.output.open("x") as f:
        writer = csv.writer(f)
        writer.writerow(["pair", "variant", "case", "ns_per_decode", "checksum", "binary_sha256"])
        for i in range(a.pairs):
            order = list(binaries)
            if bool(i % 2) ^ a.reverse:
                order.reverse()
            for v in order:
                cmd = [str(binaries[v])]
                if a.cpu is not None:
                    cmd = ["taskset", "-c", str(a.cpu), *cmd]
                output = subprocess.check_output(cmd, text=True, timeout=60)
                for case, ns, checksum in csv.reader(output.splitlines()):
                    row = (i, v, case, float(ns), checksum)
                    rows.append(row)
                    writer.writerow((*row, hashes[v]))
                f.flush()
    for case in ("mixed-huffman", "common-huffman", "plain-control"):
        data = {v: [r[3] for r in rows if r[1] == v and r[2] == case] for v in binaries}
        assert all(len(x) == a.pairs for x in data.values())
        assert len({r[4] for r in rows if r[2] == case}) == 1
        changes = [100 * (b / a - 1) for a, b in zip(data["baseline"], data["candidate"])]
        print(case, "median ns", *[round(statistics.median(data[v]), 3) for v in binaries],
              "paired change %", round(statistics.median(changes), 2),
              "range", round(min(changes), 2), round(max(changes), 2))

if __name__ == "__main__":
    main()
