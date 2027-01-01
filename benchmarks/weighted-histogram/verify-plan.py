"""Independently compute the weighted histogram plan from captured groups."""
import json
from pathlib import Path
import struct
import sys
for path in sorted(Path(sys.argv[1]).glob("*/*.groups")):
    groups = list(struct.iter_unpack("<QQ", path.read_bytes()))
    n = len(groups)
    keys = sorted(groups[i * (n // 64 + 1)][0] for i in range(64))
    shift = max(0, keys[54].bit_length() - 12)
    counts = [0] * 4097
    stored = [0] * 4097
    total = 0
    for ns, weight in groups:
        bucket = min(ns >> shift, 4096)
        counts[bucket] += weight
        stored[bucket] += 1
        total += weight
    ranks = [0] + [min(int(p / 100 * total), total - 1)
                   for p in [10., 25., 50., 75., 90., 95., 99., 99.9, 99.99]] + [total - 1]
    end = 0
    selected = set()
    rank = 0
    for i, count in enumerate(counts):
        end += count
        while rank < len(ranks) and ranks[rank] < end:
            if shift != 0 or i == 4096:
                selected.add(i)
            rank += 1
    assert rank == len(ranks)
    print(json.dumps(dict(corpus=path.parent.name + "/" + path.name, groups=n,
                          samples=total, shift=shift, distinct=len(set(keys)),
                          skew=(keys[54] - keys[32]) / max(1, keys[32] - keys[8]),
                          selected_groups=sum(stored[i] for i in selected),
                          selected_weight=sum(counts[i] for i in selected))))
