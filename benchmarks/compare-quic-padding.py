#!/usr/bin/env python3
"""Alternate production QUIC frame replay binaries and report paired CPU changes."""
import sys, subprocess, json, statistics, hashlib, pathlib
base, cand = sys.argv[1:3]
rounds = int(sys.argv[3])
pairs = int(sys.argv[4])
reverse = int(sys.argv[5])
modes = sys.argv[6:] or ['none', 'tiny', 'long', 'mixed']
print(json.dumps(dict(meta=True, baseline=hashlib.sha256(pathlib.Path(base).read_bytes()).hexdigest(), candidate=hashlib.sha256(pathlib.Path(cand).read_bytes()).hexdigest(), rounds=rounds, pairs=pairs, reverse=reverse)), flush=True)
for mode in modes:
    pairs_pct = []
    aall = []
    ball = []
    for i in range(pairs):
        d = {}
        for name, bin in [('a', base), ('b', cand)] if (i + reverse) % 2 == 0 else [('b', cand), ('a', base)]:
            rows = [json.loads(l) for l in subprocess.check_output(['taskset', '-c', '6', bin, mode, str(rounds), str(i + 123 + reverse * 727)], text=True).splitlines()]
            assert len(rows) == 5 and all((r['packets'] == 4096 * rounds for r in rows))
            d[name] = statistics.median((r['cpu_ns'] / r['packets'] for r in rows))
        pct = 100 * (d['b'] / d['a'] - 1)
        pairs_pct.append(pct)
        aall.append(d['a'])
        ball.append(d['b'])
        print(json.dumps(dict(mode=mode, pair=i, base=d['a'], cand=d['b'], pct=pct)), flush=True)
    print(json.dumps(dict(mode=mode, base=statistics.median(aall), cand=statistics.median(ball), pct=statistics.median(pairs_pct), pairs=pairs_pct)), flush=True)
