#!/usr/bin/env python3
"""Replay identical captured u64 nanoseconds through immutable summary binaries."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import statistics
import subprocess
import tempfile

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("baseline", type=Path)
p.add_argument("candidate", type=Path)
p.add_argument("corpus", type=Path, nargs="+")
p.add_argument("--scale", type=int, default=1, help="Repeat each exact corpus this many times")
p.add_argument("--pairs", type=int, default=6)
p.add_argument("--repeats", type=int, default=5)
p.add_argument("--seed", type=int, default=124)
p.add_argument("--reverse", action="store_true")
p.add_argument("--cpu", type=int, default=6)
a = p.parse_args()
assert a.scale > 0 and a.pairs > 0 and a.repeats > 0
bins = {k: v.resolve() for k, v in [("base", a.baseline), ("cand", a.candidate)]}
print(json.dumps(dict(meta=True, scale=a.scale, pairs=a.pairs, repeats=a.repeats,
    seed=a.seed, reverse=a.reverse, cpu=a.cpu,
    binaries={k: hashlib.sha256(v.read_bytes()).hexdigest() for k,v in bins.items()})), flush=True)
with tempfile.TemporaryDirectory() as td:
    for corpus in a.corpus:
        original=corpus.read_bytes()
        assert len(original)>0 and len(original)%8==0
        data=original*a.scale
        path=Path(td)/"replay.bin"
        path.write_bytes(data)
        env=dict(os.environ,SUMMARY_INPUT=str(path),SUMMARY_WARMUPS="3")
        n=len(data)//8
        starts=[(i%2==0)^a.reverse for i in range(a.pairs)]
        random.Random(a.seed).shuffle(starts)
        print(json.dumps(dict(corpus=corpus.name, n=n, source_sha256=hashlib.sha256(original).hexdigest(), replay_sha256=hashlib.sha256(data).hexdigest())),flush=True)
        changes=[]
        for pair in range(-1,a.pairs):
            order=["base","cand"] if (starts[pair] if pair>=0 else not a.reverse) else ["cand","base"]
            runs={}
            for v in order:
                cmd=["taskset","-c",str(a.cpu),str(bins[v]),"random",str(n),str(a.repeats),str(a.seed)]
                rows=[json.loads(line) for line in subprocess.check_output(cmd,text=True,env=env,timeout=120).splitlines()]
                assert len(rows)==a.repeats
                assert all(r["input"]=="replay" and r["len"]==n and r["allocations"]==0 and r["allocated_bytes"]==0 and r["summary_bits"]==rows[0]["summary_bits"] for r in rows)
                runs[v]=dict(cpu_ns=statistics.median(r["cpu_ns"] for r in rows),
                             wall_ns=statistics.median(r["wall_ns"] for r in rows),bits=rows[0]["summary_bits"])
            assert runs["base"]["bits"]==runs["cand"]["bits"],runs
            delta=100*(runs["cand"]["cpu_ns"]/runs["base"]["cpu_ns"]-1)
            if pair>=0:changes.append(delta)
            print(json.dumps(dict(corpus=corpus.name,pair=pair,order=order,runs=runs,change=delta)),flush=True)
        print(json.dumps(dict(corpus=corpus.name, median=statistics.median(changes),pairs=changes)),flush=True)
