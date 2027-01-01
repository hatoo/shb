#!/usr/bin/env python3
"""Retain per-pair measurements and verified protocol ledgers."""
import hashlib
import json
from pathlib import Path

dest=Path("compact")
dest.mkdir(exist_ok=True)
for p in sorted(Path(".").glob("*.jsonl")):
    if not p.name.startswith(("h12-", "h3-", "h2-")):
        continue
    with (dest/("weighted-"+p.name)).open("w") as f:
        f.write(json.dumps(dict(series=p.name, raw_sha256=hashlib.sha256(p.read_bytes()).hexdigest()),separators=(",",":"))+"\n")
        for line in p.open():
            r=json.loads(line)
            if "results" in r:
                d={}
                for v,x in r["results"].items():
                    report=x["report"]
                    row={k:x[k] for k in ("rps","cpu","wall")}
                    row.update(requests=report["requests"],budget=report["requestBudget"],status=report["statusCodes"],
                               samples=report["latencySamples"],bytes_received=report["bytesReceived"],latency=report["latencySeconds"])
                    ledger=x["ledger"]
                    if isinstance(ledger,list):
                        sessions=[l for l in ledger if l["event"]=="connection"]
                        row.update(peer_requests=sum(s["requests"] for s in sessions),peer_finished=sum(s["finished"] for s in sessions),
                                   peer_response_bytes=sum(s["response_bytes"] for s in sessions),
                                   normal_close=all(s["normal_close"] for s in sessions))
                    else:
                        row["ledger"]=ledger
                    d[v]=row
                r["results"]=d
            f.write(json.dumps(r,separators=(",",":"))+"\n")
