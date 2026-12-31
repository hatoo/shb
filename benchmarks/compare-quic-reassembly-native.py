#!/usr/bin/env python3
"""Ordinary loopback timing with the pinned native reorder peer.
This does not substitute for the isolated correctness/exposure suite."""
import argparse
import asyncio
import hashlib
import json
from pathlib import Path
import random
import resource
import statistics
import sys
import tempfile
import time

# Run against the unchanged repository validators.
sys.path.insert(0, str(Path.cwd() / 'benchmarks'))
from h3_response_flight import Peer, kill_group, validate_client, validate_peer
from native_reordering import validate_schedule

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('base',type=Path)
p.add_argument('cand',type=Path)
p.add_argument('peer',type=Path)
p.add_argument('--pairs',type=int,default=4)
p.add_argument('--scale',type=int,default=1)
p.add_argument('--reverse',action='store_true')
p.add_argument('--seed',type=int,default=124)
p.add_argument('--cases',nargs='+',default=['ordered','reverse','mixed','duplicates'])
a=p.parse_args()
bins={v:str(getattr(a,v).resolve()) for v in ['base','cand']}
peer=str(a.peer.resolve())

def udp():
    lines=Path('/proc/net/snmp').read_text().splitlines()
    for i,line in enumerate(lines):
        if line.startswith('Udp:'):
            return dict(zip(line.split()[1:], map(int,lines[i+1].split()[1:])))
    raise ValueError('UDP counters unavailable')

async def run(case,var):
    mode,size,chunk,n={
        'ordered':('ordered',525312,1024,64),
        'reverse':('reverse',525312,1024,64),
        'mixed':('mixed',525312,1024,64),
        'duplicates':('duplicates',525312,1024,32),
        'reverse4k':('reverse',4096,256,512),
        'reverse16k':('reverse',16384,256,256),
    }[case]
    n*=a.scale
    before=udp()
    with tempfile.TemporaryDirectory() as tmp:
        prefix=('taskset','-c','0-3','env',f'SHB_NATIVE_REORDER={mode}:{size}:{chunk}')
        async with Peer(peer,Path(tmp)/'peer',n,size,workers=4,deadline=120,prefix=prefix) as s:
            command=['taskset','-c','6',bins[var],'--http3','-t','1','-c','1','-p','1','-n',str(n),'--timeout','10s','-j',f'https://{s.address}/response']
            usage=resource.getrusage(resource.RUSAGE_CHILDREN)
            start=time.monotonic()
            proc=await asyncio.create_subprocess_exec(*command,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,start_new_session=True)
            try:
                out,err=await asyncio.wait_for(proc.communicate(),120)
            finally:
                if proc.returncode is None:
                    await kill_group(proc)
            elapsed=time.monotonic()-start
            end=resource.getrusage(resource.RUSAGE_CHILDREN)
            cpu=end.ru_utime+end.ru_stime-usage.ru_utime-usage.ru_stime
            report=json.loads(out)
            validate_client(report,proc.returncode,n,1,1)
            ledger,code=await s.finish()
            validate_peer(ledger,code,n,size,1)
            schedule=validate_schedule((s.directory/'peer.stderr').read_text(),n,size,chunk,mode)
        after=udp()
    delta={k:after[k]-before[k] for k in after}
    assert all(v>=0 for v in delta.values()),delta
    for k in ['InErrors','RcvbufErrors','SndbufErrors','InCsumErrors']:
        assert delta[k]==0,delta
    assert delta['InDatagrams']>0 and delta['OutDatagrams']>0,delta
    return dict(rps=report['requestsPerSec'],cpu=cpu,wall=elapsed,report=report,
                ledger=ledger,schedule=schedule,udp=delta,command=command)

async def main():
    print(json.dumps(dict(meta=True,binaries={v:hashlib.sha256(Path(b).read_bytes()).hexdigest() for v,b in bins.items()},
                           peer=hashlib.sha256(Path(peer).read_bytes()).hexdigest(),pairs=a.pairs,scale=a.scale,seed=a.seed,reverse=a.reverse)),flush=True)
    for case in a.cases:
        starts=[(i%2==0)^a.reverse for i in range(a.pairs)]
        random.Random(a.seed).shuffle(starts)
        changes=[]
        for i in range(-1,a.pairs):
            order=['base','cand'] if (starts[i] if i>=0 else not a.reverse) else ['cand','base']
            results={}
            for var in order:
                results[var]=await run(case,var)
            change={k:100*(results['cand'][k]/results['base'][k]-1) for k in ('rps','cpu','wall')}
            if i>=0:
                changes.append(change)
            print(json.dumps(dict(case=case,pair=i,order=order,results=results,change=change)),flush=True)
        print(json.dumps(dict(case=case,median={k:statistics.median(r[k] for r in changes) for k in changes[0]},pairs=changes)),flush=True)

asyncio.run(main())
