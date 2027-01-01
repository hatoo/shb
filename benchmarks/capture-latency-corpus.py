#!/usr/bin/env python3
"""Capture dense request-trace latencies, with exact ledger/report checks."""
import argparse, subprocess, pathlib, json, time, struct, hashlib
import pyarrow.parquet as pq
import pyarrow.compute as pc
p=argparse.ArgumentParser(description="Capture exact dense latency samples from independent H1/H2 peers")
p.add_argument("shb",type=pathlib.Path)
p.add_argument("h1peer",type=pathlib.Path)
p.add_argument("h2peer",type=pathlib.Path)
p.add_argument("output",type=pathlib.Path)
p.add_argument("--requests",type=int,default=131072)
p.add_argument("--runs",type=int,default=2)
p.add_argument("--cases",nargs="+",default=["h1-1","h1-4","h1-16","h1-64","h2-2","h2-8","h2-128"],choices=["h1-1","h1-4","h1-16","h1-64","h2-2","h2-8","h2-128"])
a=p.parse_args()
P=a.output.resolve()
P.mkdir(parents=True,exist_ok=False)
n=a.requests
assert n>0 and n%128==0 and a.runs>0
print(json.dumps(dict(meta=True, requests=n, runs=a.runs, binaries={k:hashlib.sha256(v.read_bytes()).hexdigest() for k,v in [("shb",a.shb),("h1peer",a.h1peer),("h2peer",a.h2peer)]})),flush=True)
for case in a.cases:
 proto,pipeline=case.split('-');par=int(pipeline)
 for run in range(a.runs):
  label=f'{proto}-{par}-{run}'
  tr=P/(label+'.parquet'); err=P/(label+'.err')
  with err.open('w') as serr:
   cmd=['taskset','-c','0-3',str(a.h1peer.resolve()),'127.0.0.1:0','64','fields'] if proto=='h1' else ['taskset','-c','0',str(a.h2peer.resolve()),'0',str(par),str(n//par),'0']
   peer=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=serr,text=True)
   try:
    ready=peer.stdout.readline().strip()
    if proto=='h1':
     info=json.loads(ready);address='127.0.0.1:'+str(info['port'])
    else:
     assert ready.startswith('READY '),ready;address='127.0.0.1:'+ready.split()[1]
    cli=['taskset','-c','6',str(a.shb.resolve()),'-j','-t','1','-n',str(n),'-c',str(par if proto=='h1' else 1),'--timeout','10s','--request-trace',str(tr)]
    if proto=='h2':cli+=['--http2','-p',str(par)]
    cli+=['http://'+address+'/']
    r=json.loads(subprocess.check_output(cli,text=True,timeout=120))
    assert r['requests']['ok']==n and r['requests']['errors']==0 and r['statusCodes']=={'200':n} and r['latencySamples']==n and r['requestBudget']=={'used':n,'unresolved':0},r
    if proto=='h1':
     assert r['bytesReceived']==n*info['wire_bytes']
     deadline=time.monotonic()+5
     while True:
      records=[json.loads(s)['served'] for s in err.read_text().splitlines(keepends=True) if s.startswith('{"served":') and s.endswith('\n')]
      if sum(records)==n:break
      assert time.monotonic()<deadline,(sum(records),n)
      time.sleep(.01)
    else:
     peer.wait(timeout=15);assert peer.returncode==0
     assert json.loads(peer.stdout.readline())==dict(requests=n,responses=n,settings_acks=1)
    t=pq.read_table(tr,columns=['latency_ns','request_id'])
    assert t.num_rows==n and pc.count_distinct(t['request_id']).as_py()==n
    vals=t['latency_ns'].to_pylist();assert all(v is not None for v in vals)
    sorted_vals=sorted(vals)
    report=r['latencySeconds']
    assert report['min']==sorted_vals[0]/1e9 and report['max']==sorted_vals[-1]/1e9
    assert abs(report['mean']-sum(vals)/n/1e9)<2e-9
    for p in [10,25,50,75,90,95,99,99.9,99.99]:
     assert report['percentiles']['p'+str(p)]==sorted_vals[min(int(p/100*n),n-1)]/1e9,(p,report,sorted_vals[min(int(p/100*n),n-1)])
    corpus=struct.pack('<'+'Q'*n,*vals);(P/(label+'.bin')).write_bytes(corpus)
    print(json.dumps(dict(case=label,n=n,sha=hashlib.sha256(corpus).hexdigest(),min=min(vals),max=max(vals),p50=sorted_vals[n//2],p99=sorted_vals[int(n*.99)],rps=r['requestsPerSec'])),flush=True)
   finally:
    if peer.poll() is None:peer.terminate();peer.wait(timeout=5)
