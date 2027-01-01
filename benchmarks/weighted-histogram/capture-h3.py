#!/usr/bin/env python3
"""Native ordered H3 traffic control, exact peer and report accounting."""
import argparse, json, subprocess, statistics, resource, pathlib, tempfile, time, hashlib, random, shutil
p=argparse.ArgumentParser()
p.add_argument('baseline',type=pathlib.Path)
p.add_argument('candidate',type=pathlib.Path)
p.add_argument('peer',type=pathlib.Path)
p.add_argument('--pairs',type=int,default=4)
p.add_argument('--scale',type=int,default=1)
p.add_argument('--reverse',action='store_true')
p.add_argument('--seed',type=int,default=123)
p.add_argument('--cases',nargs='+',default=['plain1','plain8','body4k','body16k'])
p.add_argument('--client-cpu',default='6')
p.add_argument('--capture-dir',type=pathlib.Path)
p.add_argument('--capture-runs',type=int,default=2)
a=p.parse_args()
bins={'base':str(a.baseline.resolve()),'cand':str(a.candidate.resolve())}
peer=str(a.peer.resolve())
def varint(n):
 if n<64:return bytes([n])
 if n<16384:return (n|0x4000).to_bytes(2,'big')
 return (n|0x80000000).to_bytes(4,'big')
def run(case,variant,trace_path=None):
 c,par,size,n={'plain1':(1,64,13,262144),'plain8':(8,8,13,262144),'body4k':(1,64,4096,32768),'body16k':(1,16,16384,16384)}[case]
 n*=a.scale
 # Known static QPACK 200 response and a DATA frame; omit the content length so varied body sizes are valid.
 wire=bytes.fromhex('01070000d954023133000d78787878787878787878787878') if size==13 else bytes.fromhex('01030000d9')+b'\0'+varint(size)+bytes([0x78])*size
 with tempfile.TemporaryDirectory() as dirname:
  d=pathlib.Path(dirname);(d/'response.bin').write_bytes(wire)
  cmd=['taskset','-c','0-3',peer,'--streams',str(par),'--max-live',str(c+4),'--threads','4','--response',str(d/'response.bin'),'--ready',str(d/'ready'),'--events',str(d/'events'),'--stop',str(d/'stop')]
  with (d/'err').open('w') as err:
   server=subprocess.Popen(cmd,stdout=subprocess.DEVNULL,stderr=err)
   try:
    deadline=time.monotonic()+10
    while not (d/'ready').exists() or not (d/'ready').read_text().strip():
     assert server.poll() is None and time.monotonic()<deadline,(d/'err').read_text()
     time.sleep(.01)
    address=(d/'ready').read_text().strip()
    cli=['taskset','-c',a.client_cpu,bins[variant],'--http3','-H','Host: localhost','-j','-t','1','-n',str(n),'-c',str(c),'-p',str(par),'--timeout','10s','https://'+address+'/']
    if trace_path is not None:
     trace=d/'trace.parquet'
     cli[-1:-1]=['--request-trace',str(trace)]
    before=resource.getrusage(resource.RUSAGE_CHILDREN);start=time.monotonic()
    proc=subprocess.run(cli,capture_output=True,text=True,check=True,timeout=180)
    wall=time.monotonic()-start;after=resource.getrusage(resource.RUSAGE_CHILDREN)
    r=json.loads(proc.stdout)
    assert r['requests']['ok']==n and r['requests']['errors']==0 and r['statusCodes']=={'200':n} and r['latencySamples']==n and r['requestBudget']=={'used':n,'unresolved':0},r
    cpu=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime
    deadline=time.monotonic()+10
    while True:
     rows=[json.loads(line) for line in (d/'events').read_text().splitlines(keepends=True) if line.endswith('\n')]
     if sum(x['event']=='connection' for x in rows)==c:break
     assert server.poll() is None and time.monotonic()<deadline,(d/'err').read_text()
     time.sleep(.01)
    (d/'stop').touch();server.wait(timeout=15);assert server.returncode==0,(d/'err').read_text()
    rows=[json.loads(x) for x in (d/'events').read_text().splitlines()]
    sessions=[x for x in rows if x['event']=='connection'];summary=next(x for x in rows if x['event']=='summary')
    assert len(sessions)==summary['admitted']==c and summary['failed']==summary['refused']==0 and sum(x['requests'] for x in sessions)==sum(x['finished'] for x in sessions)==n and sum(x['response_bytes'] for x in sessions)==len(wire)*n and all(x['normal_close'] for x in sessions),rows
    if trace_path is not None:
     with trace.open('rb') as src, trace_path.open('xb') as dst:
      shutil.copyfileobj(src,dst)
    return dict(capture=[l for l in proc.stderr.splitlines() if l.startswith("GROUP_CAPTURE")],rps=r['requestsPerSec'],cpu=cpu,wall=wall,bytes=r['bytesReceived'],n=n,report=r,ledger=rows)
   finally:
    if server.poll() is None:server.terminate();server.wait(timeout=5)
print(json.dumps(dict(meta=True,binaries={v:hashlib.sha256(pathlib.Path(x).read_bytes()).hexdigest() for v,x in bins.items()},pairs=a.pairs,scale=a.scale,seed=a.seed,reverse=a.reverse,client_cpu=a.client_cpu)),flush=True)
if a.capture_dir is not None:
 assert a.capture_runs > 0
 a.capture_dir.mkdir(parents=True,exist_ok=True)
 for case in a.cases:
  for i in range(a.capture_runs):
   path=a.capture_dir/f'h3-{case}-{i}.parquet'
   assert not path.exists()
   result=run(case,'base',path)
   print(json.dumps(dict(capture=str(path),case=case,rep=i,n=result['n'],ledger=result['ledger'],report={k:result['report'][k] for k in ['requests','statusCodes','latencySamples','requestBudget','bytesReceived']})),flush=True)
 raise SystemExit(0)
for case in a.cases:
 starts=[(i%2==0)^a.reverse for i in range(a.pairs)];random.Random(a.seed).shuffle(starts);ds=[]
 for i in range(a.pairs):
  order=['base','cand'] if (starts[i] if i>=0 else not a.reverse) else ['cand','base']
  results={v:run(case,v) for v in order}
  change={k:100*(results['cand'][k]/results['base'][k]-1) for k in ('rps','cpu','wall')}
  if i>=0:ds.append(change)
  print(json.dumps(dict(case=case,pair=i,order=order,results=results,change=change)),flush=True)
 print(json.dumps(dict(case=case,median={k:statistics.median(r[k] for r in ds) for k in ds[0]},pairs=ds)),flush=True)
