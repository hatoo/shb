#!/usr/bin/env python3
import argparse,hashlib,json,pathlib,random,resource,statistics,subprocess,tempfile,time
p=argparse.ArgumentParser()
p.add_argument('base');p.add_argument('cand');p.add_argument('peer');p.add_argument('--pairs',type=int,default=6);p.add_argument('--scale',type=int,default=1);p.add_argument('--seed',type=int,default=124);p.add_argument('--reverse',action='store_true');p.add_argument('--cases',nargs='+',default=['ordinary','headers','chunked','padded','padded-chunked'])
a=p.parse_args()
modes={'ordinary':(0,524288,10),'headers':(1,32768,8207),'chunked':(2,8192,8207),'padded':(3,32768,8211),'padded-chunked':(4,8192,8211),'pair':(5,524288,24),'mixed':(6,524288,17),'data-chunked':(7,8192,8211)}
bins={v:str(pathlib.Path(path).resolve()) for v,path in [('base',a.base),('cand',a.cand)]}
peer=str(pathlib.Path(a.peer).resolve())
def run(case,v):
 mode,count,wire=modes[case];n=count*a.scale
 with tempfile.TemporaryDirectory() as tmp:
  err=pathlib.Path(tmp)/'err'
  with err.open('w') as log:
   server=subprocess.Popen(['taskset','-c','0',peer,'0','128',str(n//128),'0',str(mode)],stdout=subprocess.PIPE,stderr=log,text=True)
   try:
    ready=server.stdout.readline().strip();assert ready.startswith('READY '),(ready,err.read_text())
    assert pathlib.Path(f'/proc/{server.pid}/status').read_text().split('Cpus_allowed_list:')[1].splitlines()[0].strip()=='0'
    cmd=['taskset','-c','6',bins[v],'-j','-t','1','--http2','-p','128','-c','1','-n',str(n),'--timeout','10s','http://127.0.0.1:'+ready.split()[1]+'/']
    before=resource.getrusage(resource.RUSAGE_CHILDREN);t=time.monotonic()
    proc=subprocess.run(cmd,capture_output=True,text=True,timeout=180,check=True)
    wall=time.monotonic()-t;after=resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime
    r=json.loads(proc.stdout)
    assert r['requests']['ok']==r['requests']['total']==n and r['requests']['errors']==r['requests']['connectErrors']==0 and r['statusCodes']=={'200':n} and r['latencySamples']==n and r['requestBudget']=={'used':n,'unresolved':0},r
    assert r['bytesReceived']==n*wire+24,(r['bytesReceived'],n*wire+24)
    server.wait(timeout=15);assert server.returncode==0,err.read_text()
    ledger=json.loads(server.stdout.readline());assert ledger==dict(requests=n,responses=n,settings_acks=1),ledger
    return dict(rps=r['requestsPerSec'],cpu=cpu,wall=wall,report=r,ledger=ledger)
   finally:
    if server.poll() is None:server.terminate();server.wait(timeout=5)
print(json.dumps(dict(meta=True,binaries={v:hashlib.sha256(pathlib.Path(x).read_bytes()).hexdigest() for v,x in bins.items()},peer=hashlib.sha256(pathlib.Path(peer).read_bytes()).hexdigest(),pairs=a.pairs,scale=a.scale,reverse=a.reverse,seed=a.seed)),flush=True)
for case in a.cases:
 starts=[(i%2==0)^a.reverse for i in range(a.pairs)];random.Random(a.seed).shuffle(starts);ds=[]
 for i in range(-1,a.pairs):
  order=['base','cand'] if (starts[i] if i>=0 else not a.reverse) else ['cand','base']
  rr={v:run(case,v) for v in order}
  change={k:(rr['cand'][k]/rr['base'][k]-1)*100 for k in ('rps','cpu','wall')}
  if i>=0:ds.append(change)
  print(json.dumps(dict(case=case,pair=i,order=order,results=rr,change=change)),flush=True)
 print(json.dumps(dict(case=case,median={k:statistics.median(d[k] for d in ds) for k in ds[0]},pairs=ds)),flush=True)
