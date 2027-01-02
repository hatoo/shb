#!/usr/bin/env python3
import argparse,json,subprocess,pathlib,time,os,hashlib,resource,random,statistics,math,itertools
p=argparse.ArgumentParser();p.add_argument('base');p.add_argument('cand');p.add_argument('peer');p.add_argument('out');p.add_argument('--requests',type=int,default=2048);p.add_argument('--sizes',type=int,nargs='+',default=[65543,262151]);p.add_argument('--parallel',type=int,nargs='+',default=[1,16]);p.add_argument('--cpu',default='6');p.add_argument('--seed',type=int,default=711);p.add_argument('--pairs',type=int,default=6);a=p.parse_args()
out=pathlib.Path(a.out);out.mkdir(exist_ok=False)
bins={'base':a.base,'cand':a.cand,'control':a.base}
print(json.dumps(dict(meta=True,bins={v:hashlib.sha256(pathlib.Path(b).read_bytes()).hexdigest() for v,b in bins.items()},peer=hashlib.sha256(pathlib.Path(a.peer).read_bytes()).hexdigest(),args=vars(a))),flush=True)
for size in a.sizes:
 x=0xa73dc91b0e62f845;body=bytearray()
 for i in range(size):
  x^=(x<<13)&((1<<64)-1);x^=x>>7;x^=(x<<17)&((1<<64)-1)
  b=x&255;body.append(b+1 if b in (10,13) else b)
 path=out/f'body-{size}.bin';path.write_bytes(body)
 for par in a.parallel:
  def run(v):
   cmd=['taskset','-c','0-3',a.peer,str(size),str(512*1024),str(16*1024*1024)]
   peer=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
   try:
    addr=peer.stdout.readline().strip();assert addr.startswith('127.0.0.1:'),addr
    cli=['taskset','-c',a.cpu,bins[v],'--http3','-H','Host: localhost','-j','-t','1','-n',str(a.requests),'-c','1','-p',str(par),'--timeout','15s','-d','@'+str(path),'https://'+addr+'/']
    before=resource.getrusage(resource.RUSAGE_CHILDREN);start=time.monotonic()
    proc=subprocess.run(cli,capture_output=True,text=True,timeout=180,check=True)
    after=resource.getrusage(resource.RUSAGE_CHILDREN);wall=time.monotonic()-start
    r=json.loads(proc.stdout)
    assert r['requests']['ok']==a.requests and r['requests']['errors']==0 and r['statusCodes']=={'200':a.requests} and r['latencySamples']==a.requests and r['requestBudget']=={'used':a.requests,'unresolved':0} and r['bytesSent']>=a.requests*size,r
    time.sleep(.05);o,e=peer.communicate('\n',timeout=15);assert peer.returncode==0,e
    ledger=json.loads(o);assert ledger=={'responses':a.requests,'validated_body_bytes':a.requests*size},ledger
    return dict(rps=r['requestsPerSec'],cpu=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,user=after.ru_utime-before.ru_utime,system=after.ru_stime-before.ru_stime,wall=wall,report=r,ledger=ledger)
   finally:
    if peer.poll() is None:peer.terminate();peer.wait(timeout=5)
  assert a.pairs%6==0
  orders=list(itertools.permutations(bins))*(a.pairs//6);random.Random(a.seed).shuffle(orders);ds=[]
  for i,order in enumerate([('base','cand','control'),*orders],-1):
   rows={v:run(v) for v in order}
   diff={k:100*(rows['cand'][k]/math.sqrt(rows['base'][k]*rows['control'][k])-1) for k in ['rps','cpu','user','system','wall']}
   diff.update({k+'_aa':100*(rows['control'][k]/rows['base'][k]-1) for k in ['rps','cpu','user','system','wall']})
   print(json.dumps(dict(size=size,parallel=par,block=i,order=order,rows=rows,change=diff,body_sha256=hashlib.sha256(body).hexdigest())),flush=True)
   if i>=0:ds.append(diff)
  print(json.dumps(dict(size=size,parallel=par,median={k:statistics.median(d[k] for d in ds) for k in ds[0]})),flush=True)
