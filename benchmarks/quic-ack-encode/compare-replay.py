#!/usr/bin/env python3
import subprocess,random,statistics,json,math,hashlib,pathlib,itertools,argparse
p=argparse.ArgumentParser()
p.add_argument('base');p.add_argument('cand');p.add_argument('--root',required=True);p.add_argument('--series',type=int,default=0);p.add_argument('--cpu',default='6');p.add_argument('--seed',type=int,default=113);p.add_argument('--target',type=int,default=2000000);p.add_argument('--cases',nargs='+',default=['plain1','plain8','pad8','4096-plain1','4096-plain8','65543-plain1','65543-plain8','262151-plain1','262151-plain8','plain8+prefix','262151-plain1+prefix','small','medium','large','wide','many']);a=p.parse_args()
root=pathlib.Path(a.root);bins={'base':a.base,'cand':a.cand,'control':a.base}
print(json.dumps(dict(meta=True,cpu=a.cpu,seed=a.seed,target=a.target,bins={k:hashlib.sha256(pathlib.Path(v).read_bytes()).hexdigest() for k,v in bins.items()})),flush=True)
for case in a.cases:
 name=case.removesuffix('+prefix')
 if name in ['plain1','plain8','pad8']:path=root/f'corpus{a.series}'/name/'acks.bin'
 elif '-' in name:
  size,kind=name.split('-');path=root/f'body-{size}-{a.series}'/kind/'acks.bin'
 else:path='synthetic'
 mode=('prefixed' if case.endswith('+prefix') else 'ack') if path!='synthetic' else name
 if path!='synthetic':
  raw=path.read_bytes();pos=0;n=0
  while pos<len(raw):length=int.from_bytes(raw[pos:pos+2],'little');pos+=2+length;n+=1
  assert pos==len(raw);sha=hashlib.sha256(raw).hexdigest()
 else:n=4096;sha=None
 rounds=max(1,a.target//n)
 orders=list(itertools.permutations(bins));random.Random(a.seed).shuffle(orders)
 ds=[]
 for i,order in enumerate([('base','cand','control'),*orders],-1):
  rows={};digest=None
  for v in order:
   records=[json.loads(x) for x in subprocess.check_output(['taskset','-c',a.cpu,bins[v],str(path),str(rounds),str(a.seed),mode],text=True).splitlines()]
   assert len(records)==5 and all(r['frames']==n*rounds for r in records)
   if digest is None:digest=records[0]['digest']
   assert all(r['digest']==digest for r in records)
   rows[v]=dict(cpu=statistics.median(r['cpu_ns']/r['frames'] for r in records),obs=records)
  diff=100*(rows['cand']['cpu']/math.sqrt(rows['base']['cpu']*rows['control']['cpu'])-1);aa=100*(rows['control']['cpu']/rows['base']['cpu']-1)
  print(json.dumps(dict(case=case,n=n,corpus_sha256=sha,block=i,order=order,rows=rows,change=diff,aa=aa)),flush=True)
  if i>=0:ds.append((diff,aa))
 print(json.dumps(dict(case=case,n=n,median=statistics.median(d[0] for d in ds),aa=statistics.median(d[1] for d in ds))),flush=True)
