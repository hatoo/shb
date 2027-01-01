#!/usr/bin/env python3
import argparse,hashlib,json,os,pathlib,random,statistics,subprocess
p=argparse.ArgumentParser()
p.add_argument("base",type=pathlib.Path);p.add_argument("candidate",type=pathlib.Path)
p.add_argument("--pairs",type=int,default=6);p.add_argument("--reps",type=int,default=3);p.add_argument("--groups",type=int,default=131072)
p.add_argument("--cpu",default="6");p.add_argument("--seed",type=int,default=124);p.add_argument("--reverse",action="store_true")
p.add_argument("--batch-groups",type=int,default=0);p.add_argument("--patterns",nargs="+",default=[]);p.add_argument("--corpora",nargs="+",type=pathlib.Path,default=[])
a=p.parse_args()
bins={'base':str(a.base.resolve()),'cand':str(a.candidate.resolve())}
cases=[(pat,a.groups,None) for pat in a.patterns]
for corpus in a.corpora:
 assert corpus.stat().st_size%16==0
 cases.append((corpus.parent.name+"-"+corpus.stem,corpus.stat().st_size//16,corpus.resolve()))
assert cases
print(json.dumps(dict(meta=True,binaries={k:hashlib.sha256(pathlib.Path(v).read_bytes()).hexdigest() for k,v in bins.items()},pairs=a.pairs,reps=a.reps,groups=a.groups,cpu=a.cpu,seed=a.seed,reverse=a.reverse)),flush=True)
for label,n,corpus in cases:
 env=os.environ.copy();env.pop('WEIGHTED_GROUP_INPUT',None)
 if a.batch_groups:env["SUMMARY_BATCH"]=str(max(1,a.batch_groups//n))
 if corpus:env['WEIGHTED_GROUP_INPUT']=str(corpus)
 sha=hashlib.sha256(corpus.read_bytes()).hexdigest() if corpus else None
 starts=[(i%2==0)^a.reverse for i in range(a.pairs)];random.Random(a.seed).shuffle(starts);ds=[]
 for i,start in enumerate(starts):
  order=['base','cand'] if start else ['cand','base'];rows={}
  for v in order:
   vals=[json.loads(x) for x in subprocess.check_output(['taskset','-c',a.cpu,bins[v],label,str(n),str(a.reps),str(a.seed)],env=env,text=True).splitlines()]
   assert len(vals)==a.reps and all(x['groups']==n for x in vals)
   assert all(x['summary_bits']==vals[0]['summary_bits'] and x['samples']==vals[0]['samples'] for x in vals)
   rows[v]=dict(cpu=statistics.median(x['cpu_ns'] for x in vals),obs=vals)
  assert rows['base']['obs'][0]['summary_bits']==rows['cand']['obs'][0]['summary_bits']
  change=100*(rows['cand']['cpu']/rows['base']['cpu']-1);ds.append(change)
  print(json.dumps(dict(case=label,groups=n,corpus_sha256=sha,pair=i,order=order,results=rows,change=change)),flush=True)
 print(json.dumps(dict(case=label,groups=n,corpus_sha256=sha,median=statistics.median(ds),pairs=ds)),flush=True)
