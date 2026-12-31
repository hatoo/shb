import subprocess,statistics,json,random,argparse
p=argparse.ArgumentParser()
p.add_argument('base')
p.add_argument('candidate')
p.add_argument('--pairs',type=int,default=6)
p.add_argument('--scale',type=int,default=1)
p.add_argument('--reverse',action='store_true')
p.add_argument('--seed',type=int,default=441)
p.add_argument('--cases',nargs='+',default=['direct8','ordered8','gap1','gap8','reverse32','reverse128','reverse512','duplicate512','overlap128','staged128','reverse2048','interleave127'])
a=p.parse_args()
cases={'direct8':('direct',8,100000),'ordered8':('ordered',8,100000),'gap1':('gap',1,100000),'gap8':('gap',8,30000),'reverse32':('reverse',32,5000),'reverse128':('reverse',128,800),'reverse512':('reverse',512,200),'duplicate512':('duplicate',512,150),'overlap128':('overlap',128,800),'staged128':('staged',128,1000),'reverse2048':('reverse',2048,24),'interleave127':('interleave',127,1500)}
def get(path,case):
  c,n,it=cases[case]
  x=subprocess.check_output(['taskset','-c','6',path,c,str(n),str(it*a.scale)],text=True)
  obs=[list(map(float,l.split(','))) for l in x.splitlines()]
  return dict(obs=obs,median=[statistics.median(x) for x in zip(*obs)])
for case in a.cases:
  starts=[(i%2==0)^a.reverse for i in range(a.pairs)]
  random.Random(a.seed).shuffle(starts)
  ds=[]
  for pair,bfirst in enumerate(starts):
    order=['base','candidate'] if bfirst else ['candidate','base']
    results={v:get(getattr(a,v),case) for v in order}
    delta=[100*(c/b-1) if b else None for b,c in zip(results['base']['median'],results['candidate']['median'])]
    ds.append(delta)
    print(json.dumps(dict(case=case,pair=pair,order=order,results=results,delta=delta)),flush=True)
  print(json.dumps(dict(case=case,median=[statistics.median([v for v in vals if v is not None]) if vals[0] is not None else None for vals in zip(*ds)],pairs=ds)),flush=True)
