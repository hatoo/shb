import argparse,json,random,statistics,subprocess,pathlib,hashlib,itertools,math
p=argparse.ArgumentParser();p.add_argument('base');p.add_argument('cand');p.add_argument('--seed',type=int,default=124);p.add_argument('--reverse',action='store_true');p.add_argument('--cpu',default='6');p.add_argument('--scale',type=int,default=2);p.add_argument('--cases',nargs='+',default=['empty8','empty2','one8','one2','burst8','burst2']);a=p.parse_args()
bins={'base':a.base,'cand':a.cand,'control':a.base}
print(json.dumps(dict(meta=True,hashes={k:hashlib.sha256(pathlib.Path(v).read_bytes()).hexdigest() for k,v in bins.items()},blocks=6,seed=a.seed,reverse=a.reverse,cpu=a.cpu,scale=a.scale)),flush=True)
for mode,count,n in [('empty',8,2000000),('empty',2,2000000),('one',8,300000),('one',2,300000),('burst',8,50000),('burst',2,150000)]:
    if mode+str(count) not in a.cases:continue
    n*=a.scale;orders=list(itertools.permutations(('base','cand','control')));random.Random(a.seed).shuffle(orders)
    if a.reverse:orders=[tuple(reversed(o)) for o in reversed(orders)]
    ds=[]
    for i,order in enumerate([('base','cand','control'),*orders],-1):
        rows={v:json.loads(subprocess.check_output(['taskset','-c',a.cpu,bins[v],mode,str(count),str(n)])) for v in order}
        b,c,q=[rows[v]['cpu_ns'] for v in ('base','cand','control')];ch=dict(cpu=100*(c/math.sqrt(b*q)-1),cpu_vs_base=100*(c/b-1),cpu_vs_control=100*(c/q-1),aa=100*(q/b-1),ns_saved=(math.sqrt(b*q)-c)/n)
        if i>=0:ds.append(ch)
        print(json.dumps(dict(mode=mode,count=count,block=i,order=order,results=rows,change=ch)),flush=True)
    print(json.dumps(dict(mode=mode,count=count,median={k:statistics.median(d[k] for d in ds) for k in ds[0]},blocks=ds)),flush=True)
