#!/usr/bin/env python3
import argparse,json,statistics,subprocess,random
p=argparse.ArgumentParser();p.add_argument('base');p.add_argument('cand');p.add_argument('--pairs',type=int,default=6);p.add_argument('--scale',type=int,default=1);p.add_argument('--seed',type=int,default=123);p.add_argument('--reverse',action='store_true');p.add_argument('--cases',nargs='+',default=['chunked:65536:1500000','many:65536:200000','twohex:65536:500000','mixed:65536:500000','big:65536:750000','extensions:65536:300000','empty:65536:1500000','line:65536:1500000','many:17:100000','mixed:1024:250000','ordinary:65536:2000000','nginx:65536:1500000','nginx:16:500000']);a=p.parse_args()
for case in a.cases:
    fixture,receive,n=case.split(':');n=int(n)*a.scale;changes=[]
    starts=[(i%2==0)^a.reverse for i in range(a.pairs)];random.Random(a.seed).shuffle(starts)
    for pair,basefirst in enumerate(starts):
        order=['base','cand'] if basefirst else ['cand','base'];results={}
        for v in order:
            r=subprocess.run(['taskset','-c','6',getattr(a,v),fixture,receive,str(n)],check=True,capture_output=True,text=True)
            rows=[list(map(int,l.split(','))) for l in r.stdout.splitlines()];assert len(rows)==5 and all(x[2]==n for x in rows)
            results[v]={'samples':rows,'median':statistics.median(x[0] for x in rows)}
        change=100*(results['cand']['median']/results['base']['median']-1);changes.append(change)
        print(json.dumps(dict(case=case,n=n,pair=pair,order=order,results=results,change=change)),flush=True)
    print(json.dumps(dict(case=case,n=n,median=statistics.median(changes),pairs=changes)),flush=True)
