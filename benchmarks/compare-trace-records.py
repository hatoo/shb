#!/usr/bin/env python3
"""Replay exact native Record corpora, checking full Parquet rows and encoded bytes."""
import argparse,hashlib,json,os,pathlib,random,statistics,subprocess,tempfile
import pyarrow.parquet as pq
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('baseline',type=pathlib.Path);p.add_argument('candidate',type=pathlib.Path)
p.add_argument('--corpora',nargs='+',required=True,type=pathlib.Path)
p.add_argument('--pairs',type=int,default=6);p.add_argument('--reps',type=int,default=3)
p.add_argument('--seed',type=int,default=124);p.add_argument('--reverse',action='store_true')
p.add_argument('--cpu',type=int,default=6);a=p.parse_args()
assert a.pairs>0 and a.reps>=2
bins={v:str(getattr(a,v).resolve()) for v in ['baseline','candidate']}
print(json.dumps(dict(meta=True,binaries={v:hashlib.sha256(pathlib.Path(b).read_bytes()).hexdigest() for v,b in bins.items()},pairs=a.pairs,reps=a.reps,seed=a.seed,reverse=a.reverse,cpu=a.cpu)),flush=True)
for corpus in a.corpora:
 corpus=corpus.resolve();source=corpus.with_suffix('.parquet')
 n=corpus.stat().st_size//75;assert corpus.stat().st_size==n*75
 expected=pq.read_table(source);assert expected.num_rows==n
 proto=expected.schema.metadata[b'shb.protocol'].decode()
 mode=dict(h1='h1',h2='unpaced',h3='h3-unpaced')[proto]
 sha=hashlib.sha256(corpus.read_bytes()).hexdigest()
 starts=[(i%2==0)^a.reverse for i in range(a.pairs)];random.Random(a.seed).shuffle(starts);changes=[]
 for i,start in enumerate(starts):
  order=['baseline','candidate'] if start else ['candidate','baseline']
  rows={};pairhash=None
  for v in order:
   with tempfile.TemporaryDirectory() as td:
    path=pathlib.Path(td)/'trace.parquet'
    env=dict(os.environ,TRACE_RECORDS=str(corpus))
    obs=[json.loads(x) for x in subprocess.check_output(['taskset','-c',str(a.cpu),bins[v],str(n),str(a.seed),mode,str(path),str(a.reps)],env=env,text=True).splitlines()]
    assert len(obs)==a.reps and all(x['rows']==n for x in obs)
    files=[pathlib.Path(str(path)+f'.{j}') for j in range(a.reps)]
    hashes=[hashlib.sha256(f.read_bytes()).hexdigest() for f in files]
    assert len(set(hashes))==1
    if pairhash is None:pairhash=hashes[0]
    assert pairhash==hashes[0]
    actual=pq.read_table(files[0])
    assert actual.equals(expected,check_metadata=False), (corpus,v)
    rows[v]=dict(cpu=statistics.median(x['cpu_ns'] for x in obs[1:]),bytes=obs[0]['bytes'],sha256=hashes[0],observations=obs)
  change=100*(rows['candidate']['cpu']/rows['baseline']['cpu']-1);changes.append(change)
  print(json.dumps(dict(corpus=corpus.name,corpus_sha256=sha,n=n,pair=i,order=order,results=rows,change=change)),flush=True)
 print(json.dumps(dict(corpus=corpus.name,n=n,corpus_sha256=sha,median=statistics.median(changes),pairs=changes)),flush=True)
