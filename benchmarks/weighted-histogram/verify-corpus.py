import json,pathlib,struct,sys,hashlib
root=pathlib.Path(sys.argv[1])
for log in sorted(root.glob('capture-*.jsonl')):
 name=log.stem.removeprefix('capture-');files=sorted((root/'corpus'/name).glob('*.groups'),key=lambda f:int(f.stem))
 results=[d['results'][v] for l in log.read_text().splitlines() if 'results' in (d:=json.loads(l)) for v in d.get('order',['base','cand'])]
 assert len(files)==len(results),(log,files)
 for f,res in zip(files,results):
  data=f.read_bytes();groups=list(struct.iter_unpack('<QQ',data));n=sum(w for _,w in groups)
  assert all(w==1 or w>=4 for _,w in groups)
  r=res['report']; assert n==r['latencySamples']==r['requests']['ok'] and n>2*len(groups)
  sorted_groups=sorted(groups);total=sum(v*w for v,w in sorted_groups);idx=0;end=sorted_groups[0][1]
  vals=[sorted_groups[0][0]/1e9,float(total)/float(n)/1e9,sorted_groups[-1][0]/1e9]
  for p in [10.,25.,50.,75.,90.,95.,99.,99.9,99.99]:
   rank=min(int(p/100*n),n-1)
   while rank>=end:
    idx+=1;end+=sorted_groups[idx][1]
   vals.append(sorted_groups[idx][0]/1e9)
  report=r['latencySeconds'];actual=[report['min'],report['mean'],report['max']]+[report['percentiles']['p'+format(p,'g')] for p in [10.,25.,50.,75.,90.,95.,99.,99.9,99.99]]
  # JSON floating formatting round-trips Rust f64.
  assert [struct.pack('d',x) for x in vals]==[struct.pack('d',x) for x in actual],(f,vals,actual)
  bits=[struct.unpack('Q',struct.pack('d',x))[0] for x in vals]
  print(json.dumps(dict(case=name,file=f.name,sha256=hashlib.sha256(data).hexdigest(),groups=len(groups),samples=n,summary_bits=bits,probe=res['capture'])))
