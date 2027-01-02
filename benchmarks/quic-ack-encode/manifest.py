import pathlib,hashlib,collections,json
import sys
root=pathlib.Path(sys.argv[1])
for p in sorted(root.glob('*/**/acks.bin')):
 b=p.read_bytes();i=n=0;dist=collections.Counter()
 while i<len(b):
  size=int.from_bytes(b[i:i+2],'little');x=b[i+2:i+2+size];i+=2+size;n+=1
  j=1
  def vi():
   global j
   w=1<<(x[j]>>6);v=int.from_bytes(x[j:j+w],'big')&((1<<(w*8-2))-1);j+=w;return w,v
  w,h=vi();dw,d=vi();cw,c=vi();sw,s=vi()
  dist[str((w,dw,sw,c==0))]+=1
 assert i==len(b)
 print(json.dumps(dict(case=str(p.relative_to(root)),n=n,sha256=hashlib.sha256(b).hexdigest(),dist=dist)),flush=True)
