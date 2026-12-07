#!/usr/bin/env python3
"""Usage: measure.py BASELINE CANDIDATE NGINX_ROOT NEW_OUTPUT_DIRECTORY.
NGINX_ROOT contains sbin/nginx, cert.pem and key.pem; ports 3013/3456 must be free.
"""
import json,os,subprocess,resource,hashlib,sys
from pathlib import Path
root=Path(sys.argv[4]).resolve();root.mkdir(parents=True,exist_ok=False)
binaries={'baseline':str(Path(sys.argv[1]).resolve()),'candidate':str(Path(sys.argv[2]).resolve())}
nginx_root=Path(sys.argv[3]).resolve()
server=root/'server';server.mkdir(exist_ok=True);(server/'logs').mkdir(exist_ok=True)
config=(Path(__file__).resolve().parents[1]/'nginx.conf').read_text().replace('3010','3013').replace('3453','3456')
(server/'nginx.conf').write_text(config)
for n in ['cert.pem','key.pem']:(server/n).write_bytes((nginx_root/n).read_bytes())
base=[str(nginx_root/'sbin/nginx'),'-p',str(server)+'/', '-c','nginx.conf']
subprocess.run(base+['-t'],check=True);subprocess.run(base,check=True)
rows=[]
def measure(binary,proto,mode,trial,seconds=5):
 label=f'final-{proto}-{mode}-{binary}-{trial}'
 flags=[] if proto=='h1' else ['--http3' if proto=='h3' else '--http2','-p','32']
 if mode!='unlimited':flags+=['--rate','10000','--latency-from','send' if mode=='send' else 'scheduled','--drain-timeout','2s']
 if mode=='batch1':flags+=['--batch-size','1']
 url='https://127.0.0.1:3456/' if proto=='h3' else 'http://127.0.0.1:3013/'
 cmd=[binaries[binary],'-j','-t','1','-c','4','-z',f'{seconds}s',*flags,url]
 before=resource.getrusage(resource.RUSAGE_CHILDREN)
 p=subprocess.run(cmd,text=True,capture_output=True,timeout=seconds+15)
 after=resource.getrusage(resource.RUSAGE_CHILDREN)
 (root/(label+'.stdout')).write_text(p.stdout);(root/(label+'.stderr')).write_text(p.stderr)
 assert p.returncode==0,(label,p.stderr)
 d=json.loads(p.stdout);assert d['requests']['errors']==0 and d['requests']['ok']==d['latencySamples'],(label,d)
 if mode!='unlimited':assert d['requests']['ok']==10000*seconds
 row=dict(label=label,binary=binary,protocol=proto,mode=mode,trial=trial,command=cmd,result=d,cpu_seconds=(after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime))
 if trial:
  rows.append(row);(root/'confirmation.json').write_text(json.dumps(rows,indent=2)+'\n')
 print(label, 'rps',round(d['requestsPerSec']), 'max_ms',round(d['latencySeconds']['max']*1000,3),'queue_ms',round(d.get('rate',{}).get('queueDelaySeconds',{}).get('max',0)*1000,3),flush=True)
try:
 for proto in ['h1','h2','h3']:
  for binary in ['baseline','candidate']:measure(binary,proto,'unlimited',0,1)
 for proto,mode,trials in [('h1','unlimited',3),('h2','unlimited',2),('h3','unlimited',2),('h1','scheduled',2),('h2','batch1',2),('h3','scheduled',1)]:
  for trial in range(1,trials+1):
   for binary in (['baseline','candidate'] if trial%2 else ['candidate','baseline']):
    measure(binary,proto,mode,trial,3)
finally:
 subprocess.run(base+['-s','quit'],check=True);(server/'key.pem').unlink(missing_ok=True)
