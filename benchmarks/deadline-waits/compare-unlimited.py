#!/usr/bin/env python3
"""Usage: compare-unlimited.py BASELINE ORIGINAL_PR CANDIDATE NGINX_ROOT NEW_OUTPUT.
Pins the client to CPU 0 and one nginx worker to CPU 2; ports 3013/3456 must be free.
"""
import json,os,subprocess,resource,hashlib,itertools,sys
from pathlib import Path
root=Path(sys.argv[5]).resolve();root.mkdir(parents=True,exist_ok=False)
binaries=dict(zip(['baseline','before-isolation','candidate'],map(lambda p:str(Path(p).resolve()),sys.argv[1:4])))
nginx_root=Path(sys.argv[4]).resolve()
server=root/'server';server.mkdir(exist_ok=True);(server/'logs').mkdir(exist_ok=True)
config=(Path(__file__).resolve().parents[1]/'nginx.conf').read_text().replace('3010','3013').replace('3453','3456').replace('worker_processes auto;', 'worker_processes 1;\nworker_cpu_affinity 00000000000100;')
(server/'nginx.conf').write_text(config)
for n in ['cert.pem','key.pem']:(server/n).write_bytes((nginx_root/n).read_bytes())
base=[str(nginx_root/'sbin/nginx'),'-p',str(server)+'/', '-c','nginx.conf']
subprocess.run(base+['-t'],check=True);subprocess.run(base,check=True)
rows=[]
def measure(binary,proto,mode,trial,seconds=5):
 label=f'separated-{proto}-{mode}-{binary}-{trial}'
 flags=[] if proto=='h1' else ['--http3' if proto=='h3' else '--http2','-p','32']
 if mode!='unlimited':flags+=['--rate','10000','--latency-from','send' if mode=='send' else 'scheduled','--drain-timeout','2s']
 if mode=='batch1':flags+=['--batch-size','1']
 url='https://127.0.0.1:3456/' if proto=='h3' else 'http://127.0.0.1:3013/'
 cmd=['taskset','-c','0',binaries[binary],'-j','-t','1','-c','4','-z',f'{seconds}s',*flags,url]
 before=resource.getrusage(resource.RUSAGE_CHILDREN)
 p=subprocess.run(cmd,text=True,capture_output=True,timeout=seconds+15)
 after=resource.getrusage(resource.RUSAGE_CHILDREN)
 (root/(label+'.stdout')).write_text(p.stdout);(root/(label+'.stderr')).write_text(p.stderr)
 assert p.returncode==0,(label,p.stderr)
 d=json.loads(p.stdout);assert d['requests']['errors']==0 and d['requests']['ok']==d['latencySamples'],(label,d)
 if mode!='unlimited':assert d['requests']['ok']==10000*seconds
 row=dict(label=label,binary=binary,protocol=proto,mode=mode,trial=trial,command=cmd,result=d,cpu_seconds=(after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime),user_seconds=after.ru_utime-before.ru_utime,system_seconds=after.ru_stime-before.ru_stime,voluntary_switches=after.ru_nvcsw-before.ru_nvcsw,involuntary_switches=after.ru_nivcsw-before.ru_nivcsw)
 if trial:
  rows.append(row);(root/'separated.json').write_text(json.dumps(rows,indent=2)+'\n')
 print(label, 'rps',round(d['requestsPerSec']), 'max_ms',round(d['latencySeconds']['max']*1000,3),'queue_ms',round(d.get('rate',{}).get('queueDelaySeconds',{}).get('max',0)*1000,3),flush=True)
try:
 for proto in ['h1','h2','h3']:
  for binary in ['baseline','before-isolation','candidate']:measure(binary,proto,'unlimited',0,1)
 for proto,mode,trials in [('h1','unlimited',6),('h2','unlimited',3),('h3','unlimited',3),('h1','scheduled',1),('h2','batch1',1),('h3','scheduled',1)]:
  for trial in range(1,trials+1):
   for binary in list(itertools.permutations(['baseline','before-isolation','candidate']))[(trial-1)%6]:
    measure(binary,proto,mode,trial,5 if proto=='h1' and mode=='unlimited' else 3)
finally:
 subprocess.run(base+['-s','quit'],check=True);(server/'key.pem').unlink(missing_ok=True)
