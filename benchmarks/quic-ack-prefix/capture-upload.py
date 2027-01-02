import argparse,json,subprocess,pathlib,time,os,hashlib
p=argparse.ArgumentParser();p.add_argument('client');p.add_argument('peer');p.add_argument('out');p.add_argument('--reps',type=int,default=2048);p.add_argument('--sizes',type=int,nargs='+',default=[65543,262151]);p.add_argument('--parallel',type=int,nargs='+',default=[1,16]);p.add_argument('--cpu',default='6');a=p.parse_args()
out=pathlib.Path(a.out);out.mkdir(exist_ok=False)
for size in a.sizes:
 x=0xa73dc91b0e62f845;body=bytearray()
 for i in range(size):
  x^=(x<<13)&((1<<64)-1);x^=x>>7;x^=(x<<17)&((1<<64)-1)
  b=x&255;body.append(b+1 if b in (10,13) else b)
 path=out/f'body-{size}.bin';path.write_bytes(body)
 for par in a.parallel:
  d=out/f'{size}-{par}';d.mkdir()
  cmd=['taskset','-c','0-3',a.peer,str(size),str(512*1024),str(16*1024*1024)]
  peer=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
  try:
   addr=peer.stdout.readline().strip();assert addr.startswith('127.0.0.1:'),addr
   cli=['taskset','-c',a.cpu,a.client,'--http3','-H','Host: localhost','-j','-t','1','-n',str(a.reps),'-c','1','-p',str(par),'--timeout','15s','-d','@'+str(path),'https://'+addr+'/']
   env=dict(os.environ,SHB_ACK_CAPTURE=str(d/'acks.bin'))
   proc=subprocess.run(cli,capture_output=True,text=True,env=env,timeout=180,check=True)
   r=json.loads(proc.stdout)
   assert r['requests']['ok']==a.reps and r['requests']['errors']==0 and r['statusCodes']=={'200':a.reps} and r['latencySamples']==a.reps and r['requestBudget']=={'used':a.reps,'unresolved':0},r
   time.sleep(.05);o,e=peer.communicate('\n',timeout=15);assert peer.returncode==0,e
   ledger=json.loads(o)
   assert ledger=={'responses':a.reps,'validated_body_bytes':a.reps*size},ledger
   print(json.dumps(dict(size=size,parallel=par,report=r,ledger=ledger,ack_bytes=(d/'acks.bin').stat().st_size,body_sha256=hashlib.sha256(body).hexdigest())),flush=True)
  finally:
   if peer.poll() is None:peer.terminate();peer.wait(timeout=5)
