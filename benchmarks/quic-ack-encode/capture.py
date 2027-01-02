import argparse,json,subprocess,pathlib,time,re,os
p=argparse.ArgumentParser()
p.add_argument('client');p.add_argument('peer');p.add_argument('out');p.add_argument('--requests',type=int,default=131072);p.add_argument('--body-bytes',type=int,default=13);p.add_argument('--cases',nargs='+',default=['plain1','plain8','pad8']);a=p.parse_args()
out=pathlib.Path(a.out);out.mkdir(exist_ok=True)
for case in a.cases:
 pad=case.startswith('pad');c,parallel=(1,64) if case.endswith('1') else (8,8)
 n=a.requests;body=a.body_bytes
 d=out/case;d.mkdir(exist_ok=False)
 def vi(n):
  if n<64:return bytes([n])
  if n<16384:return (n|0x4000).to_bytes(2,'big')
  return (n|0x80000000).to_bytes(4,'big')
 length=str(body).encode();fields=bytes.fromhex('0000d954')+bytes([len(length)])+length
 response=b'\x01'+vi(len(fields))+fields+b'\x00'+vi(body)+b'x'*body
 (d/'response.bin').write_bytes(response)
 cmd=['taskset','-c','0-3',a.peer,'--streams',str(parallel),'--max-live',str(c+4),'--threads','4','--response',str(d/'response.bin'),'--ready',str(d/'ready'),'--events',str(d/'events'),'--stop',str(d/'stop')]
 if pad:cmd.append('--pad-to-mtu')
 with (d/'err').open('w') as err:
  peer=subprocess.Popen(cmd,stdout=subprocess.DEVNULL,stderr=err)
  try:
   deadline=time.monotonic()+10
   while True:
    addr=(d/'ready').read_text().strip() if (d/'ready').exists() else ''
    if re.fullmatch(r'127\.0\.0\.1:[1-9][0-9]{4}',addr):break
    assert peer.poll() is None and time.monotonic()<deadline
    time.sleep(.01)
   cli=['taskset','-c','6',a.client,'--http3','-H','Host: localhost','-j','-t','1','-n',str(n),'-c',str(c),'-p',str(parallel),'--timeout','10s','https://'+addr+'/']
   env=dict(os.environ,SHB_ACK_CAPTURE=str(d/'acks.bin'))
   r=subprocess.run(cli,capture_output=True,text=True,check=True,timeout=180,env=env)
   report=json.loads(r.stdout)
   assert report['requests']['ok']==n and report['requests']['errors']==0 and report['statusCodes']=={'200':n} and report['latencySamples']==n and report['requestBudget']=={'used':n,'unresolved':0},report
   (d/'stop').touch();peer.wait(timeout=15);assert peer.returncode==0
   rows=[json.loads(x) for x in (d/'events').read_text().splitlines()]
   sessions=[x for x in rows if x['event']=='connection'];summary=[x for x in rows if x['event']=='summary'][0]
   assert len(sessions)==summary['admitted']==c and summary['failed']==summary['refused']==0 and sum(x['requests'] for x in sessions)==sum(x['finished'] for x in sessions)==n and sum(x['response_bytes'] for x in sessions)==len(response)*n and all(x['normal_close'] for x in sessions),rows
   print(json.dumps(dict(case=case,n=n,report=report,ledger=rows,ack_bytes=(d/'acks.bin').stat().st_size)),flush=True)
  finally:
   if peer.poll() is None:peer.terminate();peer.wait(timeout=5)
