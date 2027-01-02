#!/usr/bin/env python3
"""Alternate native Quinn loopback runs, with optional application datagram padding and exact peer ledgers."""
import argparse, json, subprocess, statistics, resource, pathlib, tempfile, time, hashlib, random, itertools, math, re, os
p = argparse.ArgumentParser()
p.add_argument('baseline', type=pathlib.Path)
p.add_argument('candidate', type=pathlib.Path)
p.add_argument('peer', type=pathlib.Path)
p.add_argument('--pairs', type=int, default=6)
p.add_argument('--scale', type=int, default=1)
p.add_argument('--requests',type=int,help='override request count per client')
p.add_argument('--body-bytes',type=int,default=13,help='exact HTTP/3 response DATA payload length')
p.add_argument('--reverse', action='store_true')
p.add_argument('--aa', action='store_true')
p.add_argument('--cases', nargs='+', default=['pad1', 'plain1', 'pad8', 'plain8'])
p.add_argument('--client-cpu', default='6')
p.add_argument('--peer-cpus', default='0-3')
p.add_argument('--recv-count',type=pathlib.Path,help='optional recvmmsg counting preload; instrumented timings are not performance evidence')
p.add_argument('--triplets',action='store_true')
p.add_argument('--seed',type=int,default=124)
a = p.parse_args()
if a.requests is not None and a.requests < 1:p.error('requests must be positive')
if not 0 <= a.body_bytes < (1 << 30):p.error('body size out of range')
if a.triplets and (a.pairs < 6 or a.pairs % 6):p.error('triplets require multiple of six')
bins = {'base': str(a.baseline.resolve()), 'cand': str((a.baseline if a.aa else a.candidate).resolve())}
if a.triplets: bins['control']=bins['base']
peer = str(a.peer.resolve())
print(json.dumps(dict(meta=True, binaries={v: hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest() for v, path in bins.items()}, peer=hashlib.sha256(pathlib.Path(peer).read_bytes()).hexdigest(), pairs=a.pairs, scale=a.scale, requests=a.requests, body_bytes=a.body_bytes, reverse=a.reverse, aa=a.aa, triplets=a.triplets, seed=a.seed, client_cpu=a.client_cpu, peer_cpus=a.peer_cpus,recv_count=bool(a.recv_count))), flush=True)

def run(case, variant):
    pad = case.startswith('pad')
    c, p = (32, 1) if case.endswith('32') else (4, 16) if case.endswith('4') else (1, 64) if case.endswith('1') else (8, 8)
    n = a.requests or 262144 * a.scale
    with tempfile.TemporaryDirectory() as dirname:
        d = pathlib.Path(dirname)
        def varint(n):
            if n < 64:return bytes([n])
            if n < 16384:return (n|0x4000).to_bytes(2,'big')
            return (n|0x80000000).to_bytes(4,'big')
        length=str(a.body_bytes).encode()
        fields=bytes.fromhex('0000d954')+bytes([len(length)])+length
        response=b'\x01'+varint(len(fields))+fields+b'\x00'+varint(a.body_bytes)+b'x'*a.body_bytes
        (d / 'response.bin').write_bytes(response)
        cmd = ['taskset', '-c', a.peer_cpus, peer, '--streams', str(p), '--max-live', str(c + 4), '--threads', '4', '--response', str(d / 'response.bin'), '--ready', str(d / 'ready'), '--events', str(d / 'events'), '--stop', str(d / 'stop')]
        if pad:
            cmd.append('--pad-to-mtu')
        with (d / 'err').open('w') as err:
            server = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=err)
            try:
                deadline = time.monotonic() + 10
                # std::fs::write may briefly expose a partially written address.
                # The loopback kernel chooses a five-digit ephemeral port.
                while True:
                    address=(d/'ready').read_text().strip() if (d/'ready').exists() else ''
                    if re.fullmatch(r'127\.0\.0\.1:[1-9][0-9]{4}',address):
                        break
                    assert server.poll() is None and time.monotonic() < deadline, (cmd, (d/'err').read_text())
                    time.sleep(0.01)
                client = ['taskset', '-c', a.client_cpu, bins[variant], '--http3', '-H', 'Host: localhost', '-j', '-t', '1', '-n', str(n), '-c', str(c), '-p', str(p), '--timeout', '10s', 'https://' + address + '/']
                before = resource.getrusage(resource.RUSAGE_CHILDREN)
                start = time.monotonic()
                env=os.environ.copy()
                if a.recv_count:
                    env['LD_PRELOAD']=str(a.recv_count.resolve())
                proc = subprocess.run(client, capture_output=True, text=True, check=True, timeout=180,env=env)
                wall = time.monotonic() - start
                after = resource.getrusage(resource.RUSAGE_CHILDREN)
                r = json.loads(proc.stdout)
                assert r['requests']['ok'] == n and r['requests']['errors'] == 0 and (r['statusCodes'] == {'200': n}) and (r['latencySamples'] == n) and (r['requestBudget'] == {'used': n, 'unresolved': 0}), r
                cpu = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
                (d / 'stop').touch()
                server.wait(timeout=15)
                assert server.returncode == 0, (d / 'err').read_text()
                rows = [json.loads(x) for x in (d / 'events').read_text().splitlines()]
                sessions = [x for x in rows if x['event'] == 'connection']
                summary = [x for x in rows if x['event'] == 'summary'][0]
                assert len(sessions) == summary['admitted'] == c and summary['failed'] == summary['refused'] == 0 and (sum((x['requests'] for x in sessions)) == sum((x['finished'] for x in sessions)) == n) and (sum((x['response_bytes'] for x in sessions)) == len(response) * n) and all((x['normal_close'] for x in sessions)), rows
                assert rows[0]['pad_to_mtu'] == pad, rows
                return dict(probe=[line for line in proc.stderr.splitlines() if line.startswith('SHB_RECV_PROBE')],rps=r['requestsPerSec'], cpu=cpu, wall=wall, bytes=r['bytesReceived'], tx_bytes=sum((x['udp_tx_bytes'] for x in sessions)), tx_datagrams=sum((x['udp_tx_datagrams'] for x in sessions)), n=n, report=r, ledger=rows)
            finally:
                if server.poll() is None:
                    server.terminate()
                    server.wait(timeout=5)
for case in a.cases:
    if a.triplets:
        orders=list(itertools.permutations(('base','cand','control')))*(a.pairs//6)
        random.Random(a.seed).shuffle(orders)
        if a.reverse:orders=[tuple(reversed(order)) for order in reversed(orders)]
        ds=[]
        for i,order in enumerate([('base','cand','control'),*orders],-1):
            rows={v:run(case,v) for v in order}
            ch={}
            for k in ('rps','cpu','wall'):
                b,c,q=(rows[v][k] for v in ('base','cand','control'))
                ch[k]=100*(c/math.sqrt(b*q)-1)
                ch[k+'_vs_base']=100*(c/b-1)
                ch[k+'_vs_control']=100*(c/q-1)
                ch[k+'_aa']=100*(q/b-1)
            if i>=0:ds.append(ch)
            print(json.dumps(dict(case=case,block=i,order=order,results=rows,change=ch)),flush=True)
        print(json.dumps(dict(case=case,median={k:statistics.median(d[k] for d in ds) for k in ds[0]},blocks=ds)),flush=True)
        continue
    ds = []
    for i in range(-1, a.pairs):
        order = ['base', 'cand'] if (i % 2 == 0) ^ a.reverse else ['cand', 'base']
        res = {v: run(case, v) for v in order}
        change = {k: 100 * (res['cand'][k] / res['base'][k] - 1) for k in ('rps', 'cpu', 'wall')}
        if i >= 0:
            ds.append(change)
        print(json.dumps(dict(case=case, pair=i, results=res, change=change)), flush=True)
    print(json.dumps(dict(case=case, median={k: statistics.median((x[k] for x in ds)) for k in ds[0]}, pairs=ds)), flush=True)
