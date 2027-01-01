#!/usr/bin/env python3
"""HTTP/1 and HTTP/2 loopback controls with exact accounting."""
import argparse, json, subprocess, statistics, resource, pathlib, tempfile, time, hashlib, random
p = argparse.ArgumentParser()
p.add_argument('baseline', type=pathlib.Path)
p.add_argument('candidate', type=pathlib.Path)
p.add_argument('h1peer', type=pathlib.Path)
p.add_argument('h2peer', type=pathlib.Path)
p.add_argument('--pairs', type=int, default=6)
p.add_argument('--reverse', action='store_true')
p.add_argument('--scale', type=int, default=1)
p.add_argument('--cases', nargs='+', choices=['h1','h2'], default=['h1','h2'])
p.add_argument('--seed', type=int, help='Randomize balanced pair starts with this seed')
p.add_argument("--connections",type=int,default=64)
p.add_argument("--peer-cpus",default="0-3")
p.add_argument("--client-cpu",default="6")
p.add_argument("--parallel",type=int,default=128)
a = p.parse_args()
bins = {'base': str(a.baseline.resolve()), 'cand': str(a.candidate.resolve())}

def run(case, variant):
    h1 = case == 'h1'
    n = (262144 if h1 else 524288) * a.scale
    with tempfile.TemporaryDirectory() as dirname:
        err = pathlib.Path(dirname) / 'err'
        with err.open('w') as serr:
            cmd = ['taskset', '-c', a.peer_cpus, str(a.h1peer.resolve()), '127.0.0.1:0', '64', 'fields'] if h1 else ['taskset', '-c', '0', str(a.h2peer.resolve()), '0', str(a.parallel), str(n // a.parallel), '0']
            peer = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=serr, text=True)
            try:
                ready = peer.stdout.readline().strip()
                if h1:
                    info = json.loads(ready)
                    address = '127.0.0.1:' + str(info['port'])
                else:
                    assert ready.startswith('READY '), ready
                    address = '127.0.0.1:' + ready.split()[1]
                cli = ['taskset', '-c', a.client_cpu, bins[variant], '-j', '-t', '1', '-n', str(n), '-c', str(a.connections) if h1 else '1', '--timeout', '10s']
                if not h1:
                    cli += ['--http2', '-p', str(a.parallel)]
                cli += ['http://' + address + '/']
                before = resource.getrusage(resource.RUSAGE_CHILDREN)
                start = time.monotonic()
                proc = subprocess.run(cli, capture_output=True, text=True, check=True, timeout=120)
                wall = time.monotonic() - start
                after = resource.getrusage(resource.RUSAGE_CHILDREN)
                r = json.loads(proc.stdout)
                assert r['requests']['ok'] == n and r['requests']['errors'] == 0 and (r['statusCodes'] == {'200': n}) and (r['latencySamples'] == n) and (r['requestBudget'] == {'used': n, 'unresolved': 0}), r
                cpu = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
                if h1:
                    assert r['bytesReceived'] == n * info['wire_bytes']
                    deadline = time.monotonic() + 4
                    while True:
                        records = [json.loads(s)['served'] for s in err.read_text().splitlines(keepends=True) if s.startswith('{"served":') and s.endswith('\n')]
                        if sum(records) == n:
                            break
                        assert time.monotonic() < deadline, (sum(records), n, err.read_text())
                        time.sleep(0.01)
                    ledger = {'served': sum(records), 'wire_bytes': info['wire_bytes']}
                else:
                    peer.wait(timeout=15)
                    assert peer.returncode == 0
                    ledger = json.loads(peer.stdout.readline())
                    assert ledger == dict(requests=n, responses=n, settings_acks=1), ledger
                return dict(capture=[l for l in proc.stderr.splitlines() if l.startswith("GROUP_CAPTURE")],rps=r['requestsPerSec'], cpu=cpu, wall=wall, n=n, bytes=r['bytesReceived'], report=r, ledger=ledger)
            finally:
                if peer.poll() is None:
                    peer.terminate()
                    peer.wait(timeout=5)
for case in a.cases:
    changes = []
    starts = [(i % 2 == 0) ^ a.reverse for i in range(a.pairs)]
    if a.seed is not None:
        random.Random(a.seed).shuffle(starts)
    for i in range(a.pairs):
        base_first = ((i % 2 == 0) ^ a.reverse) if i < 0 else starts[i]
        order = ['base', 'cand'] if base_first else ['cand', 'base']
        d = {v: run(case, v) for v in order}
        change = {k: 100 * (d['cand'][k] / d['base'][k] - 1) for k in ('rps', 'cpu', 'wall')}
        if i >= 0:
            changes.append(change)
        print(json.dumps(dict(case=case, pair=i, order=order, results=d, change=change)), flush=True)
    print(json.dumps(dict(case=case, median={k: statistics.median((r[k] for r in changes)) for k in changes[0]}, pairs=changes)), flush=True)
