#!/usr/bin/env python3
"""HTTP/1 and HTTP/2 trace loopback controls with exact accounting."""
import pyarrow.parquet as pq
import pyarrow.compute as pc
import argparse, json, subprocess, statistics, resource, pathlib, tempfile, time, hashlib, random
p = argparse.ArgumentParser()
p.add_argument('baseline', type=pathlib.Path)
p.add_argument('candidate', type=pathlib.Path)
p.add_argument('h1peer', type=pathlib.Path)
p.add_argument('h2peer', type=pathlib.Path)
p.add_argument('--pairs', type=int, default=6)
p.add_argument('--reverse', action='store_true')
p.add_argument('--scale', type=int, default=1)
p.add_argument('--cases', nargs='+', choices=['h1','h2','h1-traced','h2-traced'], default=['h1-traced','h2-traced','h1','h2'])
p.add_argument('--seed', type=int, help='Randomize balanced pair starts with this seed')
p.add_argument('--client-cpu', default='6')
p.add_argument('--h2-peer-cpu', default='0')
a = p.parse_args()
bins = {'base': str(a.baseline.resolve()), 'cand': str(a.candidate.resolve())}
print(json.dumps(dict(meta=True, binaries={v: hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest() for v,path in bins.items()}, pairs=a.pairs, scale=a.scale, seed=a.seed, reverse=a.reverse, client_cpu=a.client_cpu, h2_peer_cpu=a.h2_peer_cpu)), flush=True)

def run(case, variant):
    h1 = case.startswith('h1')
    traced = case.endswith('traced')
    n = (131072 if traced else 262144) * a.scale
    with tempfile.TemporaryDirectory() as dirname:
        err = pathlib.Path(dirname) / 'err'
        with err.open('w') as serr:
            cmd = ['taskset', '-c', '0-3', str(a.h1peer.resolve()), '127.0.0.1:0', '64', 'fields'] if h1 else ['taskset', '-c', a.h2_peer_cpu, str(a.h2peer.resolve()), '0', '128', str(n // 128), '0']
            peer = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=serr, text=True)
            try:
                ready = peer.stdout.readline().strip()
                if h1:
                    info = json.loads(ready)
                    address = '127.0.0.1:' + str(info['port'])
                else:
                    assert ready.startswith('READY '), ready
                    address = '127.0.0.1:' + ready.split()[1]
                cli = ['taskset', '-c', a.client_cpu, bins[variant], '-j', '-t', '1', '-n', str(n), '-c', '64' if h1 else '1', '--timeout', '10s']
                if not h1:
                    cli += ['--http2', '-p', '128']
                if traced:
                    trace = pathlib.Path(dirname) / 'trace.parquet'
                    cli += ['--request-trace', str(trace)]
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
                        records = [json.loads(s)['served'] for s in err.read_text().splitlines() if s.startswith('{"served":')]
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
                trace_bytes = None
                if traced:
                    t = pq.read_table(trace)
                    assert t.num_rows == n and pc.count_distinct(t['request_id']).as_py() == n
                    assert pc.all(pc.equal(t['outcome'], 'success')).as_py() and pc.all(pc.equal(t['status'], 200)).as_py()
                    for lhs,rhs in [('admitted_ns','start_ns'),('start_ns','end_ns')]:
                        assert pc.all(pc.less_equal(t[lhs],t[rhs])).as_py()
                    assert t['observed_ns'].equals(t['end_ns']) and pc.subtract(t['end_ns'],t['start_ns']).equals(t['latency_ns'])
                    assert abs(pc.mean(t['latency_ns']).as_py() - r['latencySeconds']['mean'] * 1e9) <= 2
                    trace_bytes = trace.stat().st_size
                return dict(trace_bytes=trace_bytes, rps=r['requestsPerSec'], cpu=cpu, wall=wall, n=n, bytes=r['bytesReceived'], report=r, ledger=ledger)
            finally:
                if peer.poll() is None:
                    peer.terminate()
                    peer.wait(timeout=5)
for case in a.cases:
    changes = []
    starts = [(i % 2 == 0) ^ a.reverse for i in range(a.pairs)]
    if a.seed is not None:
        random.Random(a.seed).shuffle(starts)
    for i in range(-1, a.pairs):
        base_first = ((i % 2 == 0) ^ a.reverse) if i < 0 else starts[i]
        order = ['base', 'cand'] if base_first else ['cand', 'base']
        d = {v: run(case, v) for v in order}
        change = {k: 100 * (d['cand'][k] / d['base'][k] - 1) for k in ('rps', 'cpu', 'wall')}
        if i >= 0:
            changes.append(change)
        print(json.dumps(dict(case=case, pair=i, order=order, results=d, change=change)), flush=True)
    print(json.dumps(dict(case=case, median={k: statistics.median((r[k] for r in changes)) for k in changes[0]}, pairs=changes)), flush=True)
