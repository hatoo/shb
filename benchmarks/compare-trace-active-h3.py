#!/usr/bin/env python3
"""Alternate native Quinn loopback runs, with optional tracing and exact peer ledgers."""
import pyarrow.parquet as pq
import pyarrow.compute as pc
import argparse, json, subprocess, statistics, resource, pathlib, tempfile, time, hashlib, random
p = argparse.ArgumentParser()
p.add_argument('baseline', type=pathlib.Path)
p.add_argument('candidate', type=pathlib.Path)
p.add_argument('peer', type=pathlib.Path)
p.add_argument('--pairs', type=int, default=6)
p.add_argument('--scale', type=int, default=1)
p.add_argument('--reverse', action='store_true')
p.add_argument('--aa', action='store_true')
p.add_argument('--seed', type=int, help='Randomize balanced pair starts with this seed')
p.add_argument('--cases', nargs='+', default=['trace1', 'trace8', 'plain1', 'plain8'])
p.add_argument('--client-cpu', default='6')
a = p.parse_args()
bins = {'base': str(a.baseline.resolve()), 'cand': str((a.baseline if a.aa else a.candidate).resolve())}
peer = str(a.peer.resolve())
print(json.dumps(dict(meta=True, binaries={v: hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest() for v, path in bins.items()}, peer=hashlib.sha256(pathlib.Path(peer).read_bytes()).hexdigest(), pairs=a.pairs, scale=a.scale, reverse=a.reverse, aa=a.aa, seed=a.seed, client_cpu=a.client_cpu)), flush=True)

def run(case, variant):
    pad = False
    traced = case.startswith('trace')
    c, p = (1, 64) if case.endswith('1') else (8, 8)
    n = (131072 if traced else 262144) * a.scale
    with tempfile.TemporaryDirectory() as dirname:
        d = pathlib.Path(dirname)
        (d / 'response.bin').write_bytes(bytes.fromhex('01070000d954023133000d78787878787878787878787878'))
        cmd = ['taskset', '-c', '0-3', peer, '--streams', str(p), '--max-live', str(c + 4), '--threads', '4', '--response', str(d / 'response.bin'), '--ready', str(d / 'ready'), '--events', str(d / 'events'), '--stop', str(d / 'stop')]
        if pad:
            cmd.append('--pad-to-mtu')
        with (d / 'err').open('w') as err:
            server = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=err)
            try:
                deadline = time.monotonic() + 10
                while not (d / 'ready').exists() or not (d / 'ready').read_text().strip():
                    assert server.poll() is None and time.monotonic() < deadline, (cmd, (d / 'err').read_text())
                    time.sleep(0.01)
                address = (d / 'ready').read_text().strip()
                client = ['taskset', '-c', a.client_cpu, bins[variant], '--http3', '-H', 'Host: localhost', '-j', '-t', '1', '-n', str(n), '-c', str(c), '-p', str(p), '--timeout', '10s', 'https://' + address + '/']
                if traced:
                    trace = d / 'trace.parquet'
                    client[-1:-1] = ['--request-trace', str(trace)]
                before = resource.getrusage(resource.RUSAGE_CHILDREN)
                start = time.monotonic()
                proc = subprocess.run(client, capture_output=True, text=True, check=True, timeout=180)
                wall = time.monotonic() - start
                after = resource.getrusage(resource.RUSAGE_CHILDREN)
                r = json.loads(proc.stdout)
                assert r['requests']['ok'] == n and r['requests']['errors'] == 0 and (r['statusCodes'] == {'200': n}) and (r['latencySamples'] == n) and (r['requestBudget'] == {'used': n, 'unresolved': 0}), r
                cpu = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
                # Wait for the peer's complete close records before stopping it.
                # This is after the measured client interval.
                deadline = time.monotonic() + 10
                while True:
                    rows = [json.loads(line) for line in (d / 'events').read_text().splitlines(keepends=True) if line.endswith('\n')]
                    if sum(x['event'] == 'connection' for x in rows) == c:
                        break
                    assert server.poll() is None and time.monotonic() < deadline, (d / 'err').read_text()
                    time.sleep(0.01)
                (d / 'stop').touch()
                server.wait(timeout=15)
                assert server.returncode == 0, (d / 'err').read_text()
                rows = [json.loads(x) for x in (d / 'events').read_text().splitlines()]
                sessions = [x for x in rows if x['event'] == 'connection']
                summary = [x for x in rows if x['event'] == 'summary'][0]
                assert len(sessions) == summary['admitted'] == c and summary['failed'] == summary['refused'] == 0 and (sum((x['requests'] for x in sessions)) == sum((x['finished'] for x in sessions)) == n) and (sum((x['response_bytes'] for x in sessions)) == 24 * n) and all((x['normal_close'] for x in sessions)), rows
                assert rows[0]['pad_to_mtu'] == pad, rows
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
                return dict(trace_bytes=trace_bytes, rps=r['requestsPerSec'], cpu=cpu, wall=wall, bytes=r['bytesReceived'], tx_bytes=sum((x['udp_tx_bytes'] for x in sessions)), tx_datagrams=sum((x['udp_tx_datagrams'] for x in sessions)), n=n, report=r, ledger=rows)
            finally:
                if server.poll() is None:
                    server.terminate()
                    server.wait(timeout=5)
for case in a.cases:
    ds = []
    starts = [(i % 2 == 0) ^ a.reverse for i in range(a.pairs)]
    if a.seed is not None:
        random.Random(a.seed).shuffle(starts)
    for i in range(-1, a.pairs):
        base_first = ((i % 2 == 0) ^ a.reverse) if i < 0 else starts[i]
        order = ['base', 'cand'] if base_first else ['cand', 'base']
        res = {v: run(case, v) for v in order}
        change = {k: 100 * (res['cand'][k] / res['base'][k] - 1) for k in ('rps', 'cpu', 'wall')}
        if i >= 0:
            ds.append(change)
        print(json.dumps(dict(case=case, pair=i, results=res, change=change)), flush=True)
    print(json.dumps(dict(case=case, median={k: statistics.median((x[k] for x in ds)) for k in ds[0]}, pairs=ds)), flush=True)
