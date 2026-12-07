#!/usr/bin/env python3
"""Usage: measure.py PLAN.json NGINX_ROOT. Requires CPUs 0/2 and ports 3013/3456."""
import hashlib, json, os, subprocess, sys
from pathlib import Path
plan = Path(sys.argv[1])
cases = json.loads(plan.read_text())
root = plan.with_suffix('')
root.mkdir(exist_ok=False)
nginx = Path(sys.argv[2]).resolve()
server = root.resolve() / 'server'
(server / 'logs').mkdir(parents=True)
s = Path('benchmarks/nginx.conf').read_text().replace('3010', '3013').replace('3453', '3456').replace('worker_processes auto;', 'worker_processes 1;\nworker_cpu_affinity 00000100;')
(server / 'nginx.conf').write_text(s)
for n in ['cert.pem', 'key.pem']:
    (server / n).write_bytes((nginx / n).read_bytes())
cmd = [str(nginx / 'sbin/nginx'), '-p', str(server) + '/', '-c', 'nginx.conf']
subprocess.run(cmd, check=True)
results = []
try:
    for case in cases:
        label = case['label']
        binary = Path(case.get('binary', 'diagnostics/bin/baseline')).resolve()
        proto = case.get('protocol', 'h1')
        seconds = case.get('seconds', 5)
        flags = [] if proto == 'h1' else ['--http2' if proto == 'h2' else '--http3', '-p', '32']
        if case.get('rate'):
            flags += ['--rate', str(case['rate']), '--latency-from', 'scheduled']
        if case.get('trace', True):
            flags += ['--request-trace', str((root / (label + '.parquet')).resolve())]
        url = 'https://127.0.0.1:3456/' if proto == 'h3' else 'http://127.0.0.1:3013/'
        command = ['taskset', '-c', '0', str(binary), '-j', '-t', '1', '-c', '4', '-z', f'{seconds}s', *flags, *case.get('flags', []), url]
        p = subprocess.run(command, env={**os.environ, **case.get('env', {})}, capture_output=True, text=True, timeout=seconds + 30)
        (root / (label + '.stdout')).write_text(p.stdout)
        (root / (label + '.stderr')).write_text(p.stderr)
        assert p.returncode == 0, (label, p.stderr)
        r = json.loads(p.stdout)
        assert r['requests']['errors'] == 0, (label, r)
        assert r['requests']['ok'] == r['latencySamples'], (label, r)
        if case.get('rate'):
            expected = seconds * case['rate']
            assert r['requests']['ok'] == expected and r['rate']['issued'] == expected and (r['rate']['queuedAtExit'] == 0), (label, r)
        results.append(dict(case=case, command=command, sha256=hashlib.sha256(binary.read_bytes()).hexdigest(), result=r))
        (root / 'results.json').write_text(json.dumps(results, indent=2) + '\n')
        print(label, round(r['requestsPerSec']), flush=True)
finally:
    subprocess.run(cmd + ['-s', 'quit'], check=True)
    (server / 'key.pem').unlink(missing_ok=True)
