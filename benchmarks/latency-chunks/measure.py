#!/usr/bin/env python3
"""Compare two production release binaries against a private nginx instance.

Usage: measure.py BASELINE CANDIDATE NGINX CERT KEY OUTPUT_DIRECTORY
Requires nginx with HTTP/2 and HTTP/3 support, free ports 3011/3454 and io_uring.
Build both binaries with cargo build --release --locked before running.
"""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

baseline, candidate, nginx, cert, key, output = map(Path, sys.argv[1:])
binaries = {'baseline': str(baseline.resolve()), 'chunked': str(candidate.resolve())}
output.mkdir(parents=True, exist_ok=False)
rows = []
with tempfile.TemporaryDirectory(prefix='shb-latency-server-') as directory:
    server = Path(directory)
    (server / 'logs').mkdir()
    config = (Path(__file__).resolve().parents[1] / 'nginx.conf').read_text()
    (server / 'nginx.conf').write_text(config.replace('3010', '3011').replace('3453', '3454'))
    (server / 'cert.pem').write_bytes(cert.read_bytes())
    (server / 'key.pem').write_bytes(key.read_bytes())
    command = [str(nginx.resolve()), '-p', directory + '/', '-c', 'nginx.conf']
    subprocess.run(command + ['-t'], check=True)
    subprocess.run(command, check=True)
    try:
        for protocol in ['h3', 'h2', 'h1']:
            def measure(mode, seconds, label):
                flags = [] if protocol == 'h1' else ['--http3' if protocol == 'h3' else '--http2', '-p', '32']
                url = 'https://127.0.0.1:3454/' if protocol == 'h3' else 'http://127.0.0.1:3011/'
                args = [binaries[mode], '-j', *flags, '-t', '1', '-c', '4', '-z', f'{seconds}s', url]
                result = subprocess.run(args, text=True, capture_output=True, timeout=seconds + 30)
                (output / (label + '.stdout')).write_text(result.stdout)
                (output / (label + '.stderr')).write_text(result.stderr)
                assert result.returncode == 0, result.stderr
                data = json.loads(result.stdout)
                assert data['requests']['errors'] == 0
                assert data['statusCodes'] == {'200': data['requests']['ok']}
                assert data['latencySamples'] == data['requests']['ok']
                if label.startswith('warmup'):
                    return
                rows.append(dict(protocol=protocol, mode=mode, label=label, command=args,
                                 rps=data['requestsPerSec'], max_ms=data['latencySeconds']['max'] * 1000,
                                 p99_99_ms=data['latencySeconds']['percentiles']['p99.99'] * 1000))
                (output / 'summary.json').write_text(json.dumps(rows, indent=2) + '\n')
            for mode in binaries:
                measure(mode, 2, f'warmup-{protocol}-{mode}')
            for trial in range(3):
                for mode in (['baseline', 'chunked'] if trial % 2 == 0 else ['chunked', 'baseline']):
                    measure(mode, 10, f'{protocol}-{mode}-{trial + 1}')
    finally:
        subprocess.run(command + ['-s', 'quit'], check=True)
