#!/usr/bin/env python3
"""Fixed-count native GOAWAY trials with exact retry and response accounting."""
import argparse
import hashlib
import json
import os
import signal
import subprocess
import time
from pathlib import Path

from report_accounting import validate_sample_accounting


def audit(report, events, streams, workers, rounds, mode):
    validate_sample_accounting(report)
    half = workers * rounds if mode == 'half' else 0
    expected = workers * (rounds * (streams // 2 if half else streams) + streams)
    if report['requests'] != dict(total=expected, ok=expected, errors=0, connectErrors=0):
        raise ValueError('request totals')
    if report['requestBudget'] != dict(used=expected, unresolved=0):
        raise ValueError('budget or final drain')
    if report['statusCodes'] != {'200': expected} or report['protocol'] != 'HTTP/3':
        raise ValueError('status or protocol')
    if report['threads'] != workers or report['connections'] != workers:
        raise ValueError('worker configuration')
    if events[0]['event'] != 'config' or events[-1]['event'] != 'summary':
        raise ValueError('missing ledger endpoints')
    config, summary = events[0], events[-1]
    if (config['streams'], config['mode'], config['response_bytes']) != (streams, mode, 24):
        raise ValueError('peer configuration')
    admitted, batches, retired, unstarted = set(), {}, set(), set()
    for event in events[1:-1]:
        kind, identity = event['event'], event['id']
        if kind == 'admitted':
            if identity != len(admitted):
                raise ValueError('admission order')
            admitted.add(identity)
            continue
        if identity not in admitted:
            raise ValueError('unknown connection')
        if kind == 'batch':
            accepted = streams // 2 if identity < half else streams
            if identity in batches or identity in unstarted:
                raise ValueError('duplicate batch')
            if (event['requests'], event['accepted'], event['cancelled'], event['cutoff'],
                    event['response_bytes']) != (streams, accepted, streams-accepted, accepted*4, accepted*24):
                raise ValueError('batch ledger')
            batches[identity] = event
        elif kind == 'retired':
            if identity not in batches or identity in retired or event['idle'] or event['application_close'] != 256:
                raise ValueError('retirement before drain or abnormal close')
            retired.add(identity)
        elif kind == 'unstarted':
            if (identity in batches or identity in unstarted or event['requests'] != 0
                    or event['control_bytes'] not in (0, 3)
                    or event.get('shutdown')
                    or (event['transport_close'], event['application_close']) not in ((12, None), (None, 256))):
                raise ValueError('invalid zero-request terminal')
            unstarted.add(identity)
        else:
            raise ValueError('partial or unknown peer event')
    if admitted != set(batches) | unstarted or retired != set(batches) or len(unstarted) > workers:
        raise ValueError('unfinished peer connection')
    if summary['admitted'] != len(admitted) or summary['refused'] or summary['failed']:
        raise ValueError('peer failure')
    if not workers <= summary['peak_live'] <= config['max_live']:
        raise ValueError('live peer bound')
    attempts = sum(row['requests'] for row in batches.values())
    cancelled = sum(row['cancelled'] for row in batches.values())
    accepted = sum(row['accepted'] for row in batches.values())
    if accepted != expected or attempts - cancelled != expected or cancelled != half * streams // 2:
        raise ValueError('wire attempts/retries/samples mismatch')
    return dict(wire_attempts=attempts, retries=cancelled, samples=accepted,
                budget_used=expected, unresolved=0, batches=len(batches),
                zero_request_terminals=len(unstarted), peak_live=summary['peak_live'])


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def timing(path):
    user, system, wall, rss = path.read_text().split()
    return dict(user_seconds=float(user), system_seconds=float(system),
                wall_seconds=float(wall), max_rss_kib=int(rss))


def run(args):
    args.output.mkdir(parents=True, exist_ok=False)
    ready, stop, events = [args.output / name for name in ('ready', 'stop', 'events.jsonl')]
    identities = {str(p): digest(p) for p in (args.shb, args.peer)}
    half = args.workers * args.rounds if args.mode == 'half' else 0
    count = args.workers * (args.rounds * (args.streams // 2 if half else args.streams) + args.streams)
    peer_command = ['taskset', '-c', args.peer_cpus, str(args.peer), '--streams', str(args.streams),
                    '--mode', args.mode, '--half-connections', str(half),
                    '--ready', str(ready), '--stop', str(stop), '--events', str(events)]
    row = dict(binary_sha256=identities, streams=args.streams, workers=args.workers,
               rounds=args.rounds, mode=args.mode, peer_command=peer_command,
               client_cpus=args.client_cpus, peer_cpus=args.peer_cpus, passed=False)
    def measured(command, name):
        return ['/usr/bin/time', '-f', '%U %S %e %M', '-o', str(args.output / (name + '.time')), *command]
    with (args.output / 'peer.log').open('x') as peer_log:
        peer = subprocess.Popen(measured(peer_command, 'peer'), stdout=peer_log,
                                stderr=subprocess.STDOUT, start_new_session=True)
        try:
            deadline = time.monotonic() + 10
            while not ready.exists() or not ready.read_text().strip():
                if peer.poll() is not None or time.monotonic() > deadline:
                    raise ValueError('peer did not become ready')
                time.sleep(.01)
            command = ['taskset', '-c', args.client_cpus, str(args.shb), '--http3', '--json',
                       '-t', str(args.workers), '-c', str(args.workers), '-p', str(args.streams),
                       '-n', str(count), '--batch-linger', '1', '--timeout', '10s',
                       '-H', 'Host: localhost', 'https://' + ready.read_text().strip() + '/']
            row['client_command'] = command
            with (args.output / 'client.json').open('x') as stdout, (args.output / 'client.stderr').open('x') as stderr:
                client = subprocess.Popen(measured(command, 'client'), stdout=stdout,
                                          stderr=stderr, start_new_session=True)
                try:
                    client.wait(timeout=180)
                except subprocess.TimeoutExpired:
                    os.killpg(client.pid, signal.SIGKILL)
                    client.wait()
                    raise
            row['client_exit'] = client.returncode
            if client.returncode:
                raise ValueError('client failed')
            # Only zero-request terminals can remain after a fully drained client.
            # Wait for normal close reception before stopping the independent peer.
            time.sleep(.05)
        except Exception as error:
            row['failure'] = repr(error)
        finally:
            stop.touch(exist_ok=False)
            try:
                peer.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(peer.pid, signal.SIGKILL)
                peer.wait()
                row['failure'] = 'peer shutdown deadline'
            row['peer_exit'] = peer.returncode
    try:
        if row.get('failure') or peer.returncode:
            raise ValueError(row.get('failure', 'peer failed'))
        report = json.loads((args.output / 'client.json').read_text())
        ledger = [json.loads(line) for line in events.read_text().splitlines()]
        row['accounting'] = audit(report, ledger, args.streams, args.workers, args.rounds, args.mode)
        row['client_cpu'] = timing(args.output / 'client.time')
        row['peer_cpu'] = timing(args.output / 'peer.time')
        row['report'] = report
        if identities != {str(p): digest(p) for p in (args.shb, args.peer)}:
            raise ValueError('binary changed')
        row['passed'] = True
    except Exception as error:
        row['failure'] = repr(error)
    (args.output / 'result.json').write_text(json.dumps(row, indent=2) + '\n')
    if not row['passed']:
        raise ValueError(row['failure'])
    print(json.dumps(dict(output=str(args.output), **row['accounting'], rps=report['requestsPerSec'])))
    return row


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--shb', type=Path, required=True)
    parser.add_argument('--peer', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--streams', type=int, choices=(8, 512, 4096), default=512)
    parser.add_argument('--workers', type=int, choices=(1, 2), default=1)
    parser.add_argument('--rounds', type=int, default=1)
    parser.add_argument('--mode', choices=('half', 'empty'), default='half')
    parser.add_argument('--client-cpus', default='16')
    parser.add_argument('--peer-cpus', default='0')
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error('rounds must be positive')
    if args.workers == 2 and args.mode == 'half' and args.rounds != 1:
        parser.error('two-worker half mode is the single-rejection correctness cohort')
    run(args)
