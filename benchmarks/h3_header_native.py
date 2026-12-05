#!/usr/bin/env python3
"""Independent long-Huffman fixtures, full-wire oracle, and fixed-count trials.

Requires aioquic, pylsqpack and python-hpack. The peer never imports shb code.
Each invocation creates a fresh peer/socket/output directory. No timing result
is acceptance evidence until saturation, repetition and confirmation pass.
"""
import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
import signal
import ssl
import subprocess
import time

from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.buffer import Buffer, encode_uint_var
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import StreamDataReceived, StreamReset, ConnectionTerminated
from hpack.huffman import HuffmanEncoder
from hpack.huffman_constants import REQUEST_CODES, REQUEST_CODES_LENGTH
import pylsqpack

from report_accounting import validate_sample_accounting

REQUEST = b'\x01\x10\0\0\xd1\xd7\x50\x09localhost\xc1'
CASES = ('static', 'short', 'h4k', 'h16k', 'raw16k')


def integer(value, bits, mask):
    limit = (1 << bits) - 1
    if value < limit:
        return bytes([mask | value])
    out = bytearray([mask | limit])
    value -= limit
    while value >= 128:
        out.append((value & 127) | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def fixture(case):
    fields = [(b':status', b'200'), (b'content-length', b'13')]
    block = b'\0\0\xd9\x54\x0213'
    plain = encoded = b''
    if case != 'static':
        pattern = b'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:;= '
        length = {'short': 15, 'h4k': 4096, 'h16k': 16384, 'raw16k': 16384}[case]
        plain = (pattern * ((length + len(pattern) - 1) // len(pattern)))[:length]
        huffman = case != 'raw16k'
        encoded = HuffmanEncoder(REQUEST_CODES, REQUEST_CODES_LENGTH).encode(plain) if huffman else plain
        name = b'x-ignored'
        block += integer(len(name), 3, 0x20) + name
        block += integer(len(encoded), 7, 0x80 if huffman else 0) + encoded
        fields.append((name, plain))
    instructions, decoded = pylsqpack.Decoder(0, 0).feed_header(0, block)
    if instructions or decoded != fields or len(block) >= 32768:
        raise ValueError('independent QPACK fixture decode/bound')
    wire = b'\x01' + encode_uint_var(len(block)) + block + b'\0\x0d' + b'x' * 13
    return wire, fields, dict(case=case, plain_bytes=len(plain), encoded_bytes=len(encoded),
                             section_bytes=len(block), response_bytes=len(wire),
                             sha256=hashlib.sha256(wire).hexdigest())


def audit_wire(streams, count, case):
    wire, fields, _ = fixture(case)
    if set(streams) != {3} | set(range(0, count * 4, 4)):
        raise ValueError('missing or extra streams')
    if streams[3] != dict(wire='000400', fin=False):
        raise ValueError('unexpected control bytes or critical FIN')
    for sid in range(0, count * 4, 4):
        row = streams[sid]
        if row != dict(wire=wire.hex(), fin=True):
            raise ValueError('response bytes or FIN')
        buf = Buffer(data=bytes.fromhex(row['wire']))
        if buf.pull_uint_var() != 1:
            raise ValueError('HEADERS type')
        instructions, headers = pylsqpack.Decoder(0, 0).feed_header(sid, buf.pull_bytes(buf.pull_uint_var()))
        if instructions or headers != fields:
            raise ValueError('independent wire QPACK decode')
        if buf.pull_uint_var() != 0 or buf.pull_uint_var() != 13 or buf.pull_bytes(13) != b'x'*13 or not buf.eof():
            raise ValueError('full DATA body')
    return dict(samples=count, response_bytes=count*len(wire), body_bytes=count*13)


class Oracle(QuicConnectionProtocol):
    def __init__(self, *args, count, case, **kwargs):
        super().__init__(*args, **kwargs)
        self.count, self.case = count, case
        self.streams = {}
        self.done = asyncio.get_running_loop().create_future()

    def quic_event_received(self, event):
        if isinstance(event, (StreamReset, ConnectionTerminated)) and not self.done.done():
            self.done.set_exception(ValueError(f'unexpected terminal: {event}'))
        if not isinstance(event, StreamDataReceived):
            return
        row = self.streams.setdefault(event.stream_id, dict(wire='', fin=False))
        if (row['fin'] or len(row['wire']) + len(event.data)*2 > 65536
                or len(self.streams) > self.count + 1):
            if not self.done.done():
                self.done.set_exception(ValueError('wire bound or data after FIN'))
            return
        row['wire'] += event.data.hex()
        row['fin'] = event.end_stream
        if not self.done.done() and 3 in self.streams and sum(v['fin'] for v in self.streams.values()) == self.count:
            self.done.set_result(None)

    def start(self):
        for sid, wire in [(2, b'\0\x04\0'), (6, b'\x02'), (10, b'\x03')]:
            self._quic.send_stream_data(sid, wire)
        for sid in range(0, self.count*4, 4):
            self._quic.send_stream_data(sid, REQUEST, end_stream=True)
        self.transmit()


async def exchange(address, count, case):
    config = QuicConfiguration(is_client=True, alpn_protocols=['h3'], server_name='localhost',
                               max_data=4 << 20, max_stream_data=64 << 10)
    config.verify_mode = ssl.CERT_NONE
    host, port = address.rsplit(':', 1)
    async with connect(host, int(port), configuration=config,
                       create_protocol=lambda *a, **kw: Oracle(*a, count=count, case=case, **kw)) as client:
        client.start()
        await asyncio.wait_for(client.done, 20)
        await asyncio.wait_for(client.ping(), 5)
        counts = audit_wire(client.streams, count, case)
        client.close(error_code=0x100)
    audit_wire(client.streams, count, case)
    return dict(counts=counts, streams=client.streams)


def audit(report, events, count, workers, connections, streams, response_bytes):
    validate_sample_accounting(report)
    if report['requests'] != dict(total=count, ok=count, errors=0, connectErrors=0):
        raise ValueError('request totals')
    if report['requestBudget'] != dict(used=count, unresolved=0):
        raise ValueError('budget or final drain')
    if report['statusCodes'] != {'200': count} or report['protocol'] != 'HTTP/3':
        raise ValueError('status or protocol')
    if report['threads'] != workers or report['connections'] != connections:
        raise ValueError('worker configuration')
    return audit_peer(events, count, streams, response_bytes, connections)


def audit_peer(events, count, streams, response_bytes, max_connections):
    if events[0]['event'] != 'config' or events[-1]['event'] != 'summary':
        raise ValueError('missing ledger endpoints')
    config, summary, rows = events[0], events[-1], events[1:-1]
    if config['streams'] != streams or config['response_bytes'] != response_bytes:
        raise ValueError('peer config')
    if summary['refused'] or summary['failed'] or summary['admitted'] != len(rows):
        raise ValueError('peer failures or unaccounted connections')
    if not 1 <= len(rows) <= max_connections or not 1 <= summary['peak_live'] <= config['max_live']:
        raise ValueError('peer connection bound')
    if {r['id'] for r in rows} != set(range(len(rows))):
        raise ValueError('duplicate/missing connection')
    for row in rows:
        if (row['event'] != 'connection' or not row['normal_close']
                or row['requests'] != row['finished']
                or row['response_bytes'] != row['finished'] * response_bytes):
            raise ValueError('partial response or abnormal close')
    if sum(r['finished'] for r in rows) != count:
        raise ValueError('wire/sample mismatch')
    return dict(samples=count, unresolved=0, connections=len(rows),
                response_bytes=count*response_bytes, body_bytes=count*13,
                lost_packets=sum(r['lost_packets'] for r in rows),
                sent_packets=sum(r['sent_packets'] for r in rows))


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def timing(path):
    user, system, wall, rss = path.read_text().split()
    return dict(user_seconds=float(user), system_seconds=float(system),
                wall_seconds=float(wall), max_rss_kib=int(rss))


def thread_ticks(time_pid):
    children = Path(f'/proc/{time_pid}/task/{time_pid}/children').read_text().split()
    if len(children) != 1:
        raise ValueError('expected exactly one timed peer')
    rows = {}
    for path in Path(f'/proc/{children[0]}/task').iterdir():
        fields = (path/'stat').read_text().rsplit(')', 1)[1].split()
        rows[path.name] = int(fields[11]) + int(fields[12])
    return rows


def run(args):
    args.output.mkdir(parents=True, exist_ok=False)
    ready, stop, events = [args.output / n for n in ('ready', 'stop', 'events.jsonl')]
    wire, _, meta = fixture(args.case)
    response = args.output/'response.bin'
    response.write_bytes(wire)
    identities = {str(p): digest(p) for p in ([args.peer] if args.oracle else [args.shb, args.peer])}
    command = ['taskset', '-c', args.peer_cpus, str(args.peer), '--streams', str(args.streams),
               '--response', str(response), '--ready', str(ready), '--stop', str(stop),
               '--events', str(events), '--threads', '4']
    row = dict(fixture=meta, binary_sha256=identities, peer_command=command,
               client_cpus=args.client_cpus, peer_cpus=args.peer_cpus, passed=False)
    def measured(cmd, name):
        return ['/usr/bin/time', '-f', '%U %S %e %M', '-o', str(args.output/(name+'.time')), *cmd]
    with (args.output/'peer.log').open('x') as log:
        peer = subprocess.Popen(measured(command, 'peer'), stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            deadline = time.monotonic()+10
            while not ready.exists() or not ready.read_text().strip():
                if peer.poll() is not None or time.monotonic() > deadline:
                    raise ValueError('peer not ready')
                time.sleep(.01)
            address = ready.read_text().strip()
            before = thread_ticks(peer.pid)
            start = time.monotonic()
            if args.oracle:
                row['wire'] = asyncio.run(exchange(address, args.count, args.case))
            else:
                cmd = ['taskset', '-c', args.client_cpus, str(args.shb), '--http3', '--json',
                       '-t', str(args.workers), '-c', str(args.connections), '-p', str(args.streams),
                       '-n', str(args.count), '--batch-linger', '1', '--timeout', '10s',
                       '-H', 'Host: localhost', 'https://'+address+'/']
                row['client_command'] = cmd
                with (args.output/'client.json').open('x') as stdout, (args.output/'client.stderr').open('x') as stderr:
                    client = subprocess.Popen(measured(cmd, 'client'), stdout=stdout, stderr=stderr, start_new_session=True)
                    try:
                        client.wait(timeout=180)
                    except subprocess.TimeoutExpired:
                        os.killpg(client.pid, signal.SIGKILL)
                        client.wait()
                        raise
                row['client_exit'] = client.returncode
                if client.returncode:
                    raise ValueError('client failed')
            row['peer_active_wall'] = time.monotonic()-start
            after = thread_ticks(peer.pid)
            row['peer_thread_cpu_seconds'] = {tid:(ticks-before.get(tid, 0))/os.sysconf('SC_CLK_TCK') for tid,ticks in after.items()}
            time.sleep(.1)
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
        ledger = [json.loads(s) for s in events.read_text().splitlines()]
        if args.oracle:
            row['accounting'] = audit_peer(ledger, args.count, args.streams, len(wire), 1)
        else:
            report = json.loads((args.output/'client.json').read_text())
            row['accounting'] = audit(report, ledger, args.count, args.workers, args.connections, args.streams, len(wire))
            row['report'] = report
            row['client_cpu'] = timing(args.output/'client.time')
        row['peer_cpu'] = timing(args.output/'peer.time')
        if identities != {p:digest(p) for p in identities}:
            raise ValueError('binary changed')
        row['passed'] = True
    except Exception as error:
        row['failure'] = repr(error)
    (args.output/'result.json').write_text(json.dumps(row, indent=2)+'\n')
    if not row['passed']:
        raise ValueError(row['failure'])
    print(json.dumps(dict(output=str(args.output), **row['accounting'])))
    return row


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--shb', type=Path)
    parser.add_argument('--peer', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--case', choices=CASES, required=True)
    parser.add_argument('--count', type=int, default=4099)
    parser.add_argument('--streams', type=int, default=32)
    parser.add_argument('--connections', type=int, default=8)
    parser.add_argument('--workers', type=int, choices=(1, 2), default=1)
    parser.add_argument('--client-cpus', default='16')
    parser.add_argument('--peer-cpus', default='0,2,4,6')
    parser.add_argument('--oracle', action='store_true')
    args = parser.parse_args()
    if not 1 <= args.connections <= 64 or not 1 <= args.streams <= 1024 or args.count < 1:
        parser.error('invalid connection/stream/request bounds')
    if args.oracle and args.count > 64:
        parser.error('oracle is bounded to 64 streams')
    if not args.oracle and args.shb is None:
        parser.error('--shb is required for native trials')
    run(args)
