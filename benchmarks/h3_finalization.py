#!/usr/bin/env python3
"""Validate H3 FIN/body accounting against independent aioquic + pylsqpack.

Requires aioquic==1.3.0 and pylsqpack==0.3.24. --baseline reproduces the
historical pre-FIN-check behavior, plus a valid control. Content-Length
mismatches are intentionally accepted by the current status-only reader.
All client reports and actually emitted QUIC STREAM frames are retained.
This is a correctness test, not a throughput benchmark.
"""
import argparse
import asyncio
from copy import copy
import hashlib
import json
import os
from pathlib import Path

import aioquic
import pylsqpack
from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.buffer import encode_uint_var
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.logger import QuicLogger

from report_accounting import validate_sample_accounting


def frame(kind, payload):
    return encode_uint_var(kind) + encode_uint_var(len(payload)) + payload


def headers(fields):
    encoder = pylsqpack.Encoder()
    instructions, section = encoder.encode(0, fields)
    assert instructions == b''
    instructions, decoded = pylsqpack.Decoder(0, 0).feed_header(0, section)
    assert instructions == b'' and decoded == fields
    return frame(1, section)


def cases():
    h = headers([(b':status', b'200'), (b'content-length', b'13')])
    body = b'hello world!!'
    good = h + frame(0, body)
    trailer = headers([(b'x-finished', b'yes')])
    out = {}

    def add(name, wire, status=200, **options):
        out[name] = dict(wire=wire, status=status, method='GET', parallel=1,
                         fragmented=False, mixed=False, reset=False) | options

    add('valid', good, parallel=4)
    # Content-Length and fields after the first status are intentionally ignored.
    # Incomplete HTTP/3 frames still fail, even when FIN is present.
    add('short-length', h + frame(0, b'short'), parallel=4)
    add('short-data', h + b'\0\x0dshort', None, parallel=4)
    add('short-unknown', good + b'\x21\x05ab', None, parallel=4)
    add('long-length', h + frame(0, body+b'!'))
    add('short-type', good+b'\x40', None)
    add('short-size', good+b'\x21\x40', None)
    add('short-trailers', good+b'\x01\x05\0\0', None)
    add('no-length', headers([(b':status', b'200')])+frame(0, body))
    add('head', h, method='HEAD')
    add('head-body', good, None, method='HEAD')
    add('no-content', headers([(b':status', b'204')]), 204)
    add('not-modified', headers([(b':status', b'304'), (b'content-length', b'13')]), 304)
    add('204-body', headers([(b':status', b'204')])+frame(0, b'x'), None)
    add('interim-trailers', headers([(b':status', b'103')])+good+trailer+frame(0x21, b'grease'), fragmented=True)
    add('large-fragmented', headers([(b':status', b'200'), (b'content-length', b'65537')])+frame(0, b'x'*65537)+trailer, fragmented=True)
    add('interim-only', headers([(b':status', b'103')]), None)
    add('duplicate-status', headers([(b':status', b'200'), (b':status', b'200')]))
    add('conflicting-length', headers([(b':status', b'200'), (b'content-length', b'0'), (b'content-length', b'13')]))
    add('bad-length', headers([(b':status', b'200'), (b'content-length', b'1x')]))
    add('overflow-length', headers([(b':status', b'200'), (b'content-length', b'18446744073709551616')]))
    add('qpack-tail', frame(1, b'\0\0\xd9\x27'))
    add('data-before-final', frame(0, b'x')+good, None)
    add('second-final', good+h, None)
    add('data-after-trailers', good+trailer+frame(0, b'x'), None)
    add('trailer-length', good+headers([(b'content-length', b'13')]))
    add('missing-status', headers([(b'content-length', b'0')]), None)
    add('reset-after-body', good, None, reset=True)
    add('mixed-fin', good, mixed=True, mixed_wire=out['short-data']['wire'], parallel=4)
    return out


def audit(row, case_set=None, baseline_cases=('valid', 'short-length', 'short-data', 'short-unknown')):
    case = (cases() if case_set is None else case_set)[row['case']]
    count = row['workers'] * 8
    if row['failures'] or row['client_exit'] != 0 or row['cleanup'] != dict(
            client_reaped=True, communication_joined=True, server_closed=True, peers_closed=True):
        raise ValueError('client/peer failure or incomplete cleanup')
    report = json.loads(row['stdout'])
    validate_sample_accounting(report)
    ok = count // 2 if case['mixed'] else (count if case['status'] is not None else 0)
    if row['baseline']:
        if row['case'] not in baseline_cases:
            raise ValueError('unsupported baseline case')
        ok = count  # Explicitly require the known false successes, never a candidate pass.
    if report['requests'] != dict(total=count, ok=ok, errors=count-ok, connectErrors=0):
        raise ValueError('incorrect completion/error ledger')
    if report['requestBudget'] != dict(used=count, unresolved=0):
        raise ValueError('unsettled final budget')
    status = case['status'] or 200
    if report['statusCodes'] != ({str(status): ok} if ok else {}):
        raise ValueError('incorrect status counts')
    if (report['protocol'], report['threads'], report['connections']) != ('HTTP/3', row['workers'], row['workers']):
        raise ValueError('wrong workload')
    if '[timeout]' in row['stderr'] or '[connect fail]' in row['stderr']:
        raise ValueError('timeout/connect failure is not a protocol rejection')
    requests = [request for peer in row['peers'] for request in peer['requests']]
    if len(requests) != count or any(request['method'] != case['method'] for request in requests):
        raise ValueError('independent request ledger differs')
    for peer in row['peers']:
        if len({request['id'] for request in peer['requests']}) != len(peer['requests']):
            raise ValueError('duplicate request in peer ledger')
        for request in peer['requests']:
            sid = request['id']
            expected = bytes.fromhex(request['response'])
            planned = case['mixed_wire'] if case['mixed'] and (sid//4)%2 else case['wire']
            if expected != planned:
                raise ValueError('peer response differs from the fixed case')
            # Reconstruct actual encrypted-packet STREAM payloads, allowing
            # loss retransmissions/overlaps but forbidding differing bytes.
            seen, fins = {}, set()
            for packet in peer['packets']:
                for part in packet['frames']:
                    if part['frame_type'] != 'stream' or part['stream_id'] != sid:
                        continue
                    data = bytes.fromhex(part['data'])
                    if len(data) != part['length']:
                        raise ValueError('incomplete wire capture')
                    for offset, byte in enumerate(data, part['offset']):
                        if offset in seen and seen[offset] != byte:
                            raise ValueError('wire overlap mismatch')
                        seen[offset] = byte
                    if part['fin']:
                        fins.add(part['offset']+len(data))
            if not case['reset'] and (fins != {len(expected)} or len(seen) != len(expected)
                                     or bytes(seen[i] for i in range(len(expected))) != expected):
                raise ValueError('response/FIN was not actually sent as planned')
    return dict(ok=ok, errors=count-ok, samples=report['latencySamples'], peer_requests=len(requests))


async def trial(binary, config, name, case, workers, baseline, audit_result=audit):
    peers, tasks, failures = [], [], []
    loop = asyncio.get_running_loop()
    old_handler = loop.get_exception_handler()
    loop.set_exception_handler(lambda _, context: failures.append(str(context)))
    config = copy(config)
    config.quic_logger = QuicLogger()

    class Peer(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.http = H3Connection(self._quic)
            self.ledger = dict(requests=[], packets=[])
            peers.append(self)
            # aioquic clears its reference when a remote close completes.
            # Keep the trace alive so fast rejection remains auditable.
            logger = self.logger = self._quic._quic_logger
            encode = logger.encode_stream_frame

            def capture(part, stream_id):
                return encode(part, stream_id=stream_id) | {'data': part.data.hex()}
            logger.encode_stream_frame = capture

        async def answer(self, sid, wire):
            offset = 0
            while offset < len(wire):
                size = (1 if offset < 16 else 4096) if case['fragmented'] else len(wire)
                chunk = wire[offset:offset+size]
                offset += len(chunk)
                self._quic.send_stream_data(sid, chunk, end_stream=offset == len(wire) and not case['reset'])
                self.transmit()
                if case['fragmented']:
                    await asyncio.sleep(.002)
            if case['reset']:
                self._quic.reset_stream(sid, 0x10c)
                self.transmit()

        def quic_event_received(self, event):
            try:
                for received in self.http.handle_event(event):
                    if isinstance(received, HeadersReceived):
                        sid = received.stream_id
                        wire = case['mixed_wire'] if case['mixed'] and (sid//4)%2 else case['wire']
                        self.ledger['requests'].append(dict(id=sid, method=dict(received.headers)[b':method'].decode(), response=wire.hex()))
                        tasks.append(asyncio.create_task(self.answer(sid, wire)))
            except Exception as error:
                failures.append(repr(error))

    server = await serve('127.0.0.1', 0, configuration=config, create_protocol=Peer)
    port = server._transport.get_extra_info('sockname')[1]
    command = [str(binary), '--http3', '-j', '-t', str(workers), '-c', str(workers),
               '-p', str(case['parallel']), '-n', str(workers*8), '-m', case['method'],
               '--timeout', '2s', '--connect-timeout', '2s', '--batch-linger', '1',
               f'https://127.0.0.1:{port}/']
    proc, communication = None, None
    stdout, stderr = b'', b''
    row = dict(case=name, workers=workers, baseline=baseline, command=command)
    try:
        proc = await asyncio.create_subprocess_exec(*command, stdout=-1, stderr=-1, env=os.environ | {'SHB_DEBUG': '1'})
        communication = asyncio.create_task(proc.communicate())
        stdout, stderr = await asyncio.wait_for(asyncio.shield(communication), 20)
    except Exception as error:
        failures.append(repr(error))
    finally:
        if proc is not None and proc.returncode is None:
            proc.kill()
            await proc.wait()
        if communication is not None:
            stdout, stderr = await communication
        for task in tasks:
            if not task.done():
                task.cancel()
        results = await asyncio.gather(*tasks, return_exceptions=True)
        failures.extend(repr(value) for value in results if isinstance(value, Exception))
        for peer in peers:
            peer.ledger['packets'] = [event['data'] for event in peer.logger._events
                                      if event['name'] == 'transport:packet_sent']
        row['peers'] = [peer.ledger for peer in peers]
        transport = server._transport
        server.close()
        try:
            await asyncio.wait_for(asyncio.gather(*(peer.wait_closed() for peer in peers)), 5)
        except TimeoutError:
            failures.append('peer shutdown timeout')
        loop.set_exception_handler(old_handler)
        row.update(client_exit=proc.returncode if proc else None, stdout=stdout.decode(), stderr=stderr.decode(), failures=failures,
                   cleanup=dict(client_reaped=proc is not None and proc.returncode is not None,
                                communication_joined=communication is not None and communication.done(),
                                server_closed=transport.is_closing(), peers_closed=all(peer._closed.is_set() for peer in peers)))
    try:
        row.update(counts=audit_result(row), passed=True)
    except Exception as error:
        row.update(passed=False, failure=repr(error))
    return row


async def main(args):
    if not __debug__ or aioquic.__version__ != '1.3.0' or pylsqpack.__version__ != '0.3.24':
        raise RuntimeError('requires Python assertions, aioquic==1.3.0 and pylsqpack==0.3.24')
    binary = args.shb.resolve()
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    config = QuicConfiguration(is_client=False, alpn_protocols=['h3'])
    certs = Path(__file__).resolve().parents[1] / 'docker/conf'
    config.load_cert_chain(certs/'cert.pem', certs/'key.pem')
    selected = args.case or (['valid', 'short-length', 'short-data', 'short-unknown'] if args.baseline else list(cases()))
    rows = []
    with args.output.open('x') as output:
        try:
            for workers in [1, 2]:
                for name in selected:
                    row = await trial(binary, config, name, cases()[name], workers, args.baseline)
                    rows.append(row)
                    print(f'{workers}w {name}: {"PASS" if row["passed"] else row["failure"]}', flush=True)
        finally:
            sources = [Path(__file__), Path(__file__).with_name('report_accounting.py')]
            unchanged = hashlib.sha256(binary.read_bytes()).hexdigest() == digest
            json.dump(dict(binary=str(binary), sha256=digest, binary_unchanged=unchanged, baseline=args.baseline,
                           aioquic=aioquic.__version__, pylsqpack=pylsqpack.__version__,
                           sources={str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}, rows=rows), output, indent=2)
            output.write('\n')
    return 0 if unchanged and rows and all(row['passed'] for row in rows) else 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--shb', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--baseline', action='store_true')
    parser.add_argument('--case', choices=list(cases()), action='append')
    raise SystemExit(asyncio.run(main(parser.parse_args())))
