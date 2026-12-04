#!/usr/bin/env python3
"""Independent ignored-Huffman TCP/TLS accounting checks against an actual shb.

Requires h2==4.3.0 and hpack==4.1.0. Raw fixtures adapted from hatoo/xdp-http
scripts/h2_huffman.py at ec43cb6 (C489); cached before native clients start.
This is a correctness gate, with explicit original-code failure controls.
"""
import argparse
import asyncio
import hashlib
import json
from pathlib import Path
import ssl

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import RequestReceived
from report_accounting import validate_sample_accounting

import hpack
from functools import lru_cache
from hyperframe.frame import ContinuationFrame, DataFrame, HeadersFrame


BODY = b'hello world!!'
BAD_CODES = {
    'eos': bytes.fromhex('ffffffff'),
    'padding': bytes.fromhex('18'),  # 'a' followed by zero padding
    'overlong': bytes.fromhex('1fff'),  # 'a' followed by eleven ones
    'truncated': bytes.fromhex('fe'),  # incomplete non-EOS code
}
HUFFMAN_BAD_PATHS = tuple(
    f'/huffman-{case}-{field}{suffix}'
    for case in BAD_CODES for field in ('name', 'value')
    for suffix in ('', '-continuation')
) + ('/huffman-trailer',)
HUFFMAN_GOOD_PATHS = (
    '/huffman-valid', '/huffman-raw', '/huffman-static', '/huffman-large',
)
HUFFMAN_PATHS = HUFFMAN_BAD_PATHS + HUFFMAN_GOOD_PATHS + ('/huffman-mixed',)


def integer(n, prefix, first=0):
    mask = (1 << prefix) - 1
    out = bytearray([first | min(n, mask)])
    if n >= mask:
        n -= mask
        while n >= 128:
            out.append((n & 127) | 128)
            n >>= 7
        out.append(n)
    return bytes(out)


def string(value, huffman=False):
    return integer(len(value), 7, 0x80 if huffman else 0) + value


def field_block(path, sid=1):
    """No dynamic references; each valid block also works after table size zero."""
    if path == '/huffman-mixed':
        path = '/huffman-valid' if sid == 1 else '/huffman-eos-value'
    return constant_field_block(path)


@lru_cache(maxsize=len(HUFFMAN_PATHS))
def constant_field_block(path):
    # Python's Huffman encoder repeatedly shifts a large integer. Cache these
    # fixed, table-zero blocks across stream IDs so fixture CPU work cannot
    # starve the two-worker large-header smoke case before any response is sent.
    prefix = b'\x20\x88\x0f\x0d\x02' + b'13'
    if path in HUFFMAN_GOOD_PATHS:
        if path == '/huffman-static':
            return prefix + b'\xb6'  # static server: ""
        encoder = hpack.Encoder()
        encoder.header_table_size = 0
        value = '0123456789abcdef' * (1600 if path == '/huffman-large' else 2)
        return encoder.encode([(':status', '200'), ('content-length', '13'),
                               ('x-fixture', value)], huffman=path != '/huffman-raw')
    if path == '/huffman-trailer':
        return b'\x00' + string(b'x-finished') + string(BAD_CODES['eos'], True)
    case, name_or_value = path.removeprefix('/huffman-').removesuffix('-continuation').split('-')
    bad = BAD_CODES[case]
    if name_or_value == 'name':
        return prefix + b'\x00' + string(bad, True) + string(b'ok')
    return prefix + b'\x0f\x27' + string(bad, True)  # indexed server name


# Warm the expensive block before the server accepts concurrent connections.
constant_field_block('/huffman-large')


def response_wire(path, sid):
    block = field_block(path, sid)
    output = bytearray()
    if path == '/huffman-trailer':
        initial = HeadersFrame(sid, data=b'\x20\x88\x0f\x0d\x0213')
        initial.flags.add('END_HEADERS')
        output.extend(initial.serialize())
        output.extend(DataFrame(sid, data=BODY).serialize())
    fragments = [block]
    if path.endswith('-continuation'):
        fragments = [block[:5], block[5:]]
    elif len(block) > 16384:
        fragments = [block[i:i + 16384] for i in range(0, len(block), 16384)]
    for i, fragment in enumerate(fragments):
        frame = (HeadersFrame if i == 0 else ContinuationFrame)(sid, data=fragment)
        if i == 0 and path == '/huffman-trailer':
            frame.flags.add('END_STREAM')
        if i + 1 == len(fragments):
            frame.flags.add('END_HEADERS')
        output.extend(frame.serialize())
    if path != '/huffman-trailer':
        body = DataFrame(sid, data=BODY)
        body.flags.add('END_STREAM')
        output.extend(body.serialize())
    return bytes(output)



def audit(row):
    if row['failures'] or row['exit'] != 0 or row['cleanup'] != dict(
            client_reaped=True, communication_joined=True, server_closed=True, peers_closed=True):
        raise ValueError('process, peer or cleanup failed')
    report = json.loads(row['stdout'])
    validate_sample_accounting(report)
    count = row['workers'] * 2
    ok = count if row['case'] in HUFFMAN_GOOD_PATHS or row['baseline'] else 0
    if row['case'] == '/huffman-mixed' and not row['baseline']:
        ok = count // 2
    if report['requests'] != dict(total=count, ok=ok, errors=count-ok, connectErrors=0):
        raise ValueError('request ledger differs')
    if report['requestBudget'] != dict(used=count, unresolved=0):
        raise ValueError('unresolved request budget')
    if report['statusCodes'] != ({'200': ok} if ok else {}):
        raise ValueError('status ledger differs')
    if (report['protocol'], report['threads'], report['connections']) != ('HTTP/2', row['workers'], row['workers']):
        raise ValueError('workload differs')
    if '[timeout]' in row['stderr'] or '[connect fail]' in row['stderr']:
        raise ValueError('unexpected timeout or connection failure')
    if not row['baseline'] and ok != count and 'HPACK Huffman' not in row['stderr']:
        raise ValueError('invalid field did not fail through HPACK validation')
    requests = [r for p in row['peers'] for r in p['requests']]
    if len(requests) != count:
        raise ValueError('independent request ledger differs')
    for peer in row['peers']:
        if peer['alpn'] != ('h2' if row['tls'] else None):
            raise ValueError('ALPN differs')
        if peer['close_stage'] not in [None, 'read']:
            raise ValueError('response write failed')
        if len({r['id'] for r in peer['requests']}) != len(peer['requests']):
            raise ValueError('duplicate stream')
        expected = b''.join(response_wire(row['case'], r['id']) for r in peer['requests'])
        if peer['writes'] != expected.hex():
            raise ValueError('actual writes differ from audited frames')
        if any(r['method'] != 'GET' for r in peer['requests']):
            raise ValueError('request method differs')
    return dict(samples=ok, errors=count-ok, requests=len(requests))


async def trial(binary, context, name, workers, tls, baseline):
    ledgers, failures, tasks = [], [], set()

    async def peer(reader, writer):
        task = asyncio.current_task()
        tasks.add(task)
        session = writer.get_extra_info('ssl_object')
        ledger = dict(requests=[], writes='', close_stage=None, alpn=session.selected_alpn_protocol() if session else None)
        ledgers.append(ledger)
        conn = H2Connection(config=H2Configuration(client_side=False))
        stage = 'control-write'
        try:
            conn.initiate_connection()
            controls = conn.data_to_send()
            writer.write(controls)
            await writer.drain()
            while True:
                stage = 'read'
                data = await reader.read(65536)
                if not data:
                    break
                events = conn.receive_data(data)
                # Finish control frames before the independently framed response.
                controls = conn.data_to_send()
                if controls:
                    stage = 'control-write'
                    writer.write(controls)
                    await writer.drain()
                for event in events:
                    if not isinstance(event, RequestReceived):
                        continue
                    ledger['requests'].append(dict(id=event.stream_id, method=dict(event.headers)[b':method'].decode()))
                    wire = response_wire(name, event.stream_id)
                    stage = 'response-write'
                    writer.write(wire)
                    await writer.drain()
                    ledger['writes'] += wire.hex()
        except (ConnectionResetError, BrokenPipeError):
            ledger['close_stage'] = stage
        except Exception as error:
            failures.append(repr(error))
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionResetError, BrokenPipeError):
                pass
            tasks.discard(task)

    server = await asyncio.start_server(peer, '127.0.0.1', 0, ssl=context if tls else None)
    port = server.sockets[0].getsockname()[1]
    command = [str(binary), '--http2', '-j', '-n', str(workers*2), '-c', str(workers), '-t', str(workers), '-p', '1',
               '--timeout', '1s', '--connect-timeout', '2s', '--batch-linger', '1',
               f'{"https" if tls else "http"}://127.0.0.1:{port}/']
    process = await asyncio.create_subprocess_exec(*command, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    communication = asyncio.create_task(process.communicate())
    try:
        await asyncio.wait_for(asyncio.shield(communication), 10)
    except Exception as error:
        failures.append(repr(error))
    finally:
        if process.returncode is None:
            process.kill()
        stdout, stderr = await communication
        server.close()
        await server.wait_closed()
        if tasks:
            try:
                await asyncio.wait_for(asyncio.gather(*tasks), 3)
            except Exception as error:
                failures.append(repr(error))
    return dict(case=name, workers=workers, tls=tls, baseline=baseline, command=command,
                exit=process.returncode, stdout=stdout.decode(), stderr=stderr.decode(), peers=ledgers, failures=failures,
                cleanup=dict(client_reaped=process.returncode is not None, communication_joined=communication.done(),
                             server_closed=not server.is_serving(), peers_closed=not tasks))


async def main(args):
    binary = args.shb.resolve()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    certs = Path(__file__).resolve().parents[1]/'docker/conf'
    context.load_cert_chain(certs/'cert.pem', certs/'key.pem')
    context.set_alpn_protocols(['h2'])
    selected = HUFFMAN_PATHS
    rows = []
    with args.output.open('x') as output:
        try:
            for tls in [False, True]:
                for workers in [1, 2]:
                    for name in selected:
                        row = await trial(binary, context, name, workers, tls, args.baseline)
                        rows.append(row)
                        row['counts'] = audit(row)
                        print(tls, workers, name, row['counts'], flush=True)
        finally:
            json.dump(dict(binary=str(binary), sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                           sources={str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in [Path(__file__), Path(__file__).with_name('report_accounting.py')]}, rows=rows), output, indent=2)
            output.write('\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--shb', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--baseline', action='store_true')
    asyncio.run(main(parser.parse_args()))
