#!/usr/bin/env python3
"""Independent hyper-h2/HPACK response completion and exact sample checks.

Requires h2==4.3.0 and hpack==4.1.0. Raw response frames allow deliberate
malformations; hyper-h2 independently decodes requests and client controls.
Every response write and final report is retained. This is a correctness test.
"""
import argparse
import asyncio
import hashlib
import json
from pathlib import Path
import ssl

import h2
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import RequestReceived
import hpack
from hyperframe.frame import Frame
from report_accounting import validate_sample_accounting


def frame(kind, flags, sid, payload):
    return len(payload).to_bytes(3, 'big') + bytes([kind, flags]) + sid.to_bytes(4, 'big') + payload


def headers(fields, huffman=True):
    encoder = hpack.Encoder()
    encoder.header_table_size = 0
    block = encoder.encode([hpack.NeverIndexedHeaderTuple(*f) for f in fields], huffman=huffman)
    assert hpack.Decoder().decode(block, raw=True) == fields
    return block


def cases():
    out = {}
    def add(name, parts, status=200, **options):
        out[name] = dict(parts=parts, status=status, method='GET', fragmented=False,
                         mixed=False, timeout=False, reset=False) | options
    h = headers([(b':status', b'200'), (b'content-length', b'13')])
    good = [(1, 4, h), (0, 1, b'hello world!!')]
    add('valid', good)
    add('short-length', [(1, 4, h), (0, 1, b'short')], None)
    add('long-length', [(1, 4, h), (0, 1, b'hello world!!!')], None)
    add('mixed-length', good, mixed=True)
    add('padded', [(1, 4, h), (0, 9, b'\x07hello world!!'+b'\0'*7)])
    add('padding-is-not-body', [(1, 4, h), (0, 9, b'\x07short'+b'\0'*7)], None)
    add('no-length', [(1, 4, headers([(b':status', b'200')])), (0, 1, b'anything')])
    add('zero-length', [(1, 5, headers([(b':status', b'200'), (b'content-length', b'0')]))])
    add('headers-short', [(1, 5, h)], None)
    add('head', [(1, 5, h)], method='HEAD')
    add('head-body', good, None, method='HEAD')
    add('no-content', [(1, 5, headers([(b':status', b'204')]))], 204)
    add('204-length', [(1, 5, headers([(b':status', b'204'), (b'content-length', b'0')]))], None)
    add('204-body', [(1, 4, headers([(b':status', b'204')])), (0, 1, b'x')], None)
    add('not-modified', [(1, 5, headers([(b':status', b'304'), (b'content-length', b'13')]))], 304)
    add('304-body', [(1, 4, headers([(b':status', b'304')])), (0, 1, b'x')], None)
    trailer = headers([(b'x-finished', b'yes')])
    interim = headers([(b':status', b'103')])
    add('interim-trailers', [(1, 4, interim), (1, 0, h[:3]), (9, 4, h[3:]),
                           (0, 0, b'hello'), (0, 0, b' world!!'), (1, 1, b''), (9, 4, trailer)], fragmented=True)
    add('large-fragmented', [(1, 4, headers([(b':status', b'200'), (b'content-length', b'65537')]))]
        + [(0, 0, b'x'*16384)]*4 + [(0, 0, b'x'), (1, 5, trailer)], fragmented=True)
    add('interim-only', [(1, 5, interim)], None)
    add('interim-length', [(1, 4, headers([(b':status', b'103'), (b'content-length', b'0')]))], None)
    add('switching-protocols', [(1, 5, headers([(b':status', b'101')]))], None)
    add('duplicate-status', [(1, 5, headers([(b':status', b'200'), (b':status', b'200')]))], None)
    for name, values in [('conflicting-length', [b'0', b'13']), ('duplicate-length', [b'13', b'13']),
                         ('bad-length', [b'1x']), ('empty-length', [b'']),
                         ('overflow-length', [b'18446744073709551616'])]:
        add(name, [(1, 5, headers([(b':status', b'200')]+[(b'content-length', v) for v in values]))], None)
    add('plain-length', [(1, 4, headers([(b':status', b'200'), (b'content-length', b'13')], False)), (0, 1, b'hello world!!')])
    add('literal-name', [(1, 4, b'\x88\x00\x0econtent-length\x0213'), (0, 1, b'hello world!!')])
    add('huffman-name', [(1, 4, b'\x88\x00\x8a\x21\xea\x49\x6a\x4a\xd4\x16\xa9\x93\x3f\x82\x0b\x3f'), (0, 1, b'hello world!!')])
    add('data-before-final', [(0, 0, b'x')]+good, None)
    add('second-final', [(1, 4, h), (1, 5, h)], None)
    add('trailer-length', [(1, 4, h), (0, 0, b'hello world!!'), (1, 5, headers([(b'content-length', b'13')]))], None)
    add('nonfinal-trailer', [(1, 4, h), (0, 0, b'hello world!!'), (1, 4, trailer)], None)
    add('missing-status', [(1, 5, headers([(b'content-length', b'0')]))], None)
    add('reset-after-body', [(1, 4, h), (0, 0, b'hello world!!'), (3, 0, b'\0\0\0\x08')], None, reset=True)
    add('partial-frame', [(1, 4, h)], None, timeout=True)
    return out


def response(case, sid):
    if case['mixed'] and ((sid-1)//2) % 2:
        case = cases()['short-length']
    wire = b''.join(frame(kind, flags, sid, data) for kind, flags, data in case['parts'])
    if case['timeout']:
        wire += b'\x00\x00\x0d\x00\x01'+sid.to_bytes(4, 'big')+b'short'
    return wire


def decode_wire(wire, sid):
    """Read the sent response independently with hyperframe and python-hpack."""
    pos, content, charged, ends = 0, 0, 0, 0
    block = bytearray()
    sections = []
    decoder = hpack.Decoder()
    while len(wire) - pos >= 9:
        header, size = Frame.parse_frame_header(memoryview(wire[pos:pos+9]))
        if len(wire) - pos - 9 < size:
            break
        header.parse_body(memoryview(wire[pos+9:pos+9+size]))
        if header.stream_id != sid:
            raise ValueError('response stream id differs')
        pos += 9 + size
        if header.type in (1, 9):
            block.extend(header.data)
            if 'END_HEADERS' in header.flags:
                sections.append(decoder.decode(bytes(block), raw=True))
                block.clear()
        if header.type == 0:
            content += len(header.data)
            charged += size
        ends += 'END_STREAM' in header.flags
    if block:
        raise ValueError('unfinished field block in fixture')
    return dict(content=content, charged=charged, ends=ends, trailing=wire[pos:], sections=sections)


def audit(row):
    case = cases()[row['case']]
    count = row['workers'] * 8
    if row['failures'] or row['client_exit'] != 0 or row['cleanup'] != dict(
            client_reaped=True, communication_joined=True, server_closed=True, peers_closed=True):
        raise ValueError('client/peer failed or cleanup incomplete')
    report = json.loads(row['stdout'])
    validate_sample_accounting(report)
    ok = count//2 if case['mixed'] else (count if case['status'] is not None else 0)
    if row['baseline']:
        if row['case'] not in ('valid', 'short-length', 'long-length'):
            raise ValueError('unsupported baseline case')
        ok = count  # Require the original false-success behavior explicitly.
    if report['requests'] != dict(total=count, ok=ok, errors=count-ok, connectErrors=0):
        raise ValueError('completion/error ledger differs')
    if report['requestBudget'] != dict(used=count, unresolved=0):
        raise ValueError('final budget differs')
    if report['statusCodes'] != ({str(case['status'] or 200): ok} if ok else {}):
        raise ValueError('status ledger differs')
    if (report['protocol'], report['threads'], report['connections']) != ('HTTP/2', row['workers'], row['workers']):
        raise ValueError('workload differs')
    if '[connect fail]' in row['stderr'] or ('[timeout]' in row['stderr'] and not case['timeout']):
        raise ValueError('unexpected connect/timeout outcome')
    if case['timeout'] and report['durationSeconds'] < .7:
        raise ValueError('partial-frame case did not wait for request timeouts')
    requests = [r for peer in row['peers'] for r in peer['requests']]
    if len(requests) != count:
        raise ValueError('independent request ledger differs')
    for peer in row['peers']:
        if peer.get('close_error'):
            # shb retires the socket after its final budget, including TLS.
            # A read-side reset is a completed teardown only after every
            # response in that connection's cohort was written and audited.
            # Never accept a failed write or a premature close as success.
            if peer.get('close_stage') != 'read' or (not case['timeout'] and len(peer['requests']) != 8):
                raise ValueError('premature peer close or failed write')
        if len({r['id'] for r in peer['requests']}) != len(peer['requests']):
            raise ValueError('duplicate request id')
        if peer['alpn'] != ('h2' if row['tls'] else None):
            raise ValueError('ALPN differs')
        expected = b''
        for request in peer['requests']:
            if request['method'] != case['method']:
                raise ValueError('request method differs')
            wire = response(case, request['id'])
            if request['response'] != wire.hex():
                raise ValueError('response plan differs')
            decoded = decode_wire(wire, request['id'])
            if bool(decoded['trailing']) != case['timeout']:
                raise ValueError('unexpected partial wire frame')
            if row['case'] in ('valid', 'short-length', 'long-length', 'padded', 'padding-is-not-body'):
                body = {'valid': 13, 'short-length': 5, 'long-length': 14, 'padded': 13, 'padding-is-not-body': 5}[row['case']]
                if decoded['content'] != body or decoded['ends'] != 1:
                    raise ValueError('independently decoded content or END_STREAM differs')
                if decoded['sections'] != [[(b':status', b'200'), (b'content-length', b'13')]]:
                    raise ValueError('independently decoded headers differ')
                overhead = 8 if row['case'] in ('padded', 'padding-is-not-body') else 0
                if decoded['charged'] != body + overhead:
                    raise ValueError('padding charge differs')
            expected += wire
        if bytes.fromhex(peer['response_writes']) != expected:
            raise ValueError('actual response writes differ')
    return dict(ok=ok, errors=count-ok, samples=ok, peer_requests=len(requests))


async def trial(binary, context, name, case, workers, tls, baseline):
    ledgers, failures, peers = [], [], set()

    async def peer(reader, writer):
        task = asyncio.current_task()
        peers.add(task)
        session = writer.get_extra_info('ssl_object')
        ledger = dict(requests=[], response_writes='', alpn=session.selected_alpn_protocol() if session else None,
                      close_error=None, close_stage=None)
        ledgers.append(ledger)
        conn = H2Connection(config=H2Configuration(client_side=False))
        stage = 'control-write'
        try:
            conn.initiate_connection()
            await write_controls(writer, conn)
            while True:
                stage = 'read'
                data = await reader.read(65536)
                if not data:
                    break
                stage = 'control-write'
                events = conn.receive_data(data)
                # Flush complete control frames before a deliberate partial
                # frame. Later bytes would become that frame's payload.
                await write_controls(writer, conn)
                for event in events:
                    if isinstance(event, RequestReceived):
                        sid = event.stream_id
                        wire = response(case, sid)
                        ledger['requests'].append(dict(id=sid, method=dict(event.headers)[b':method'].decode(), response=wire.hex()))
                        stage = 'response-write'
                        pos = 0
                        while pos < len(wire):
                            size = (1 if pos < 12 else 4096) if case['fragmented'] else len(wire)
                            part = wire[pos:pos+size]
                            writer.write(part)
                            await writer.drain()
                            ledger['response_writes'] += part.hex()
                            pos += len(part)
                            if case['fragmented'] and pos < len(wire):
                                await asyncio.sleep(.001)
        except (ConnectionResetError, BrokenPipeError) as error:
            ledger['close_error'] = repr(error)
            ledger['close_stage'] = stage
        except Exception as error:
            failures.append(repr(error))
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionResetError, BrokenPipeError):
                pass
            peers.discard(task)

    server = await asyncio.start_server(peer, '127.0.0.1', 0, ssl=context if tls else None)
    port = server.sockets[0].getsockname()[1]
    command = [str(binary), '--http2', '-j', '-n', str(workers*8), '-c', str(workers), '-t', str(workers),
               '-p', '1' if case['timeout'] else '4', '-m', case['method'], '--timeout', '100ms' if case['timeout'] else '1s', '--connect-timeout', '2s', '--batch-linger', '1',
               f'{"https" if tls else "http"}://127.0.0.1:{port}/']
    row = dict(case=name, workers=workers, tls=tls, baseline=baseline, command=command)
    process = None
    stdout, stderr = b'', b''
    communication = None
    try:
        process = await asyncio.create_subprocess_exec(*command, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        communication = asyncio.create_task(process.communicate())
        stdout, stderr = await asyncio.wait_for(asyncio.shield(communication), 15)
    except Exception as error:
        failures.append(repr(error))
    finally:
        if process is not None and process.returncode is None:
            process.kill()
        if communication is not None:
            stdout, stderr = await communication
        server.close()
        await server.wait_closed()
        if peers:
            try:
                await asyncio.wait_for(asyncio.gather(*peers), 5)
            except Exception as error:
                failures.append(repr(error))
        row.update(stdout=stdout.decode(), stderr=stderr.decode(), client_exit=process.returncode if process else None,
                   peers=ledgers, failures=failures, cleanup=dict(client_reaped=process is not None and process.returncode is not None,
                       communication_joined=communication is not None and communication.done(), server_closed=not server.is_serving(), peers_closed=not peers))
    return row


async def write_controls(writer, conn):
    data = conn.data_to_send()
    if data:
        writer.write(data)
        await writer.drain()


async def main(args):
    binary = args.shb.resolve()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    certs = Path(__file__).resolve().parents[1]/'docker/conf'
    context.load_cert_chain(certs/'cert.pem', certs/'key.pem')
    context.set_alpn_protocols(['h2'])
    selected = ['valid', 'short-length', 'long-length'] if args.baseline else list(cases())
    rows = []
    with args.output.open('x') as output:
        try:
            for tls in [False, True]:
                for workers in [1, 2]:
                    for name in selected:
                        row = await trial(binary, context, name, cases()[name], workers, tls, args.baseline)
                        rows.append(row)
                        row['counts'] = audit(row)
                        print(tls, workers, name, row['counts'], flush=True)
        finally:
            sources = [Path(__file__), Path(__file__).with_name('report_accounting.py')]
            json.dump(dict(binary=str(binary), sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                           h2=h2.__version__, hpack=hpack.__version__, sources={str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}, rows=rows), output, indent=2)
            output.write('\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--shb', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--baseline', action='store_true')
    asyncio.run(main(parser.parse_args()))
