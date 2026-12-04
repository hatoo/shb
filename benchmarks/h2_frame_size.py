#!/usr/bin/env python3
"""Independent raw-H2/hyper-h2 receive-size checks over io_uring TCP and TLS.

Requires h2==4.3.0. Records actual writes, request ledgers and exact samples.
Header-only errors must terminate without waiting for a request timeout.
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
from h2.settings import SettingCodes
from h2_finalization import frame, headers
from report_accounting import validate_sample_accounting

LIMIT = 16384


def cases():
    result = {}
    for kind in [0, 1, 4, 9, 255]:
        for length in [LIMIT + (2 if kind == 4 else 1), (1 << 24) - 1]:
            result[f'declaration-{kind}-{length}'] = dict(kind=kind, length=length)
    result['first-settings'] = dict(kind=4, length=LIMIT+2, first=True)
    result['peer-setting'] = dict(kind=0, length=LIMIT+1, setting=True)
    result['full-data'] = dict(kind=0, length=LIMIT+1, full=True)
    for cut in range(1, 9):
        result[f'split-{cut}'] = dict(kind=0, length=LIMIT+1, cut=cut)
    for name in ['exact-data', 'exact-headers', 'exact-unknown', 'exact-padded']:
        result[name] = dict(valid=True, mode=name)
    return result


def response(case, sid):
    if case.get('valid'):
        mode = case['mode']
        if mode == 'exact-headers':
            # A status and a long literal field, in two exact-limit frames.
            block = b'\x88\x00\x01x\x7f\xf9\xfe\x01' + b'a'*32760
            import hpack
            assert hpack.Decoder(max_header_list_size=40000).decode(block) == [(':status', '200'), ('x', 'a'*32760)]
            return frame(1, 1, sid, block[:LIMIT]) + frame(9, 4, sid, block[LIMIT:])
        if mode == 'exact-padded':
            data = b'\xff' + b'x'*(LIMIT-256) + b'\0'*255
            block = headers([(b':status', b'200'), (b'content-length', str(LIMIT-256).encode())])
            return frame(1, 4, sid, block) + frame(0, 9, sid, data)
        prefix = frame(255, 0, 0, b'x'*LIMIT) if mode == 'exact-unknown' else b''
        block = headers([(b':status', b'200'), (b'content-length', str(LIMIT+1).encode())])
        return prefix + frame(1, 4, sid, block) + frame(0, 0, sid, b'x'*LIMIT) + frame(0, 1, sid, b'y')
    kind, length = case['kind'], case['length']
    prefix = frame(1, 4 if kind == 0 else 1, sid, b'\x88') if kind in [0, 9] else b''
    flags = {0: 1, 1: 5, 9: 4}.get(kind, 0)
    stream = 0 if kind in [4, 255] else sid
    header = length.to_bytes(3, 'big') + bytes([kind, flags]) + stream.to_bytes(4, 'big')
    return prefix + header + (b'x'*length if case.get('full') else b'')


def audit(row):
    case = cases()[row['case']]
    if row['failures'] or row['exit'] != 0 or not all(row['cleanup'].values()):
        raise ValueError('process, peer or cleanup failed')
    report = json.loads(row['stdout'])
    validate_sample_accounting(report)
    count = row['workers']*2
    ok = count if case.get('valid') or (row['baseline'] and case.get('full')) else 0
    if report['requests'] != dict(total=count, ok=ok, errors=count-ok, connectErrors=0):
        raise ValueError('request ledger differs')
    if report['requestBudget'] != dict(used=count, unresolved=0):
        raise ValueError('unresolved request budget')
    if report['statusCodes'] != ({'200': ok} if ok else {}):
        raise ValueError('status ledger differs')
    if (report['protocol'], report['threads'], report['connections']) != ('HTTP/2', row['workers'], row['workers']):
        raise ValueError('workload differs')
    if not row['baseline'] and not case.get('valid'):
        if 'frame size' not in row['stderr'] or '[timeout]' in row['stderr']:
            raise ValueError('oversized declaration did not fail immediately with a size error')
    if case.get('valid') and ('frame size' in row['stderr'] or '[timeout]' in row['stderr']):
        raise ValueError('valid boundary response failed')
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
        expected = b''.join(response(case, r['id']) for r in peer['requests'])
        if peer['writes'] != expected.hex():
            raise ValueError('actual writes differ from audited frames')
        if any(r['method'] != 'GET' for r in peer['requests']):
            raise ValueError('request method differs')
    return dict(samples=ok, errors=count-ok, requests=len(requests))


async def trial(binary, context, name, workers, tls, baseline):
    case = cases()[name]
    ledgers, failures, tasks = [], [], set()

    async def peer(reader, writer):
        task = asyncio.current_task()
        tasks.add(task)
        session = writer.get_extra_info('ssl_object')
        ledger = dict(requests=[], writes='', close_stage=None, alpn=session.selected_alpn_protocol() if session else None)
        ledgers.append(ledger)
        conn = H2Connection(config=H2Configuration(client_side=False))
        stage = 'control-write'
        sent_response = False
        try:
            conn.initiate_connection()
            if case.get('setting'):
                conn.update_settings({SettingCodes.MAX_FRAME_SIZE: (1 << 24)-1})
            controls = conn.data_to_send()
            if not case.get('first'):
                writer.write(controls)
                await writer.drain()
            while True:
                stage = 'read'
                data = await reader.read(65536)
                if not data:
                    break
                events = conn.receive_data(data)
                # Never append control bytes into a deliberately incomplete frame.
                controls = conn.data_to_send()
                if not case.get('first') and not sent_response:
                    stage = 'control-write'
                    writer.write(controls)
                    await writer.drain()
                for event in events:
                    if not isinstance(event, RequestReceived):
                        continue
                    ledger['requests'].append(dict(id=event.stream_id, method=dict(event.headers)[b':method'].decode()))
                    wire = response(case, event.stream_id)
                    stage = 'response-write'
                    cut = case.get('cut')
                    # DATA cases begin with the ten-byte HEADERS response.
                    parts = [wire[:10+cut], wire[10+cut:]] if cut else [wire]
                    for i, part in enumerate(parts):
                        writer.write(part)
                        await writer.drain()
                        ledger['writes'] += part.hex()
                        if i + 1 < len(parts):
                            await asyncio.sleep(.002)
                    sent_response = True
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
               '--timeout', '500ms', '--connect-timeout', '2s', '--batch-linger', '1',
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
    selected = ['declaration-0-16385', 'full-data', 'exact-data'] if args.baseline else list(cases())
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
            json.dump(dict(binary=str(binary), sha256=hashlib.sha256(binary.read_bytes()).hexdigest(), rows=rows), output, indent=2)
            output.write('\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--shb', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--baseline', action='store_true')
    asyncio.run(main(parser.parse_args()))
