#!/usr/bin/env python3
"""Qualify the repeated-SETTINGS peer with hyper-h2 and the actual shb binary."""
import argparse
import hashlib
import json
from pathlib import Path
import socket
import subprocess

import h2.config
import h2.connection
import h2.events

from report_accounting import validate_sample_accounting


def independent(port):
    h = h2.connection.H2Connection(config=h2.config.H2Configuration(
        client_side=True, header_encoding='utf-8'))
    h.initiate_connection()
    responses, ended, settings = {}, set(), 0
    with socket.create_connection(('127.0.0.1', port), timeout=10) as sock:
        sock.sendall(h.data_to_send())
        while not settings:
            data = sock.recv(65536)
            assert data
            settings += sum(isinstance(e, h2.events.RemoteSettingsChanged)
                            for e in h.receive_data(data))
            sock.sendall(h.data_to_send())
        for _ in range(3):
            pending = set()
            cohort = set()
            for _ in range(128):
                sid = h.get_next_available_stream_id()
                cohort.add(sid)
                pending.add(sid)
                h.send_headers(sid, [(':method', 'POST'), (':scheme', 'http'),
                                    (':authority', f'127.0.0.1:{port}'),
                                    (':path', '/upload'), ('content-length', '1')])
            sock.sendall(h.data_to_send())
            while not cohort <= ended:
                data = sock.recv(65536)
                assert data
                for event in h.receive_data(data):
                    if isinstance(event, h2.events.RemoteSettingsChanged):
                        settings += 1
                    elif isinstance(event, h2.events.ResponseReceived):
                        assert dict(event.headers) == {':status': '200', 'content-length': '3'}
                        responses[event.stream_id] = bytearray()
                    elif isinstance(event, h2.events.DataReceived):
                        responses[event.stream_id].extend(event.data)
                        h.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                    elif isinstance(event, h2.events.StreamEnded):
                        assert bytes(responses[event.stream_id]) == b'ok\n'
                        ended.add(event.stream_id)
                    assert not isinstance(event, (h2.events.StreamReset,
                                                  h2.events.ConnectionTerminated)), event
                for sid in sorted(pending):
                    if h.local_flow_control_window(sid) >= 1:
                        h.send_data(sid, b'x', end_stream=True)
                        pending.remove(sid)
                sock.sendall(h.data_to_send())
    assert len(ended) == 384 and settings == 6
    return dict(completed=len(ended), settings=settings)


def run(peer, shb, output, entries, client):
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        port = listener.getsockname()[1]
    name = f'{client}-entries{entries}'
    command = [str(peer), str(port), '128', '3', str(entries)]
    with (output / f'{name}.stderr').open('x') as err:
        server = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=err, text=True)
        try:
            assert server.stdout.readline().strip() == 'listening'
            if client == 'hyper-h2':
                result = independent(port)
            else:
                cmd = [str(shb), '--http2', '-n', '384', '-c', '1', '-p', '128',
                       '-t', '1', '--timeout', '5s', '-d', 'x', '-j',
                       f'http://127.0.0.1:{port}/upload']
                process = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                (output / f'{name}.client.stderr').write_text(process.stderr)
                assert process.returncode == 0, process.stderr
                result = json.loads(process.stdout)
                validate_sample_accounting(result)
                assert result['requests'] == dict(total=384, ok=384, errors=0, connectErrors=0)
                assert result['latencySamples'] == result['requestBudget']['used'] == 384
                assert result['requestBudget']['unresolved'] == 0
                assert result['statusCodes'] == {'200': 384}
            stdout, _ = server.communicate(timeout=10)
            assert server.returncode == 0, (output / f'{name}.stderr').read_text()
            ledger = json.loads(stdout)
            for field in ['requests', 'responses', 'body_bytes', 'ends']:
                assert ledger[field] == 384, ledger
            assert ledger['settings_acks'] == 6 and ledger['errors'] == 0
            row = dict(client=client, entries=entries, command=command,
                       report=result, ledger=ledger)
            (output / f'{name}.json').write_text(json.dumps(row, indent=2))
            return row
        finally:
            if server.poll() is None:
                server.kill()
                server.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--peer', type=Path, required=True)
    parser.add_argument('--shb', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    rows = [run(args.peer.resolve(), args.shb.resolve(), args.output, entries, client)
            for entries in (1, 1024) for client in ('hyper-h2', 'shb')]
    summary = dict(cases=rows, h2_version=__import__('h2').__version__,
                   binaries={str(f.resolve()): hashlib.sha256(f.read_bytes()).hexdigest()
                             for f in (args.peer, args.shb)})
    (args.output / 'summary.json').write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
