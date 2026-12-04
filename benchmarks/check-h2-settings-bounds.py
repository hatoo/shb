#!/usr/bin/env python3
"""Independent wire peer for intermediate SETTINGS upload-window overflow.

Exhaust connection credit before granting stream credit. This prevents a read
boundary or a TLS record boundary from pumping DATA between the grant and the
SETTINGS under test. Valid cases validate every upload byte before responding.
"""
import argparse
import hashlib
import json
from pathlib import Path
import socket
import ssl
import subprocess
import threading

import hpack

from report_accounting import validate_sample_accounting

MAX_WINDOW = (1 << 31) - 1
PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'


def frame(kind, flags, stream, payload=b''):
    return (len(payload).to_bytes(3, 'big') + bytes([kind, flags])
            + stream.to_bytes(4, 'big') + payload)


def settings(values):
    return frame(4, 0, 0, b''.join(b'\x00\x04' + v.to_bytes(4, 'big')
                                 for v in values))


def run_case(shb, directory, *, tls, parallel, overflow, fragmented,
             expect_accepted=False):
    name = f'{"tls" if tls else "tcp"}-p{parallel}-{"overflow" if overflow else "boundary"}-split{fragmented}'
    body = bytes(33 + i % 90 for i in range(65536 + 17))
    body_file = directory / f'{name}.body'
    body_file.write_bytes(body)
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(1)
    listener.settimeout(15)
    port = listener.getsockname()[1]
    ledger = dict(requests=0, body_bytes=0, ends=0, responses=0,
                  settings_acks=0, changed=False, client_closed=False)
    failure = []
    sent, received = bytearray(), bytearray()
    context = None
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(directory / 'cert.pem', directory / 'key.pem')
        context.set_alpn_protocols(['h2'])

    def serve():
        try:
            raw, _ = listener.accept()
            raw.settimeout(15)
            with context.wrap_socket(raw, server_side=True) if tls else raw as conn:
                if tls:
                    assert conn.selected_alpn_protocol() == 'h2'

                def send(wire, split=False):
                    sent.extend(wire)
                    for start in range(0, len(wire), 1 if split else len(wire)):
                        conn.sendall(wire[start:start + (1 if split else len(wire))])

                send(settings([65535]))
                pending = bytearray()
                prefaced = False
                decoder = hpack.Decoder()
                bodies = {}
                ended = set()
                while True:
                    try:
                        data = conn.recv(65536)
                    except ConnectionResetError:
                        ledger['client_closed'] = True
                        break
                    if not data:
                        ledger['client_closed'] = True
                        break
                    received.extend(data)
                    pending.extend(data)
                    if not prefaced:
                        if len(pending) < 24:
                            continue
                        assert pending[:24] == PREFACE
                        del pending[:24]
                        prefaced = True
                    while len(pending) >= 9:
                        length = int.from_bytes(pending[:3], 'big')
                        if len(pending) < length + 9:
                            break
                        kind, flags = pending[3:5]
                        sid = int.from_bytes(pending[5:9], 'big') & MAX_WINDOW
                        payload = bytes(pending[9:9 + length])
                        del pending[:9 + length]
                        if kind == 4:
                            if flags & 1:
                                assert not payload
                                ledger['settings_acks'] += 1
                            else:
                                send(frame(4, 1, 0))
                        elif kind == 1:
                            assert flags & 5 == 4, 'complete POST headers, body pending'
                            headers = dict(decoder.decode(payload))
                            assert headers[':method'] == 'POST'
                            assert headers[':path'] == '/upload'
                            assert headers['content-length'] == str(len(body))
                            assert sid not in bodies
                            bodies[sid] = 0
                            ledger['requests'] += 1
                        elif kind == 0:
                            assert flags & ~1 == 0 and sid not in ended
                            offset = bodies[sid]
                            assert payload == body[offset:offset + len(payload)]
                            bodies[sid] += len(payload)
                            ledger['body_bytes'] += len(payload)
                            if flags & 1:
                                assert bodies[sid] == len(body)
                                ended.add(sid)
                                ledger['ends'] += 1
                                send(frame(1, 5, sid, b'\x88\x0f\x0d\x01\x30'))
                                ledger['responses'] += 1
                        elif kind == 7:
                            assert length >= 8
                        else:
                            assert kind == 8, (kind, flags, sid, payload.hex())
                    if (not ledger['changed'] and len(bodies) == parallel
                            and ledger['body_bytes'] == 65535):
                        assert not ended
                        # The connection window is now zero and stays zero
                        # through every intermediate setting, even with splits.
                        wire = settings([0])
                        for sid, count in bodies.items():
                            if count:
                                wire += frame(8, 0, sid, count.to_bytes(4, 'big'))
                            wire += frame(8, 0, sid,
                                          (MAX_WINDOW - (not overflow)).to_bytes(4, 'big'))
                        wire += settings([1, 0])
                        # A correct client rejects before this later grant can
                        # release any DATA. The original client completes uploads.
                        wire += frame(8, 0, 0,
                                      (parallel * len(body) - 65535).to_bytes(4, 'big'))
                        ledger['changed'] = True
                        try:
                            send(wire, fragmented)
                        except (BrokenPipeError, ConnectionResetError):
                            assert overflow and not expect_accepted
                            ledger['client_closed'] = True
                            break
                assert prefaced and not pending, pending.hex()
                assert ledger['changed'] and ledger['requests'] == parallel, ledger
        except BaseException as exc:
            failure.append(repr(exc))

    server = threading.Thread(target=serve, daemon=True)
    server.start()
    command = [str(shb), '--http2', '-n', str(parallel), '-c', '1',
               '-p', str(parallel), '-t', '1', '--timeout', '5s', '-j',
               '-d', '@' + str(body_file),
               f'{"https" if tls else "http"}://127.0.0.1:{port}/upload']
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
    finally:
        server.join(20)
        listener.close()
    assert not server.is_alive(), name
    (directory / f'{name}.stdout').write_text(result.stdout)
    (directory / f'{name}.stderr').write_text(result.stderr)
    (directory / f'{name}.server-wire').write_bytes(sent)
    (directory / f'{name}.client-wire').write_bytes(received)
    assert not failure, (name, failure, ledger)
    assert result.returncode == 0, (name, result.stderr)
    report = json.loads(result.stdout)
    validate_sample_accounting(report)
    accepted = not overflow or expect_accepted
    assert report['requests']['ok'] == (parallel if accepted else 0), (name, report, ledger)
    assert report['requests']['errors'] == (0 if accepted else parallel), (name, report, ledger)
    assert report['requests']['connectErrors'] == 0, (name, report)
    assert ledger['ends'] == ledger['responses'] == (parallel if accepted else 0), ledger
    assert ledger['body_bytes'] == (parallel * len(body) if accepted else 65535), ledger
    if not accepted:
        assert 'window overflow' in result.stderr, (name, result.stderr)
    row = dict(name=name, command=command, ledger=ledger, report=report,
               server_wire_sha256=hashlib.sha256(sent).hexdigest(),
               client_wire_sha256=hashlib.sha256(received).hexdigest())
    (directory / f'{name}.json').write_text(json.dumps(row, indent=2))
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--shb', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--expect-accepted', action='store_true',
                        help='qualify an original binary known to accept invalid windows')
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-keyout', str(args.output / 'key.pem'), '-out', str(args.output / 'cert.pem'),
                    '-days', '1', '-subj', '/CN=localhost'], check=True, capture_output=True)
    rows = []
    for tls in (False, True):
        for parallel in (1, 8):
            for overflow in (False, True):
                for fragmented in (False, True):
                    row = run_case(args.shb.resolve(), args.output, tls=tls,
                                   parallel=parallel, overflow=overflow,
                                   fragmented=fragmented, expect_accepted=args.expect_accepted)
                    rows.append(row)
                    print(row['name'], row['report']['requests'], flush=True)
    summary = dict(binary=str(args.shb.resolve()),
                   sha256=hashlib.sha256(args.shb.read_bytes()).hexdigest(),
                   expect_accepted=args.expect_accepted, cases=rows)
    (args.output / 'summary.json').write_text(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
