#!/usr/bin/env python3
"""QPACK fields before/after status: independent string/section oracles and QUIC peers.

Requires aioquic==1.3.0, pylsqpack==0.3.24 and hpack. Reuses the FIN/body
fixture's exact encrypted STREAM, request, error and latency-sample audit.
--baseline reproduces the historical implementation that also accepted invalid
trailers; it must never be used as candidate validation. The current reader
ignores fields after status but validates those before status and in trailers.
This is not a speed benchmark.
"""
import argparse
import asyncio
from functools import lru_cache
import hashlib
import json
from pathlib import Path

import aioquic
import hpack
from hpack.huffman import HuffmanEncoder
from hpack.huffman_constants import REQUEST_CODES, REQUEST_CODES_LENGTH
from hpack.huffman_table import decode_huffman
import pylsqpack
from aioquic.quic.configuration import QuicConfiguration

import h3_finalization as peer

ENCODER = HuffmanEncoder(REQUEST_CODES, REQUEST_CODES_LENGTH)
INVALID = {'eos': bytes.fromhex('ffffffff'), 'zero-padding': bytes.fromhex('18'),
           'excess-padding': bytes.fromhex('1fff'), 'truncated': bytes.fromhex('ff')}


def integer(value, bits, mask):
    maximum = (1 << bits) - 1
    if value < maximum:
        return bytes([mask | value])
    out = bytearray([mask | maximum])
    value -= maximum
    while value >= 128:
        out.append((value & 127) | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def string(value, bits=7, mask=0, huffman=False):
    return integer(len(value), bits, mask | ((1 << bits) if huffman else 0)) + value


def field(name, value, *, name_huffman=False, value_huffman=False):
    if isinstance(name, int):
        return integer(name, 4, 0x50) + string(value, huffman=value_huffman)
    return string(name, 3, 0x20, name_huffman) + string(value, huffman=value_huffman)


def section(extra=b'', status=True):
    return b'\0\0' + (b'\xd9\x54\x0213' if status else b'') + extra


def decode(wire):
    instructions, fields = pylsqpack.Decoder(0, 0).feed_header(0, wire)
    if instructions:
        raise AssertionError('unexpected dynamic QPACK instructions')
    return fields


@lru_cache(maxsize=1)
def cases():
    out = {}
    body = peer.frame(0, b'hello world!!')

    def add(name, extra, valid=True, *, trailers=False, interim=False, before_status=False, **options):
        block = (b'\0\0' + extra + b'\xd9') if before_status else section(extra, not trailers)
        if valid:
            decode(block)
        else:
            try:
                decode(block)
            except pylsqpack.DecompressionFailed:
                pass
            else:
                raise AssertionError(f'independent QPACK accepted {name}')
        wire = peer.frame(1, block) + body
        if trailers:
            wire = peer.frame(1, section()) + body + peer.frame(1, block)
        if interim:
            early = b'\0\0\xd8' + extra
            try:
                decode(early)
            except pylsqpack.DecompressionFailed:
                assert not valid
            else:
                assert valid
            wire = peer.frame(1, early) + peer.frame(1, section()) + body
        # QPACK validity and shb acceptance differ after the first status.
        out[name] = dict(wire=wire, status=200 if valid or not (trailers or before_status) else None, method='GET',
                         parallel=4, fragmented=False, mixed=False, reset=False,
                         section=block.hex(), oracle_valid=valid) | options

    add('static', b'')
    add('raw', field(b'x-ignored', b'opaque'))
    for name, plain in [('small', b'www.example.com'), ('long', b'abcdefghij'*4096),
                        ('empty', b''), ('byte-aligned', b'&'), ('seven-pad', b'ea:')]:
        encoded = ENCODER.encode(plain)
        assert decode_huffman(encoded) == plain
        extra = field(6, encoded, value_huffman=True)  # static : server
        add('valid-'+name, extra)
    encoded_name = ENCODER.encode(b'x-ignored')
    encoded_value = ENCODER.encode(b'opaque')
    add('valid-literal', field(encoded_name, encoded_value, name_huffman=True, value_huffman=True))
    add('valid-trailers', field(encoded_name, encoded_value, name_huffman=True, value_huffman=True), trailers=True, fragmented=True)
    add('valid-fragmented', field(6, ENCODER.encode(b'a'*8192), value_huffman=True), fragmented=True)

    for label, bad in INVALID.items():
        try:
            decode_huffman(bad)
        except hpack.exceptions.HPACKDecodingError:
            pass
        else:
            raise AssertionError(f'independent Huffman accepted {label}')
        add('indexed-'+label, field(6, bad, value_huffman=True), False)
        add('literal-value-'+label, field(b'x-ignored', bad, value_huffman=True), False)
        add('literal-name-'+label, field(bad, b'opaque', name_huffman=True), False)
        # The same invalid strings must still fail when scanned before status.
        add('before-indexed-'+label, field(6, bad, value_huffman=True), False, before_status=True)
        add('before-literal-value-'+label, field(b'x-ignored', bad, value_huffman=True), False, before_status=True)
        add('before-literal-name-'+label, field(bad, b'opaque', name_huffman=True), False, before_status=True)
    bad_value = field(6, INVALID['eos'], value_huffman=True)
    add('invalid-trailers', bad_value, False, trailers=True)
    add('invalid-interim', bad_value, False, interim=True)
    # The complete HEADERS frame is required even when its tail is ignored.
    add('invalid-fragmented', field(6, ENCODER.encode(b'a'*8192)+INVALID['eos'], value_huffman=True), False, fragmented=True, parallel=1)
    add('mixed', field(6, encoded_value, value_huffman=True), mixed=True, parallel=1,
        mixed_wire=out['before-indexed-eos']['wire'])
    add('reset', field(6, encoded_value, value_huffman=True), reset=True)
    out['reset']['status'] = None
    add('partial-body', field(6, encoded_value, value_huffman=True))
    out['partial-body']['wire'] = out['partial-body']['wire'][:-3]
    out['partial-body']['status'] = None
    return out


BASELINE_CASES = ('static', 'raw', 'valid-small', 'valid-literal',
                  *(f'{kind}-{bad}' for kind in ('indexed', 'literal-value', 'literal-name') for bad in INVALID),
                  'invalid-trailers', 'invalid-interim', 'invalid-fragmented')


def audit(row):
    result = peer.audit(row, cases(), BASELINE_CASES)
    if cases()[row['case']]['reset']:
        for connection in row['peers']:
            for request in connection['requests']:
                matching = [f for packet in connection['packets'] for f in packet['frames']
                            if f['frame_type'] == 'reset_stream' and f['stream_id'] == request['id']]
                expected = (0x10c, len(bytes.fromhex(request['response'])))
                if not matching or any((f['error_code'], f['final_size']) != expected for f in matching):
                    raise ValueError('missing or incorrect emitted reset')
    return result


async def main(args):
    if not __debug__ or aioquic.__version__ != '1.3.0' or pylsqpack.__version__ != '0.3.24':
        raise RuntimeError('requires assertions, aioquic==1.3.0 and pylsqpack==0.3.24')
    binary = args.shb.resolve()
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    config = QuicConfiguration(is_client=False, alpn_protocols=['h3'])
    certs = Path(__file__).resolve().parents[1] / 'docker/conf'
    config.load_cert_chain(certs/'cert.pem', certs/'key.pem')
    selected = args.case or (BASELINE_CASES if args.baseline else cases())
    rows = []
    with args.output.open('x') as output:
        try:
            for workers in [1, 2]:
                for name in selected:
                    row = await peer.trial(binary, config, name, cases()[name], workers, args.baseline, audit)
                    rows.append(row)
                    print(f'{workers}w {name}: {"PASS" if row["passed"] else row["failure"]}', flush=True)
        finally:
            unchanged = hashlib.sha256(binary.read_bytes()).hexdigest() == digest
            sources = [Path(__file__), Path(peer.__file__), Path(peer.__file__).with_name('report_accounting.py')]
            json.dump(dict(binary=str(binary), sha256=digest, binary_unchanged=unchanged,
                           baseline=args.baseline, aioquic=aioquic.__version__, pylsqpack=pylsqpack.__version__, hpack=hpack.__version__,
                           sources={str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
                           cases={name: {k: (v.hex() if isinstance(v, bytes) else v) for k,v in value.items()} for name,value in cases().items()},
                           rows=rows), output, indent=2)
            output.write('\n')
    return 0 if unchanged and rows and all(row['passed'] for row in rows) else 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--shb', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--baseline', action='store_true')
    parser.add_argument('--case', choices=list(cases()), action='append')
    raise SystemExit(asyncio.run(main(parser.parse_args())))
