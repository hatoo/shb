"""Independent HPACK oracle for every injected response, including full bodies."""
import copy
import json
import unittest
from unittest.mock import patch

import hpack
from hpack.huffman_table import decode_huffman
from hyperframe.frame import DataFrame, Frame, HeadersFrame, ContinuationFrame

from h2_huffman import BODY, HUFFMAN_PATHS, HUFFMAN_BAD_PATHS, response_wire, field_block, constant_field_block, audit


class HuffmanWireTests(unittest.TestCase):
    def test_large_fixture_is_encoded_once_across_streams_and_connections(self):
        constant_field_block.cache_clear()
        with patch('h2_huffman.hpack.Encoder', wraps=hpack.Encoder) as encoder:
            blocks = [field_block('/huffman-large', sid) for sid in (1, 3, 5, 31, 1, 3)]
        self.assertEqual(encoder.call_count, 1)
        self.assertTrue(all(block == blocks[0] for block in blocks))
        self.assertEqual(dict(hpack.Decoder().decode(blocks[0]))['x-fixture'], '0123456789abcdef' * 1600)
        self.assertEqual(constant_field_block.cache_info().currsize, 1)

    def test_rust_validation_oracle_digests(self):
        def digest(strings):
            accepted, value = 0, 14695981039346656037
            for data in strings:
                try:
                    decode_huffman(data)
                    ok = True
                except hpack.HPACKDecodingError:
                    ok = False
                accepted += ok
                value = ((value ^ int(ok)) * 1099511628211) & ((1 << 64) - 1)
            return accepted, value

        for size, count, hash_value in [(0, 1, 0xaf63bc4c8601b62c),
                                        (1, 74, 0xd0b7e89adfda71d3),
                                        (2, 14717, 0x86d60c30ef0181f6)]:
            self.assertEqual(digest(n.to_bytes(size, 'big') for n in range(1 << (8 * size))),
                             (count, hash_value))

        def longer_strings():
            state = 0x489
            for i in range(16384):
                data = bytearray()
                for _ in range(3 + i % 29):
                    state = (state * 6364136223846793005 + 1) & ((1 << 64) - 1)
                    data.append(state >> 56)
                yield data

        self.assertEqual(digest(longer_strings()), (5514, 0xbea04a03f8044d4b))

    def test_complete_response_oracle(self):
        for path in HUFFMAN_PATHS:
            for sid in (1, 3):
                with self.subTest(path=path, stream=sid):
                    wire = response_wire(path, sid)
                    body, blocks, block, ends, continuations = b'', [], b'', 0, 0
                    while wire:
                        frame, n = Frame.parse_frame_header(memoryview(wire[:9]))
                        frame.parse_body(memoryview(wire[9:9 + n]))
                        wire = wire[9 + n:]
                        self.assertEqual(frame.stream_id, sid)
                        ends += 'END_STREAM' in frame.flags
                        if isinstance(frame, (HeadersFrame, ContinuationFrame)):
                            block += frame.data
                            continuations += isinstance(frame, ContinuationFrame)
                            if 'END_HEADERS' in frame.flags:
                                blocks.append(block)
                                block = b''
                        elif isinstance(frame, DataFrame):
                            body += frame.data
                    self.assertEqual(body, BODY)
                    self.assertEqual(ends, 1)
                    self.assertFalse(block)
                    self.assertEqual(bool(continuations), path.endswith('-continuation') or path == '/huffman-large')
                    decoder = hpack.Decoder()
                    invalid = path in HUFFMAN_BAD_PATHS or path == '/huffman-mixed' and sid != 1
                    if path == '/huffman-trailer':
                        self.assertEqual(dict(decoder.decode(blocks.pop(0))), {':status': '200', 'content-length': '13'})
                    self.assertEqual(len(blocks), 1)
                    if invalid:
                        with self.assertRaises(hpack.HPACKDecodingError):
                            decoder.decode(blocks[0])
                    else:
                        fields = dict(decoder.decode(blocks[0]))
                        self.assertEqual(fields[':status'], '200')
                        self.assertEqual(fields['content-length'], '13')


class HuffmanAccountingTests(unittest.TestCase):
    def row(self):
        return dict(case='/huffman-eos-value', workers=1, tls=False, baseline=False,
                    failures=[], exit=0,
                    cleanup=dict(client_reaped=True, communication_joined=True, server_closed=True, peers_closed=True),
                    stdout=json.dumps(dict(requests=dict(total=2, ok=0, errors=2, connectErrors=0),
                                           requestBudget=dict(used=2, unresolved=0), statusCodes={},
                                           latencySamples=0, latencySeconds=None,
                                           protocol='HTTP/2', threads=1, connections=1)),
                    stderr='HPACK Huffman EOS',
                    peers=[dict(alpn=None, close_stage=None, requests=[dict(id=1, method='GET')],
                                writes=response_wire('/huffman-eos-value', 1).hex()) for _ in range(2)])

    def test_error_and_write_evidence_is_required(self):
        row = self.row()
        self.assertEqual(audit(row), dict(samples=0, errors=2, requests=2))
        for change in [dict(stderr=''), dict(stderr='HPACK Huffman EOS [timeout]'),
                       dict(exit=1), dict(failures=['failed']), dict(cleanup={})]:
            with self.assertRaises(ValueError):
                audit(row | change)
        for field, value in [('writes', ''), ('close_stage', 'response-write'), ('alpn', 'h2')]:
            changed = copy.deepcopy(row)
            changed['peers'][0][field] = value
            with self.assertRaises(ValueError):
                audit(changed)

    def test_false_completions_missing_samples_and_unresolved_budget_are_rejected(self):
        row = self.row()
        for sample_count in (0, 1):
            report = json.loads(row['stdout'])
            report['requests'].update(ok=1, errors=1)
            report.update(latencySamples=sample_count, latencySeconds={}, statusCodes={'200': 1})
            with self.assertRaises(ValueError):
                audit(row | dict(stdout=json.dumps(report)))
        report = json.loads(row['stdout'])
        report['requestBudget'].update(used=3, unresolved=1)
        with self.assertRaises(ValueError):
            audit(row | dict(stdout=json.dumps(report)))

    def test_original_behavior_is_explicitly_selected_and_still_audited(self):
        row = self.row()
        report = json.loads(row['stdout'])
        report['requests'].update(ok=2, errors=0)
        report.update(latencySamples=2, latencySeconds={}, statusCodes={'200': 2})
        changed = row | dict(stdout=json.dumps(report), stderr='', baseline=True)
        self.assertEqual(audit(changed), dict(samples=2, errors=0, requests=2))
        with self.assertRaises(ValueError):
            audit(changed | dict(baseline=False))


if __name__ == '__main__':
    unittest.main()
