"""Guard the independent oracles and the wire/accounting acceptance checks."""
import copy
import json
import unittest

from h3_qpack_huffman import audit, cases, decode, BASELINE_CASES


def evidence(name='indexed-eos', baseline=False):
    case = cases()[name]
    ok = 8 if baseline or case['status'] is not None else 0
    report = dict(protocol='HTTP/3', threads=1, connections=1,
                  requests=dict(total=8, ok=ok, errors=8-ok, connectErrors=0),
                  requestBudget=dict(used=8, unresolved=0), latencySamples=ok,
                  statusCodes={'200': ok} if ok else {}, latencySeconds={} if ok else None)
    wire = case['wire']
    return dict(case=name, workers=1, baseline=baseline, client_exit=0, failures=[],
                stdout=json.dumps(report), stderr='',
                peers=[dict(requests=[dict(id=i*4, method='GET', response=wire.hex()) for i in range(8)],
                            packets=[dict(frames=[dict(frame_type='stream', stream_id=i*4, offset=0,
                                     length=len(wire), data=wire.hex(), fin=True)]) for i in range(8)])],
                cleanup=dict(client_reaped=True, communication_joined=True, server_closed=True, peers_closed=True))


class QpackHuffmanTests(unittest.TestCase):
    def test_invalid_metadata_acceptance_depends_on_position(self):
        fixtures = cases()
        for kind in ('indexed', 'literal-value', 'literal-name'):
            for malformed in ('eos', 'zero-padding', 'excess-padding', 'truncated'):
                name = kind + '-' + malformed
                self.assertFalse(fixtures[name]['oracle_valid'])
                self.assertEqual(fixtures[name]['status'], 200)
                self.assertIsNone(fixtures['before-' + name]['status'])
                audit(evidence(name))
                audit(evidence('before-' + name))
        self.assertEqual(fixtures['invalid-interim']['status'], 200)
        self.assertIsNone(fixtures['invalid-trailers']['status'])

    def test_oracles_and_both_qpack_literal_representations(self):
        import pylsqpack
        for name, case in cases().items():
            section = bytes.fromhex(case['section'])
            if case['oracle_valid']:
                decode(section)
            else:
                with self.assertRaises(pylsqpack.DecompressionFailed, msg=name):
                    decode(section)
        for kind in ('indexed', 'literal-value', 'literal-name'):
            self.assertIn(kind+'-eos', BASELINE_CASES)

    def test_ignored_tail_is_accepted_but_invalid_trailers_are_rejected(self):
        row = evidence(baseline=True)
        audit(row)
        row['baseline'] = False
        audit(row)
        row = evidence('invalid-trailers', baseline=True)
        audit(row)
        row['baseline'] = False
        with self.assertRaises(ValueError):
            audit(row)
        audit(evidence('before-indexed-eos'))
        audit(evidence())
        audit(evidence('valid-small'))

    def test_false_samples_errors_and_unsettled_work_are_rejected(self):
        for key, value in [('latencySamples', 1), ('statusCodes', {'200': 1}),
                           ('requests', dict(total=8, ok=0, errors=7, connectErrors=1)),
                           ('requestBudget', dict(used=8, unresolved=1))]:
            row = evidence()
            report = json.loads(row['stdout'])
            report[key] = value
            row['stdout'] = json.dumps(report)
            with self.assertRaises(ValueError):
                audit(row)

    def test_wire_fin_peer_cleanup_and_timeout_are_required(self):
        mutations = [lambda r: r['peers'][0]['packets'][0]['frames'][0].update(fin=False),
                     lambda r: r['peers'][0]['requests'].pop(),
                     lambda r: r['peers'][0]['packets'].pop(),
                     lambda r: r.update(stderr='[timeout]'),
                     lambda r: r['cleanup'].update(server_closed=False),
                     lambda r: r['failures'].append('peer failure')]
        for mutate in mutations:
            row = evidence()
            mutate(row)
            with self.assertRaises(ValueError):
                audit(row)

    def test_reset_requires_the_emitted_reset_frame(self):
        row = evidence('reset')
        with self.assertRaises(ValueError):
            audit(row)
        for request in row['peers'][0]['requests']:
            row['peers'][0]['packets'].append(dict(frames=[dict(frame_type='reset_stream',
                stream_id=request['id'], error_code=0x10c,
                final_size=len(bytes.fromhex(request['response'])))]))
        audit(row)
        row['peers'][0]['packets'][-1]['frames'][0]['error_code'] = 0
        with self.assertRaises(ValueError):
            audit(row)

    def test_duplicate_wire_is_allowed_but_changed_overlap_fails(self):
        row = evidence()
        packet = copy.deepcopy(row['peers'][0]['packets'][0])
        row['peers'][0]['packets'].append(packet)
        audit(row)
        data = bytearray.fromhex(packet['frames'][0]['data'])
        data[-1] ^= 1
        packet['frames'][0]['data'] = data.hex()
        with self.assertRaises(ValueError):
            audit(row)


if __name__ == '__main__':
    unittest.main()
