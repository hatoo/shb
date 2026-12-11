"""The wire/accounting audit must reject false successes and missing evidence."""
import copy
import json
import unittest

from h3_finalization import audit, cases


def evidence(name='short-data'):
    case = cases()[name]
    ok = 8 if case['status'] is not None else 0
    report = dict(protocol='HTTP/3', threads=1, connections=1,
                  requests=dict(total=8, ok=ok, errors=8-ok, connectErrors=0),
                  requestBudget=dict(used=8, unresolved=0), latencySamples=ok,
                  statusCodes={str(case['status']): ok} if ok else {},
                  latencySeconds={} if ok else None)
    wire = case['wire']
    peer = dict(requests=[dict(id=i*4, method=case['method'], response=wire.hex()) for i in range(8)],
                packets=[dict(frames=[dict(frame_type='stream', stream_id=i*4,
                    offset=0, length=len(wire), data=wire.hex(), fin=True)]) for i in range(8)])
    return dict(case=name, workers=1, baseline=False, client_exit=0, failures=[],
                stdout=json.dumps(report), stderr='', peers=[peer],
                cleanup=dict(client_reaped=True, communication_joined=True,
                    server_closed=True, peers_closed=True))


class AuditTests(unittest.TestCase):
    def test_metadata_relaxation_does_not_relax_frame_completion(self):
        fixtures = cases()
        for name in ('short-length', 'long-length', 'duplicate-status',
                     'conflicting-length', 'bad-length', 'overflow-length',
                     'qpack-tail', 'trailer-length', 'second-final'):
            self.assertEqual(fixtures[name]['status'], 200, name)
            audit(evidence(name))
        for name in ('short-data', 'short-unknown', 'short-type', 'short-size',
                     'short-trailers', 'reset-after-body'):
            self.assertIsNone(fixtures[name]['status'], name)
        self.assertEqual(fixtures['mixed-fin']['mixed_wire'], fixtures['short-data']['wire'])

    def test_complete_and_invalid_response_ledgers(self):
        for name in ('valid', 'short-length', 'short-data', 'short-unknown', 'head'):
            audit(evidence(name))

    def test_false_successes_samples_and_unresolved_work_are_rejected(self):
        for key, value in [('requests', dict(total=8, ok=8, errors=0, connectErrors=0)),
                           ('latencySamples', 1), ('statusCodes', {'200': 1}),
                           ('requestBudget', dict(used=8, unresolved=1))]:
            row = evidence()
            report = json.loads(row['stdout'])
            report[key] = value
            row['stdout'] = json.dumps(report)
            with self.assertRaises(ValueError):
                audit(row)

    def test_missing_fin_wire_request_and_peer_failure_are_rejected(self):
        row = evidence()
        mutations = [
            lambda r: r['peers'][0]['packets'][0]['frames'][0].update(fin=False),
            lambda r: r['peers'][0]['packets'].pop(),
            lambda r: r['peers'][0]['requests'].pop(),
            lambda r: r['failures'].append('peer failed'),
            lambda r: r.update(stderr='[timeout] request expired'),
            lambda r: r['cleanup'].update(peers_closed=False),
        ]
        for mutate in mutations:
            changed = copy.deepcopy(row)
            mutate(changed)
            with self.assertRaises(ValueError):
                audit(changed)

    def test_retransmission_is_allowed_but_different_overlap_is_rejected(self):
        row = evidence()
        duplicate = copy.deepcopy(row['peers'][0]['packets'][0])
        row['peers'][0]['packets'].append(duplicate)
        audit(row)
        data = bytearray.fromhex(duplicate['frames'][0]['data'])
        data[0] ^= 1
        duplicate['frames'][0]['data'] = data.hex()
        with self.assertRaises(ValueError):
            audit(row)


if __name__ == '__main__':
    unittest.main()
