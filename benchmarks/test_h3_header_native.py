"""Reject false successes in the native header fixture's independent ledgers."""
import copy
import unittest

import h3_header_native as peer


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.report = dict(requests=dict(total=19, ok=19, errors=0, connectErrors=0),
                           requestBudget=dict(used=19, unresolved=0),
                           statusCodes={'200': 19}, protocol='HTTP/3', threads=1,
                           connections=1, latencySamples=19, latencySeconds={})
        self.events = [dict(event='config', streams=8, response_bytes=24, max_live=64),
                       dict(event='connection', id=0, requests=19, finished=19,
                            response_bytes=456, normal_close=True, lost_packets=0, sent_packets=20),
                       dict(event='summary', admitted=1, refused=0, failed=0, peak_live=1)]

    def check(self, report=None, events=None):
        return peer.audit(report or self.report, events or self.events, 19, 1, 1, 8, 24)

    def test_partial_final_concurrency_wave_is_counted(self):
        self.assertEqual(self.check()['samples'], 19)

    def test_report_mutations(self):
        for path, value in [(('latencySamples',), 18), (('requests', 'ok'), 18),
                            (('requests', 'errors'), 1), (('requests', 'connectErrors'), 1),
                            (('requestBudget', 'unresolved'), 1), (('requestBudget', 'used'), 20),
                            (('statusCodes', '200'), 18), (('threads',), 2),
                            (('connections',), 2), (('protocol',), 'HTTP/2')]:
            with self.subTest(path=path):
                report = copy.deepcopy(self.report)
                node = report
                for key in path[:-1]:
                    node = node[key]
                node[path[-1]] = value
                with self.assertRaises(ValueError):
                    self.check(report=report)

    def test_peer_mutations(self):
        for index, key, value in [(0, 'streams', 9), (0, 'response_bytes', 25),
                                  (1, 'finished', 18), (1, 'requests', 20),
                                  (1, 'normal_close', False), (1, 'response_bytes', 455),
                                  (1, 'id', 1), (1, 'event', 'partial'),
                                  (2, 'admitted', 2), (2, 'refused', 1),
                                  (2, 'failed', 1), (2, 'peak_live', 65)]:
            with self.subTest(index=index, key=key):
                events = copy.deepcopy(self.events)
                events[index][key] = value
                with self.assertRaises(ValueError):
                    self.check(events=events)

    def test_duplicate_and_missing_connection(self):
        for events in [self.events[:1]+self.events[2:], self.events[:2]+self.events[1:]]:
            with self.assertRaises(ValueError):
                self.check(events=events)


class WireTests(unittest.TestCase):
    def test_all_fixtures_decode_independently(self):
        for case in peer.CASES:
            wire, _, meta = peer.fixture(case)
            streams = {3: dict(wire='000400', fin=False), 0: dict(wire=wire.hex(), fin=True)}
            self.assertEqual(peer.audit_wire(streams, 1, case)['response_bytes'], meta['response_bytes'])

    def test_body_headers_fin_and_control_mutations(self):
        for case in peer.CASES:
            wire, _, _ = peer.fixture(case)
            valid = {3: dict(wire='000400', fin=False), 0: dict(wire=wire.hex(), fin=True)}
            for sid, key, value in [(0, 'fin', False), (3, 'fin', True), (3, 'wire', '000400070100'),
                                    (0, 'wire', (wire[:-1]+b'y').hex()),
                                    (0, 'wire', wire[:-1].hex()), (0, 'wire', (wire+b'x').hex()),
                                    (0, 'wire', (b'\0'+wire[1:]).hex())]:
                with self.subTest(case=case, sid=sid, key=key):
                    rows = copy.deepcopy(valid)
                    rows[sid][key] = value
                    with self.assertRaises(ValueError):
                        peer.audit_wire(rows, 1, case)
            with self.assertRaises(ValueError):
                peer.audit_wire({**valid, 4: valid[0]}, 1, case)


if __name__ == '__main__':
    unittest.main()
