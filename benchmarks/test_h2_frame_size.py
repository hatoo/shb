import copy
import json
import unittest

from hyperframe.frame import Frame
from h2_frame_size import LIMIT, audit, cases, response


class FrameSizeTests(unittest.TestCase):
    def test_valid_controls_use_exact_limit_frames(self):
        for name, case in cases().items():
            if not case.get('valid'):
                continue
            wire = response(case, 1)
            sizes = []
            while wire:
                header, size = Frame.parse_frame_header(memoryview(wire[:9]))
                self.assertLessEqual(size, LIMIT, name)
                self.assertGreaterEqual(len(wire), 9 + size)
                header.parse_body(memoryview(wire[9:9+size]))
                sizes.append(size)
                wire = wire[9+size:]
            self.assertIn(LIMIT, sizes, name)

    def test_incomplete_declarations_have_no_payload(self):
        for name, case in cases().items():
            if case.get('valid') or case.get('full'):
                continue
            wire = response(case, 1)
            if case['kind'] in [0, 9]:
                wire = wire[10:]
            header, size = Frame.parse_frame_header(memoryview(wire))
            self.assertEqual(len(wire), 9, name)
            self.assertEqual(header.type, case['kind'])
            self.assertEqual(size, case['length'])
            self.assertGreater(size, LIMIT)

    def row(self):
        case = cases()['declaration-0-16385']
        return dict(case='declaration-0-16385', workers=1, tls=False, baseline=False,
                    failures=[], exit=0, cleanup=dict(client=True, peers=True),
                    stdout=json.dumps(dict(requests=dict(total=2, ok=0, errors=2, connectErrors=0),
                                           requestBudget=dict(used=2, unresolved=0), statusCodes={},
                                           latencySamples=0, latencySeconds=None,
                                           protocol='HTTP/2', threads=1, connections=1)),
                    stderr='HTTP/2 frame size 16385 exceeds local limit 16384',
                    peers=[dict(alpn=None, close_stage=None, requests=[dict(id=1, method='GET')],
                                writes=response(case, 1).hex()) for _ in range(2)])

    def test_error_and_write_ledgers_are_required(self):
        row = self.row()
        self.assertEqual(audit(row), dict(samples=0, errors=2, requests=2))
        for change in [dict(stderr=''), dict(stderr=row['stderr']+' [timeout]'), dict(exit=1)]:
            with self.assertRaises(ValueError):
                audit(row | change)
        for field, value in [('writes', ''), ('close_stage', 'response-write')]:
            changed = copy.deepcopy(row)
            changed['peers'][0][field] = value
            with self.assertRaises(ValueError):
                audit(changed)

    def test_false_success_and_missing_sample_are_rejected(self):
        row = self.row()
        report = json.loads(row['stdout'])
        report['requests'].update(ok=1, errors=1)
        report.update(statusCodes={'200': 1}, latencySamples=1, latencySeconds={})
        with self.assertRaises(ValueError):
            audit(row | dict(stdout=json.dumps(report)))
        report['latencySamples'] = 0
        with self.assertRaises(ValueError):
            audit(row | dict(stdout=json.dumps(report)))


if __name__ == '__main__':
    unittest.main()
