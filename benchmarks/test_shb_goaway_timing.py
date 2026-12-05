import copy
import json
import unittest
from pathlib import Path

from shb_goaway_timing import audit


class NativeLedgerTests(unittest.TestCase):
    def setUp(self):
        self.fixture = json.loads((Path(__file__).parent / 'fixtures/shb-goaway-timing.json').read_text())
        self.report = self.fixture['report']
        self.events = self.fixture['events']

    def check(self):
        return audit(self.report, self.events, 512, 1, 1, 'half')

    def event(self, kind):
        return next(row for row in self.events if row['event'] == kind)

    def test_live_fixed_count_fixture(self):
        counts = self.check()
        self.assertEqual((counts['wire_attempts'], counts['retries'], counts['samples']), (1024, 256, 768))

    def test_lost_latency_sample(self):
        self.report['latencySamples'] -= 1
        with self.assertRaisesRegex(ValueError, 'sample counts'):
            self.check()

    def test_unresolved_final_response(self):
        self.report['requestBudget']['unresolved'] = 1
        with self.assertRaisesRegex(ValueError, 'final drain'):
            self.check()

    def test_double_charged_retry(self):
        self.report['requestBudget']['used'] += 256
        with self.assertRaisesRegex(ValueError, 'budget'):
            self.check()

    def test_wrong_retry_count(self):
        self.event('batch')['cancelled'] -= 1
        with self.assertRaisesRegex(ValueError, 'batch ledger'):
            self.check()

    def test_duplicate_batch(self):
        self.events.insert(-1, copy.deepcopy(self.event('batch')))
        with self.assertRaisesRegex(ValueError, 'duplicate batch'):
            self.check()

    def test_missing_normal_close(self):
        self.events.remove(self.event('retired'))
        with self.assertRaisesRegex(ValueError, 'unfinished peer'):
            self.check()

    def test_idle_close_is_not_success(self):
        self.event('retired')['idle'] = True
        with self.assertRaisesRegex(ValueError, 'abnormal close'):
            self.check()

    def test_partial_window(self):
        self.event('batch')['event'] = 'partial'
        with self.assertRaisesRegex(ValueError, 'partial'):
            self.check()

    def test_short_response(self):
        self.event('batch')['response_bytes'] -= 1
        with self.assertRaisesRegex(ValueError, 'batch ledger'):
            self.check()

    def test_peer_limit_refusal(self):
        self.event('summary')['refused'] = 1
        with self.assertRaisesRegex(ValueError, 'peer failure'):
            self.check()

    def test_extra_complete_window(self):
        self.events.insert(-1, dict(event='admitted', id=2))
        batch = copy.deepcopy(self.event('batch'))
        batch.update(id=2, accepted=512, cancelled=0, cutoff=2048, response_bytes=512*24)
        self.events.insert(-1, batch)
        self.events.insert(-1, dict(event='retired', id=2, idle=False, application_close=256))
        self.event('summary')['admitted'] += 1
        with self.assertRaisesRegex(ValueError, 'attempts/retries/samples'):
            self.check()

    def test_zero_request_terminal_is_separate_from_samples(self):
        self.events.insert(-1, dict(event='admitted', id=2))
        self.events.insert(-1, dict(event='unstarted', id=2, requests=0, control_bytes=0,
                                    transport_close=12, application_close=None))
        self.event('summary')['admitted'] += 1
        self.assertEqual(self.check()['zero_request_terminals'], 1)
        self.events[-2]['requests'] = 1
        with self.assertRaisesRegex(ValueError, 'zero-request terminal'):
            self.check()


if __name__ == '__main__':
    unittest.main()
