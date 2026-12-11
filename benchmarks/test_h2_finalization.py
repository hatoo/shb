"""Regress the independent wire/accounting oracle, including negative cases."""
import copy
import json
import unittest
from unittest.mock import AsyncMock, Mock

from h2_finalization import audit, cases, decode_wire, response, write_controls


def evidence(name='data-before-final'):
    case = cases()[name]
    ok = 8 if case['status'] is not None else 0
    report = dict(protocol='HTTP/2', threads=1, connections=1,
                  requests=dict(total=8, ok=ok, errors=8-ok, connectErrors=0),
                  requestBudget=dict(used=8, unresolved=0), latencySamples=ok,
                  statusCodes={str(case['status']): ok} if ok else {},
                  latencySeconds={} if ok else None, durationSeconds=1)
    peer = dict(requests=[dict(id=i*2+1, method=case['method'], response=response(case, i*2+1).hex()) for i in range(8)],
                response_writes=b''.join(response(case, i*2+1) for i in range(8)).hex(), alpn=None)
    return dict(case=name, workers=1, tls=False, baseline=False, client_exit=0, failures=[],
                stdout=json.dumps(report), stderr='', peers=[peer],
                cleanup=dict(client_reaped=True, communication_joined=True, server_closed=True, peers_closed=True))


class AuditTests(unittest.TestCase):
    def test_valid_and_invalid_response_ledgers(self):
        for name in ('valid', 'short-length', 'long-length', 'padded', 'padding-is-not-body', 'head', 'partial-frame'):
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

    def test_missing_wire_requests_and_cleanup_are_rejected(self):
        mutations = [
            lambda r: r['peers'][0].update(response_writes=r['peers'][0]['response_writes'][:-2]),
            lambda r: r['peers'][0]['requests'].pop(),
            lambda r: r['peers'][0]['requests'][0].update(method='HEAD'),
            lambda r: r['peers'][0].update(alpn='http/1.1'),
            lambda r: r['failures'].append('peer failed'),
            lambda r: r.update(cleanup={}),
            lambda r: r.update(stderr='[timeout]'),
        ]
        for mutate in mutations:
            changed = copy.deepcopy(evidence())
            mutate(changed)
            with self.assertRaises(ValueError):
                audit(changed)

    def test_independent_frame_decoder_separates_padding_and_content(self):
        for name, body, charge in [('valid', 13, 13), ('short-length', 5, 5),
                                   ('long-length', 14, 14), ('padded', 13, 21), ('padding-is-not-body', 5, 13)]:
            decoded = decode_wire(response(cases()[name], 1), 1)
            self.assertEqual((decoded['content'], decoded['charged'], decoded['ends']), (body, charge, 1))
            self.assertEqual(decoded['trailing'], b'')
            self.assertEqual(decoded['sections'], [[(b':status', b'200'), (b'content-length', b'13')]])

    def test_huffman_literal_name_and_value_are_independently_decoded(self):
        for name in ('literal-name', 'huffman-name', 'plain-length'):
            decoded = decode_wire(response(cases()[name], 1), 1)
            self.assertEqual(decoded['sections'], [[(b':status', b'200'), (b'content-length', b'13')]])

    def test_only_fully_written_cohort_accepts_a_read_side_teardown_reset(self):
        row = evidence('valid')
        row['peers'][0].update(close_error='ConnectionResetError()', close_stage='read')
        audit(row)
        for mutate in [
            lambda r: r['peers'][0].update(close_stage='response-write'),
            lambda r: r['peers'][0]['requests'].pop(),
            lambda r: r['peers'][0].update(response_writes=r['peers'][0]['response_writes'][:-2]),
        ]:
            changed = copy.deepcopy(row)
            mutate(changed)
            with self.assertRaises(ValueError):
                audit(changed)


class ControlWrites(unittest.IsolatedAsyncioTestCase):
    async def test_empty_control_queue_does_not_write_or_drain_a_closed_transport(self):
        writer = Mock()
        writer.drain = AsyncMock(side_effect=BrokenPipeError())
        conn = Mock()
        conn.data_to_send.return_value = b''
        await write_controls(writer, conn)
        writer.write.assert_not_called()
        writer.drain.assert_not_awaited()

    async def test_nonempty_control_write_failures_are_propagated(self):
        writer = Mock()
        writer.drain = AsyncMock(side_effect=BrokenPipeError())
        conn = Mock()
        conn.data_to_send.return_value = b'control'
        with self.assertRaises(BrokenPipeError):
            await write_controls(writer, conn)
        writer.write.assert_called_once_with(b'control')


if __name__ == '__main__':
    unittest.main()
