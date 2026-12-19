use super::*;
use crate::quic::frame::Frame;

const VALID: &[u8] = b"\x01\x07\0\0\xd9\x54\x0213\x00\x0dhello world!!";

fn fixture() -> (Conn, Stats, u64) {
    let mut conn = Conn::new();
    let mut quic = Connection::connect(
        crate::tls::client_config(b"h3").unwrap(),
        "localhost",
        local_params(Duration::from_secs(5), None),
    )
    .unwrap();
    quic.test_send_limits(8, 4096);
    conn.quic = Some(quic);
    conn.h3_ready = true;
    let mut started = 0;
    fill_streams(
        &mut conn,
        b"request",
        4,
        &mut started,
        Budget::Requests(4),
        false,
    )
    .unwrap();
    (conn, Stats::default(), started)
}

fn stream(conn: &mut Conn, id: u64, bytes: &[u8], fin: bool) {
    conn.quic
        .as_mut()
        .unwrap()
        .test_receive_frame(Frame::Stream {
            id,
            offset: 0,
            data: bytes,
            fin,
        });
}

fn step(conn: &mut Conn, stats: &mut Stats, started: &mut u64) -> bool {
    drive(
        conn,
        stats,
        b"request",
        4,
        started,
        Budget::Requests(4),
        true,
        false,
    )
}

#[test]
fn invalid_fin_counts_once_without_a_sample_or_harming_other_streams() {
    for invalid in [
        b"\x01\x03\0\0\xd9\x00\x0dshort".as_slice(),
        &[VALID, b"\x21\x05ab"].concat(),
    ] {
        let (mut conn, mut stats, mut started) = fixture();
        let start = conn.streams.get_mut(0).unwrap().start;
        stream(&mut conn, 0, VALID, true);
        for id in [4, 8, 12] {
            stream(&mut conn, id, invalid, true);
        }
        assert!(step(&mut conn, &mut stats, &mut started));
        assert!(conn.streams.is_empty());
        assert_eq!((started, stats.completed, stats.errors), (4, 1, 3));
        assert_eq!(stats.status_counts.iter().sum::<u64>(), 1);
        assert_eq!(stats.latencies_ns.len(), 1);
        assert!(*stats.latencies_ns.iter().next().unwrap() <= start.elapsed().as_nanos() as u64);
        assert!(step(&mut conn, &mut stats, &mut started));
        conn.fail_inflight(&mut stats, false);
        assert_eq!(
            (stats.completed, stats.errors, stats.latencies_ns.len()),
            (1, 3, 1)
        );
        stats.finish_requests(started, 0).unwrap();
    }
}

#[test]
fn completed_body_without_fin_remains_live_and_has_no_sample() {
    let (mut conn, mut stats, mut started) = fixture();
    stream(&mut conn, 0, VALID, false);
    assert!(step(&mut conn, &mut stats, &mut started));
    assert_eq!(
        (conn.streams.len(), stats.completed, stats.errors),
        (4, 0, 0)
    );
    assert!(stats.latencies_ns.is_empty());
    conn.quic
        .as_mut()
        .unwrap()
        .test_receive_frame(Frame::Stream {
            id: 0,
            offset: VALID.len() as u64,
            data: b"",
            fin: true,
        });
    assert!(step(&mut conn, &mut stats, &mut started));
    assert_eq!(
        (
            conn.streams.len(),
            stats.completed,
            stats.latencies_ns.len()
        ),
        (3, 1, 1)
    );
}

#[test]
fn paced_completions_discard_each_failed_stream_once() {
    struct Discards(Vec<u64>);
    impl Pacer for Discards {
        const ENABLED: bool = true;

        fn discard(&mut self, _: usize, stream: u64) {
            self.0.push(stream);
        }
    }

    let (mut conn, mut stats, mut started) = fixture();
    let mut pace = Discards(Vec::new());
    stream(&mut conn, 0, VALID, true);
    for (id, error) in [
        (4, proto::H3_REQUEST_CANCELLED),
        (8, proto::H3_REQUEST_REJECTED),
    ] {
        conn.quic
            .as_mut()
            .unwrap()
            .test_receive_frame(Frame::ResetStream {
                id,
                error,
                final_size: 0,
            });
    }
    // Stream 12 is retired by GOAWAY without a reset.
    conn.goaway = Some(12);
    assert!(!drive_paced(
        &mut conn,
        &mut stats,
        b"request",
        4,
        &mut started,
        &RunControl::new(Budget::Requests(4), false).unwrap(),
        &mut pace,
        0,
        false,
    ));
    pace.0.sort_unstable();
    assert_eq!(pace.0, [4, 8, 12]);
    assert_eq!((started, stats.completed, stats.errors), (4, 1, 3));
    assert!(conn.streams.is_empty());
}

#[test]
fn reset_and_goaway_precedence_preserve_refunds_and_exact_errors() {
    let (mut conn, mut stats, mut started) = fixture();
    stream(&mut conn, 0, VALID, true);
    stream(&mut conn, 4, VALID, false);
    for (id, error, final_size) in [
        (4, proto::H3_REQUEST_CANCELLED, VALID.len() as u64),
        (8, proto::H3_REQUEST_REJECTED, 0),
        (12, proto::H3_REQUEST_CANCELLED, 0),
    ] {
        conn.quic
            .as_mut()
            .unwrap()
            .test_receive_frame(Frame::ResetStream {
                id,
                error,
                final_size,
            });
    }
    conn.goaway = Some(12);
    assert!(!step(&mut conn, &mut stats, &mut started));
    assert!(conn.streams.is_empty());
    assert_eq!((started, stats.completed, stats.errors), (2, 1, 1));
    assert_eq!(stats.latencies_ns.len(), 1);
    conn.fail_inflight(&mut stats, false);
    stats.finish_requests(started, 0).unwrap();
}

#[test]
fn truncated_fields_before_status_fail_without_false_samples() {
    for invalid in [
        b"\x01\x05\0\0\x56\x84\xff".as_slice(),
        b"\x01\x04\0\0\x2c\xff",
        b"\x01\x03\0\0\xff",
    ] {
        let (mut conn, mut stats, mut started) = fixture();
        // Complete one earlier response, then fail a later read batch. The
        // existing QPACK error scope is the connection, including other live
        // streams; no FIN in the failed batch earns a sample.
        stream(&mut conn, 0, VALID, true);
        assert!(step(&mut conn, &mut stats, &mut started));
        stream(&mut conn, 4, invalid, true);
        stream(&mut conn, 8, VALID, true);
        assert!(!step(&mut conn, &mut stats, &mut started));
        conn.fail_inflight(&mut stats, false);
        assert_eq!((started, stats.completed, stats.errors), (4, 1, 3));
        assert_eq!(stats.status_counts[200], 1);
        assert_eq!(stats.status_counts.iter().sum::<u64>(), 1);
        assert_eq!(stats.latencies_ns.len(), 1);
        conn.fail_inflight(&mut stats, false);
        assert_eq!(
            (stats.completed, stats.errors, stats.latencies_ns.len()),
            (1, 3, 1)
        );
        stats.finish_requests(started, 0).unwrap();
    }
}

#[test]
fn malformed_combined_completion_is_parsed_before_any_success_is_counted() {
    for bad_id in [0, 4] {
        let (mut conn, mut stats, mut started) = fixture();
        for id in [0, 4] {
            // SETTINGS is forbidden on a request stream. A feed error differs
            // from an incomplete body at FIN, which fails just that request.
            let bytes = if id == bad_id {
                b"\x04\x00".as_slice()
            } else {
                VALID
            };
            stream(&mut conn, id, bytes, true);
        }
        assert!(!step(&mut conn, &mut stats, &mut started));
        assert_eq!((stats.completed, stats.errors), (0, 0));
        assert_eq!(conn.streams.len(), 4);
        conn.fail_inflight(&mut stats, false);
        assert_eq!((stats.completed, stats.errors), (0, 4));
        assert!(stats.latencies_ns.is_empty());
    }
}

#[test]
fn ignored_metadata_still_waits_for_fin_and_counts_the_first_status() {
    let (mut conn, mut stats, mut started) = fixture();
    for (id, response) in [
        (0, b"\x01\x07\0\0\xd9\x54\x0213\x00\x05short".as_slice()),
        (4, b"\x01\x09\0\0\xd9\x56\x84\xff\xff\xff\xff"),
        (8, b"\x01\x04\0\0\xd9\xdb"),
        (12, b"\x01\x04\0\0\xd9\xff"),
    ] {
        stream(&mut conn, id, response, false);
    }
    assert!(step(&mut conn, &mut stats, &mut started));
    assert_eq!(
        (stats.completed, stats.errors, stats.latencies_ns.len()),
        (0, 0, 0)
    );
    assert_eq!(conn.streams.len(), 4);
    // Retransmitting the same bytes with FIN completes each stream once.
    for (id, response) in [
        (0, b"\x01\x07\0\0\xd9\x54\x0213\x00\x05short".as_slice()),
        (4, b"\x01\x09\0\0\xd9\x56\x84\xff\xff\xff\xff"),
        (8, b"\x01\x04\0\0\xd9\xdb"),
        (12, b"\x01\x04\0\0\xd9\xff"),
    ] {
        stream(&mut conn, id, response, true);
    }
    assert!(step(&mut conn, &mut stats, &mut started));
    assert_eq!(
        (stats.completed, stats.errors, stats.latencies_ns.len()),
        (4, 0, 4)
    );
    assert_eq!(stats.status_counts[200], 4);
    assert!(conn.streams.is_empty());
    assert!(step(&mut conn, &mut stats, &mut started));
    assert_eq!(stats.completed, 4);
}

#[test]
fn same_batch_success_raises_the_retry_limit_even_after_a_rejection() {
    for reset_first in [true, false] {
        let (mut conn, mut stats, mut started) = fixture();
        // The previous success has already funded all four retries.
        conn.give_backs.completed = 1;
        conn.give_backs.retried = 4;
        let reject = |conn: &mut Conn| {
            conn.quic
                .as_mut()
                .unwrap()
                .test_receive_frame(Frame::ResetStream {
                    id: 4,
                    error: proto::H3_REQUEST_REJECTED,
                    final_size: 0,
                });
        };
        if reset_first {
            reject(&mut conn);
            stream(&mut conn, 0, VALID, true);
        } else {
            stream(&mut conn, 0, VALID, true);
            reject(&mut conn);
        }
        conn.quic
            .as_mut()
            .unwrap()
            .test_receive_frame(Frame::ResetStream {
                id: 8,
                error: 0,
                final_size: 0,
            });
        assert!(step(&mut conn, &mut stats, &mut started));
        assert_eq!((started, stats.completed, stats.errors), (3, 1, 1));
        assert_eq!(conn.give_backs.completed, 2);
        assert_eq!(conn.give_backs.retried, 5);
        assert_eq!(conn.streams.len(), 1);
        assert!(conn.streams.get_mut(12).is_some());
    }
}
