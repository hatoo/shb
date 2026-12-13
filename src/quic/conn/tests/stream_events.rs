use super::*;

fn fixture() -> (Connection, u64, u64) {
    let mut conn = client();
    conn.max_streams_bidi = 2;
    let a = conn.open_bi().unwrap();
    let b = conn.open_bi().unwrap();
    (conn, a, b)
}

fn events(conn: &mut Connection) -> Vec<Event> {
    std::iter::from_fn(|| conn.poll_event()).collect()
}

#[test]
fn adjacent_data_and_fin_share_one_notification_without_losing_bytes() {
    let (mut conn, id, _) = fixture();
    conn.on_stream(id, 0, b"headers", false).unwrap();
    conn.on_stream(id, 7, b"body", true).unwrap();
    // A retransmission must neither replace the terminal event nor add one.
    conn.on_stream(id, 7, b"body", true).unwrap();
    assert_eq!(events(&mut conn), [Event::ReadableFinished(id)]);
    conn.consume(id, |bytes| {
        assert_eq!(bytes, b"headersbody");
        Ok(())
    })
    .unwrap();
    assert_eq!(conn.unanswered, 1);
}

#[test]
fn interleaved_streams_keep_each_others_notifications() {
    let (mut conn, a, b) = fixture();
    conn.on_stream(a, 0, b"a", false).unwrap();
    conn.on_stream(b, 0, b"b", false).unwrap();
    conn.on_stream(a, 1, b"A", true).unwrap();
    conn.on_stream(b, 1, b"B", true).unwrap();
    assert_eq!(
        events(&mut conn),
        [
            Event::Readable(a),
            Event::Readable(b),
            Event::ReadableFinished(a),
            Event::ReadableFinished(b),
        ]
    );
    for (id, expected) in [(a, b"aA"), (b, b"bB")] {
        conn.consume(id, |bytes| {
            assert_eq!(bytes, expected);
            Ok(())
        })
        .unwrap();
    }
}

#[test]
fn filling_a_gap_completes_once_but_empty_fin_after_consumption_stays_separate() {
    let (mut conn, a, b) = fixture();
    conn.on_stream(a, 1, b"b", true).unwrap();
    assert!(events(&mut conn).is_empty());
    conn.on_stream(a, 0, b"a", false).unwrap();
    assert_eq!(events(&mut conn), [Event::ReadableFinished(a)]);
    conn.on_stream(b, 0, b"c", false).unwrap();
    assert_eq!(events(&mut conn), [Event::Readable(b)]);
    conn.consume(b, |_| Ok(())).unwrap();
    conn.on_stream(b, 1, b"", true).unwrap();
    assert_eq!(events(&mut conn), [Event::Finished { id: b, reset: None }]);
    assert_eq!(conn.unanswered, 0);
}

#[test]
fn direct_fin_replaces_adjacent_readable_and_leaves_no_buffered_bytes() {
    let (mut conn, a, b) = fixture();
    conn.on_stream_with(a, 0, b"headers", false, &mut |_, _| true)
        .unwrap();
    conn.on_stream_with(a, 7, b"body", true, &mut |_, _| true)
        .unwrap();
    conn.on_stream_with(a, 7, b"body", true, &mut |_, _| panic!())
        .unwrap();
    conn.on_stream_with(b, 0, b"all", true, &mut |_, _| true)
        .unwrap();
    assert_eq!(
        events(&mut conn),
        [
            Event::Finished { id: a, reset: None },
            Event::Finished { id: b, reset: None },
        ]
    );
    for id in [a, b] {
        assert_eq!(conn.consume(id, |_| panic!()).unwrap(), 0);
    }
    assert_eq!(conn.unanswered, 0);
}

#[test]
fn peer_closure_scan_tracks_fin_and_reset_across_batches() {
    let (mut conn, a, _) = fixture();
    conn.on_stream(a, 0, b"x", true).unwrap();
    assert_eq!(conn.peer_closures().next(), None);
    conn.on_stream(3, 0, b"control", true).unwrap();
    conn.on_reset(7, 0, 0).unwrap();
    assert_eq!(conn.peer_closures().collect::<Vec<_>>(), [3, 7]);
    events(&mut conn);
    assert!(!conn.pending_peer_closure);
    conn.on_reset(11, 0, 0).unwrap();
    assert_eq!(conn.peer_closures().collect::<Vec<_>>(), [11]);
}

#[test]
fn stream_index_rejects_retired_and_distant_streams() {
    let (mut conn, a, b) = fixture();
    conn.recycle_stream(0);
    assert_eq!(conn.stream_index(a), None);
    assert_eq!(conn.stream_index(b), Some(0));
    assert_eq!(conn.stream_index(b + 4), None);
    assert_eq!(conn.stream_index(b + (1u64 << 34)), None);
    assert_eq!(conn.stream_index((1u64 << 62) - 4), None);
}
