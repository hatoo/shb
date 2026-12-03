//! Adapted from hatoo/xdp-http 47e6921 (MIT).
//! Small connection grants must do work only for the streams they can serve.
use super::send_blocked::{emit, grant, sender, stream};
use super::*;

#[test]
fn partial_oneshot_waits_for_both_stream_and_connection_credit() {
    let mut conn = sender(0);
    conn.test_send_limits(8, 2);
    let (id, accepted) = conn.send_oneshot(b"abcdef").unwrap();
    assert_eq!(accepted, 2);
    assert!(emit(&mut conn, 1200, false).is_empty());
    conn.on_max_stream_data(id, 6);
    assert_eq!(conn.write(id, b"cdef"), 4);
    conn.finish(id);
    assert!(emit(&mut conn, 1200, false).is_empty());
    grant(&mut conn, 2);
    assert_eq!(emit(&mut conn, 1200, false), vec![stream(id, 0, 2, false)]);
    grant(&mut conn, 1);
    assert!(emit(&mut conn, 1200, false).is_empty());
    grant(&mut conn, 6);
    assert_eq!(emit(&mut conn, 1200, false), vec![stream(id, 2, 4, true)]);
    assert_eq!(conn.data_sent, 6);
    assert!(emit(&mut conn, 1200, false).is_empty());
}

#[test]
fn grants_leave_the_parked_cohort_untouched_until_packet_construction() {
    let mut conn = sender(0);
    let ids: Vec<_> = (0..512)
        .map(|_| conn.send_oneshot(b"abcdef").unwrap().0)
        .collect();
    assert!(emit(&mut conn, 1200, false).is_empty());
    for limit in [1, 1, 0, 2, 1, 3] {
        grant(&mut conn, limit);
        assert!(conn.send_queue.is_empty());
        assert!(
            conn.connection_blocked
                .iter()
                .copied()
                .eq(ids.iter().copied())
        );
    }
    assert!(emit(&mut conn, 16, false).is_empty());
    assert!(emit(&mut conn, 1200, true).is_empty());
    assert!(
        conn.connection_blocked
            .iter()
            .copied()
            .eq(ids.iter().copied())
    );
    assert_eq!(
        emit(&mut conn, 1200, false),
        vec![stream(ids[0], 0, 3, false)]
    );
    assert_eq!(conn.connection_blocked.len(), ids.len());
    assert_eq!(conn.connection_blocked.front(), Some(&ids[1]));
    assert_eq!(conn.connection_blocked.back(), Some(&ids[0]));
    assert!(conn.send_queue.is_empty());
}

#[test]
fn repeated_single_byte_grants_rotate_without_starving_any_stream() {
    let mut conn = sender(0);
    let ids: Vec<_> = (0..32)
        .map(|_| conn.send_oneshot(b"abc").unwrap().0)
        .collect();
    assert!(emit(&mut conn, 1200, false).is_empty());
    let mut credit = 0;
    for offset in 0..3 {
        for &id in &ids {
            credit += 1;
            grant(&mut conn, credit);
            assert_eq!(
                emit(&mut conn, 1200, false),
                vec![stream(id, offset, 1, offset == 2)]
            );
            assert!(emit(&mut conn, 1200, false).is_empty());
        }
    }
    assert_eq!(conn.data_sent, 96);
    assert!(conn.connection_blocked.is_empty());
    assert!(conn.send_queue.is_empty());
}

#[test]
fn ready_loss_has_one_turn_even_when_its_parked_entry_is_reached() {
    let mut conn = sender(3);
    let a = conn.send_oneshot(b"abcdef").unwrap().0;
    let prefix = stream(a, 0, 3, false);
    assert_eq!(emit(&mut conn, 1200, false), vec![prefix]);
    let b = conn.send_oneshot(b"XYZ").unwrap().0;
    assert!(emit(&mut conn, 1200, false).is_empty());
    conn.on_frame_lost(Space::Data, prefix);
    grant(&mut conn, 9);
    // The parked entry for a must not send its fresh tail in this packet.
    assert_eq!(
        emit(&mut conn, 1200, false),
        vec![prefix, stream(b, 0, 3, true)]
    );
    assert_eq!(conn.data_sent, 6);
    assert_eq!(emit(&mut conn, 1200, false), vec![stream(a, 3, 3, true)]);
    assert!(conn.connection_blocked.is_empty());
    assert!(conn.send_queue.is_empty());
}

#[test]
fn packet_room_preserves_unvisited_streams_and_one_turn_per_stream() {
    let mut conn = sender(0);
    let ids: Vec<_> = (0..32)
        .map(|_| conn.send_oneshot(&[42; 100]).unwrap().0)
        .collect();
    assert!(emit(&mut conn, 1200, false).is_empty());
    grant(&mut conn, 3200);
    let mut seen = [0usize; 32];
    let mut fins = [0usize; 32];
    for _ in 0..4000 {
        let frames = emit(&mut conn, 33, false);
        if frames.is_empty() {
            break;
        }
        let mut in_packet = std::collections::BTreeSet::new();
        for frame in frames {
            let SentFrame::Stream {
                id,
                offset,
                len,
                fin,
            } = frame
            else {
                panic!("unexpected frame {frame:?}");
            };
            assert!(in_packet.insert(id), "two turns in one packet");
            let i = ids.iter().position(|&x| x == id).unwrap();
            assert_eq!(offset as usize, seen[i]);
            seen[i] += len;
            fins[i] += usize::from(fin);
            conn.on_frame_acked(frame);
        }
    }
    assert_eq!(seen, [100; 32]);
    assert_eq!(fins, [1; 32]);
    assert!(conn.connection_blocked.is_empty());
    assert!(conn.send_queue.is_empty());
}

#[test]
fn lazy_activation_discards_retired_holes_and_reconciles_stale_membership() {
    let mut conn = sender(0);
    let ids: Vec<_> = (0..8).map(|_| conn.send_oneshot(b"x").unwrap().0).collect();
    assert!(emit(&mut conn, 1200, false).is_empty());
    for &id in &[ids[0], ids[3], ids[6]] {
        conn.retire(id, 0x10c);
        let reset = SentFrame::ResetStream {
            id,
            error: 0x10c,
            final_size: 0,
        };
        assert_eq!(emit(&mut conn, 1200, false), vec![reset]);
        conn.on_frame_acked(reset);
    }
    assert_eq!(conn.connection_blocked_retired, 3);
    grant(&mut conn, 5);
    let expected: Vec<_> = [1, 2, 4, 5, 7].map(|i| stream(ids[i], 0, 1, true)).into();
    assert_eq!(emit(&mut conn, 1200, false), expected);
    assert_eq!(conn.connection_blocked_retired, 0);
    assert!(conn.connection_blocked.is_empty());
    assert!(conn.send_queue.is_empty());
}

#[test]
fn exhausted_credit_does_not_leave_a_fully_retired_parked_tail() {
    let mut conn = sender(0);
    let ids: Vec<_> = (0..8).map(|_| conn.send_oneshot(b"x").unwrap().0).collect();
    assert!(emit(&mut conn, 1200, false).is_empty());
    for &id in &ids[5..] {
        conn.retire(id, 0x10c);
        let reset = SentFrame::ResetStream {
            id,
            error: 0x10c,
            final_size: 0,
        };
        assert_eq!(emit(&mut conn, 1200, false), vec![reset]);
        conn.on_frame_acked(reset);
    }
    grant(&mut conn, 5);
    let expected: Vec<_> = ids[..5].iter().map(|&id| stream(id, 0, 1, true)).collect();
    assert_eq!(emit(&mut conn, 1200, false), expected);
    assert_eq!(conn.connection_blocked_retired, 0);
    assert!(conn.connection_blocked.is_empty());
}
