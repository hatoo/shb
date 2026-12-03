//! Adapted from hatoo/xdp-http 47e6921 (MIT).
//! A connection-credit stall must preserve every byte, FIN and recovery duty.
use super::*;

pub(super) fn sender(credit: u64) -> Connection {
    let mut conn = client();
    conn.test_data_sender(credit, false);
    conn.test_send_limits(100_000, 100_000);
    conn
}

pub(super) fn grant(conn: &mut Connection, limit: u64) {
    conn.handle_frame(Space::Data, Frame::MaxData(limit), Instant::now())
        .unwrap();
}

pub(super) fn emit(conn: &mut Connection, budget: usize, congested: bool) -> Vec<SentFrame> {
    let mut wire = vec![0xaa; 7];
    let mut frames = Vec::new();
    conn.fill_data_payload(&mut wire, budget, 7, &mut frames, congested)
        .unwrap();
    let decoded: Vec<_> = frame::Iter::new(&wire[7..]).map(Result::unwrap).collect();
    assert!(wire.len() - 7 <= budget);
    for f in &frames {
        if let SentFrame::Stream {
            id,
            offset,
            len,
            fin,
        } = *f
        {
            assert!(decoded.iter().any(|d| matches!(d, Frame::Stream {
                id: i, offset: o, data, fin: f
            } if (*i, *o, data.len(), *f) == (id, offset, len, fin))));
        }
    }
    frames
}

pub(super) fn stream(id: u64, offset: u64, len: usize, fin: bool) -> SentFrame {
    SentFrame::Stream {
        id,
        offset,
        len,
        fin,
    }
}

#[test]
fn blocked_sends_rotate_once_after_partial_and_stale_grants() {
    let mut conn = sender(0);
    let a = conn.send_oneshot(b"abc").unwrap().0;
    let b = conn.send_oneshot(b"DEF").unwrap().0;
    for _ in 0..4 {
        grant(&mut conn, 0);
        assert!(emit(&mut conn, 1200, false).is_empty());
    }
    grant(&mut conn, 1);
    assert_eq!(emit(&mut conn, 1200, false), vec![stream(a, 0, 1, false)]);
    for limit in [0, 1, 1] {
        grant(&mut conn, limit);
        assert!(emit(&mut conn, 1200, false).is_empty());
    }
    // The untouched stream gets the next grant; the partial stream rotated.
    // Each stream still gets at most one turn per packet.
    grant(&mut conn, 4);
    assert_eq!(emit(&mut conn, 1200, false), vec![stream(b, 0, 3, true)]);
    grant(&mut conn, 6);
    grant(&mut conn, 6);
    assert_eq!(emit(&mut conn, 1200, false), vec![stream(a, 1, 2, true)]);
    assert!(emit(&mut conn, 1200, false).is_empty());
    assert_eq!(conn.data_sent, 6);
}

#[test]
fn parked_loss_and_fin_use_zero_credit_without_duplicating_fresh_bytes() {
    let mut conn = sender(3);
    let a = conn.send_oneshot(b"abcdef").unwrap().0;
    let first = stream(a, 0, 3, false);
    assert_eq!(emit(&mut conn, 1200, false), vec![first]);
    assert!(emit(&mut conn, 1200, false).is_empty());
    let b = conn.send_oneshot(b"XYZ").unwrap().0;
    let empty = conn.send_oneshot(b"").unwrap().0;
    conn.on_frame_lost(Space::Data, first);
    conn.on_frame_lost(Space::Data, first);
    let sent = emit(&mut conn, 1200, false);
    assert_eq!(sent.len(), 2);
    assert!(sent.contains(&stream(empty, 0, 0, true)));
    assert!(sent.contains(&first));
    assert_eq!(conn.data_sent, 3);
    conn.on_frame_acked(first);
    conn.on_frame_lost(Space::Data, first); // An obsolete loss cannot revive it.
    assert!(emit(&mut conn, 1200, false).is_empty());
    grant(&mut conn, 9);
    let sent = emit(&mut conn, 1200, false);
    assert_eq!(sent.len(), 2);
    assert!(sent.contains(&stream(a, 3, 3, true)));
    assert!(sent.contains(&stream(b, 0, 3, true)));
    assert_eq!(conn.data_sent, 9);
    assert!(emit(&mut conn, 1200, false).is_empty());
}

#[test]
fn grant_while_loss_is_queued_does_not_duplicate_the_ready_stream() {
    let mut conn = sender(3);
    let id = conn.send_oneshot(b"abcdef").unwrap().0;
    let first = emit(&mut conn, 1200, false)[0];
    assert!(emit(&mut conn, 1200, false).is_empty());
    conn.on_frame_lost(Space::Data, first);
    grant(&mut conn, 6);
    grant(&mut conn, 5);
    assert_eq!(emit(&mut conn, 1200, false), vec![first]);
    assert_eq!(emit(&mut conn, 1200, false), vec![stream(id, 3, 3, true)]);
    assert!(emit(&mut conn, 1200, false).is_empty());
    assert_eq!(conn.data_sent, 6);
}

#[test]
fn no_packet_room_and_congestion_preserve_a_credit_wakeup() {
    let mut conn = sender(0);
    let id = conn.send_oneshot(b"abc").unwrap().0;
    assert!(emit(&mut conn, 1200, false).is_empty());
    grant(&mut conn, 3);
    assert!(emit(&mut conn, 1200, true).is_empty());
    assert!(emit(&mut conn, 15, false).is_empty());
    assert!(emit(&mut conn, 16, false).is_empty());
    assert_eq!(emit(&mut conn, 17, false), vec![stream(id, 0, 1, false)]);
    assert_eq!(emit(&mut conn, 1200, false), vec![stream(id, 1, 2, true)]);
}

#[test]
fn stop_reset_ack_and_retirement_cannot_revive_a_parked_request() {
    let mut conn = sender(0);
    for _ in 0..128 {
        let id = conn.send_oneshot(b"unwanted").unwrap().0;
        assert!(emit(&mut conn, 1200, false).is_empty());
        conn.on_stop_sending(id, 0x10c);
        conn.retire(id, 0x10c);
        let reset = SentFrame::ResetStream {
            id,
            error: 0x10c,
            final_size: 0,
        };
        assert_eq!(emit(&mut conn, 1200, false), vec![reset]);
        conn.on_frame_lost(Space::Data, reset);
        assert_eq!(emit(&mut conn, 1200, false), vec![reset]);
        conn.on_frame_acked(reset);
        assert!(conn.streams.is_empty());
        assert!(conn.connection_blocked.is_empty());
        assert_eq!(conn.unanswered, 0);
    }
    grant(&mut conn, 100);
    assert!(emit(&mut conn, 1200, false).is_empty());
    let id = conn.send_oneshot(b"new").unwrap().0;
    assert_eq!(emit(&mut conn, 1200, false), vec![stream(id, 0, 3, true)]);
}

#[test]
fn repeated_writes_and_losses_keep_blocked_membership_bounded() {
    let mut conn = sender(1);
    let id = conn.open_bi().unwrap();
    assert_eq!(conn.write(id, b"ab"), 2);
    let prefix = emit(&mut conn, 1200, false)[0];
    for _ in 0..64 {
        assert_eq!(conn.write(id, b"c"), 1);
        conn.on_max_stream_data(id, 100_000);
        conn.on_frame_lost(Space::Data, prefix);
        assert_eq!(emit(&mut conn, 1200, false), vec![prefix]);
        assert!(emit(&mut conn, 1200, false).is_empty());
        assert_eq!(
            conn.connection_blocked.iter().copied().collect::<Vec<_>>(),
            vec![id]
        );
        assert!(conn.send_queue.is_empty());
    }
    conn.finish(id);
    grant(&mut conn, 66);
    assert_eq!(emit(&mut conn, 1200, false), vec![stream(id, 1, 65, true)]);
    assert!(conn.connection_blocked.is_empty());
    assert_eq!(conn.data_sent, 66);
}

#[test]
fn mass_retirement_bounds_stale_ids_and_preserves_later_wakeups() {
    let mut conn = sender(0);
    let ids: Vec<_> = (0..512)
        .map(|_| conn.send_oneshot(b"a").unwrap().0)
        .collect();
    assert!(emit(&mut conn, 1200, false).is_empty());
    for (n, &id) in ids.iter().rev().take(511).enumerate() {
        conn.retire(id, 0x10c);
        let reset = SentFrame::ResetStream {
            id,
            error: 0x10c,
            final_size: 0,
        };
        assert_eq!(emit(&mut conn, 1200, false), vec![reset]);
        conn.on_frame_acked(reset);
        let live = 511 - n;
        assert!(conn.connection_blocked.len() < 2 * live);
    }
    grant(&mut conn, 1);
    assert_eq!(
        emit(&mut conn, 1200, false),
        vec![stream(ids[0], 0, 1, true)]
    );
    assert!(conn.connection_blocked.is_empty());
    assert_eq!(conn.connection_blocked_retired, 0);
}

#[test]
fn encrypted_pto_discovers_a_parked_loss_before_new_credit() {
    let mut conn = sender(3);
    let id = conn.send_oneshot(b"abcdef").unwrap().0;
    let now = Instant::now();
    let mut packet = Vec::new();
    assert!(conn.poll_transmit(now, &mut packet, None).unwrap() > 0);
    packet.clear();
    assert_eq!(conn.poll_transmit(now, &mut packet, None).unwrap(), 0);
    let timeout = conn.poll_timeout().unwrap();
    conn.handle_timeout(timeout);
    assert!(conn.pto_probes > 0);
    assert!(conn.poll_transmit(timeout, &mut packet, None).unwrap() > 0);
    let keys = initial_keys(&[9; 8], rustls::Side::Server).unwrap();
    let offset = 1 + conn.peer_cid.len();
    let (_, len) =
        crate::quic::packet::unprotect_header(keys.remote.header.as_ref(), &mut packet, offset)
            .unwrap();
    let pn = conn.spaces[Space::Data as usize].next_packet_number - 1;
    let (head, body) = packet.split_at_mut(offset + len);
    let payload = keys.remote.packet.decrypt_in_place(pn, head, body).unwrap();
    // Existing recovery sends PING probes. A sparse ACK of the probe
    // discovers the missing prefix through the time threshold.
    assert!(frame::Iter::new(payload).any(|f| matches!(f.unwrap(), Frame::Ping)));
    assert_eq!(conn.data_sent, 3);
    conn.on_ack(Space::Data, pn, 0, 0, &[], timeout).unwrap();
    packet.clear();
    assert!(conn.poll_transmit(timeout, &mut packet, None).unwrap() > 0);
    let (_, len) =
        crate::quic::packet::unprotect_header(keys.remote.header.as_ref(), &mut packet, offset)
            .unwrap();
    let pn = conn.spaces[Space::Data as usize].next_packet_number - 1;
    let (head, body) = packet.split_at_mut(offset + len);
    let payload = keys.remote.packet.decrypt_in_place(pn, head, body).unwrap();
    assert!(
        frame::Iter::new(payload).any(|f| matches!(f.unwrap(), Frame::Stream {
        id: i, offset: 0, data: b"abc", fin: false
    } if i == id))
    );
    assert_eq!(conn.data_sent, 3);
    conn.on_ack(Space::Data, pn, 0, 0, &[], timeout).unwrap();
    conn.on_ack(Space::Data, 0, 0, 0, &[], timeout).unwrap();
    grant(&mut conn, 6);
    assert_eq!(emit(&mut conn, 1200, false), vec![stream(id, 3, 3, true)]);
}
