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
    conn.on_stream_with(a, 0, b"headers", false, &mut |_, _, _| true)
        .unwrap();
    conn.on_stream_with(a, 7, b"body", true, &mut |_, _, _| true)
        .unwrap();
    conn.on_stream_with(a, 7, b"body", true, &mut |_, _, _| panic!())
        .unwrap();
    conn.on_stream_with(b, 0, b"all", true, &mut |_, _, _| true)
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
    let pair = conn.streams.take(a).unwrap();
    assert!(pair.buffers.is_none());
    assert_eq!(conn.streams.position(a), None);
    assert_eq!(conn.streams.position(b), Some(0));
    assert_eq!(conn.streams.position(b + 4), None);
    assert_eq!(conn.streams.position(b + (1u64 << 34)), None);
    assert_eq!(conn.streams.position((1u64 << 62) - 4), None);
}

#[test]
fn whole_requests_and_a_partial_tail_spend_credit_once() {
    let request = Arc::new(SharedRequest::new(b"test".to_vec()));
    let mut conn = client().with_request(Some(request.clone()));
    conn.max_data_peer = 10;
    conn.test_send_limits(3, 4);
    assert_eq!(conn.send_batch(&request, 3), Some((0, 3)));
    let mut out = Vec::new();
    let mut frames = Vec::new();
    conn.fill_data_payload(&mut out, 1200, 0, &mut frames, false)
        .unwrap();
    assert_eq!(conn.data_sent, 10);
    assert_eq!(frames.len(), 3);
    for (n, &id) in [0, 4, 8].iter().enumerate() {
        assert_eq!(
            frames[n],
            SentFrame::Stream {
                id,
                offset: 0,
                len: if id == 8 { 2 } else { 4 },
                fin: id != 8
            }
        );
    }
    assert_eq!(conn.send_queue.ids(), [8]);
    conn.on_frame_lost(Space::Data, frames[0]);
    frames.clear();
    out.clear();
    conn.fill_data_payload(&mut out, 1200, 0, &mut frames, false)
        .unwrap();
    assert_eq!(
        frames,
        [SentFrame::Stream {
            id: 0,
            offset: 0,
            len: 4,
            fin: false
        }]
    );
    assert_eq!(conn.data_sent, 10);
    assert_eq!(conn.send_queue.ids(), [8, 0]);
}

#[test]
fn whole_requests_preserve_queue_order_across_a_gap() {
    let request = Arc::new(SharedRequest::new(b"test".to_vec()));
    let mut conn = client().with_request(Some(request.clone()));
    conn.max_data_peer = 16;
    conn.test_send_limits(4, 4);
    assert_eq!(conn.send_batch(&request, 4), Some((0, 4)));
    swap_queued(&mut conn, 1, 2);

    let mut frames = Vec::new();
    conn.fill_data_payload(&mut Vec::new(), 1200, 0, &mut frames, false)
        .unwrap();
    assert_eq!(
        frames,
        [0, 8, 4, 12].map(|id| SentFrame::Stream {
            id,
            offset: 0,
            len: 4,
            fin: true,
        })
    );
    assert!(conn.send_queue.is_empty());
    assert_eq!(conn.data_sent, 16);
}

#[test]
fn direct_fins_stop_batching_at_the_first_buffered_event() {
    let mut conn = client();
    conn.max_streams_bidi = 4;
    let [a, b, c, d] = std::array::from_fn(|_| conn.open_bi().unwrap());
    for id in [b, a, c, d] {
        conn.on_stream_with(id, 0, b"x", true, &mut |_, _, _| id != c)
            .unwrap();
    }
    let batch = conn.take_completions();
    assert_eq!(batch, [b, a]);
    assert_eq!(
        events(&mut conn),
        [
            Event::ReadableFinished(c),
            Event::Finished { id: d, reset: None }
        ]
    );
    conn.reuse_completions(batch);
    assert!(events(&mut conn).is_empty());
}

#[test]
fn polling_one_event_at_a_time_preserves_the_direct_fin_prefix() {
    let (mut conn, a, b) = fixture();
    for id in [b, a] {
        conn.on_stream_with(id, 0, b"x", true, &mut |_, _, _| true)
            .unwrap();
    }
    conn.on_stream(3, 0, b"control", false).unwrap();
    assert_eq!(
        conn.poll_event(),
        Some(Event::Finished { id: b, reset: None })
    );
    assert_eq!(
        conn.poll_event(),
        Some(Event::Finished { id: a, reset: None })
    );
    assert_eq!(conn.poll_event(), Some(Event::Opened(3)));
}

fn sent_whole_requests() -> (Connection, Vec<SentFrame>) {
    let request = Arc::new(SharedRequest::new(b"test".to_vec()));
    let mut conn = client().with_request(Some(request.clone()));
    conn.max_data_peer = 8;
    conn.test_send_limits(2, 4);
    assert_eq!(conn.send_batch(&request, 2), Some((0, 2)));
    let mut frames = Vec::new();
    conn.fill_data_payload(&mut Vec::new(), 1200, 0, &mut frames, false)
        .unwrap();
    assert_eq!(frames.len(), 2);
    (conn, frames)
}

#[test]
fn whole_request_acks_and_responses_can_arrive_in_either_order() {
    let (mut conn, frames) = sent_whole_requests();
    conn.on_frame_acked(frames[0]);
    assert!(conn.streams.get_mut(0).unwrap().whole == WholeSend::Acked);
    // Buffer both responses before retirement so both allocations are live.
    for id in [0, 4] {
        conn.on_stream(id, 0, b"ok", true).unwrap();
    }
    for id in [0, 4] {
        conn.retire_finished(id, 0x10c);
    }
    assert_eq!(conn.streams.len(), 1);
    assert_eq!(conn.pool.spares.len(), 1);
    conn.on_frame_acked(frames[0]);
    conn.on_frame_acked(frames[1]);
    assert!(conn.streams.is_empty());
    assert_eq!(conn.pool.spares.len(), 2);
}

#[test]
fn retirement_batch_retains_only_streams_waiting_for_an_ack() {
    for acked in [0, 1] {
        let (mut conn, frames) = sent_whole_requests();
        conn.on_frame_acked(frames[acked]);
        for id in [0, 4] {
            conn.on_stream_with(id, 0, b"ok", true, &mut |_, _, result| {
                *result.unwrap() = 200 + id as u16;
                true
            })
            .unwrap();
        }
        {
            let mut batch = conn.retirements();
            assert_eq!(batch.finished(4, 0x10c), 204);
            assert_eq!(batch.finished(0, 0x10c), 200);
        }
        assert_eq!(conn.streams.len(), 1);
        assert_eq!(conn.streams.base_stream(), (1 - acked) as u64);
        conn.on_frame_acked(frames[1 - acked]);
        assert!(conn.streams.is_empty());
        assert_eq!(conn.streams.slot_count(), 0);
    }
}

#[test]
fn whole_request_acks_survive_fallback_and_never_settle_a_reset() {
    let (mut conn, frames) = sent_whole_requests();
    conn.on_frame_acked(frames[0]);
    conn.on_frame_lost(Space::Data, frames[0]);
    assert!(conn.send_mut(0).unwrap().is_settled());
    assert!(!conn.send_mut(0).unwrap().has_pending());
    conn.on_stop_sending(4, 42);
    conn.retire(4, 0x10c);
    conn.on_frame_acked(frames[1]);
    assert!(conn.stream_mut(4).is_some());
    assert_eq!(conn.reset_pending, [(4, 42, 4)]);
    conn.on_frame_acked(SentFrame::ResetStream {
        id: 4,
        error: 42,
        final_size: 4,
    });
    assert!(conn.stream_mut(4).is_none());
}

#[test]
fn whole_requests_cancel_at_the_sent_offset_and_reuse_clean_buffers() {
    let request = Arc::new(SharedRequest::new(b"test".to_vec()));
    let mut conn = client().with_request(Some(request.clone()));
    conn.max_data_peer = 6;
    conn.test_send_limits(6, 4);
    assert_eq!(conn.send_batch(&request, 4), Some((0, 4)));
    let mut frames = Vec::new();
    conn.fill_data_payload(&mut Vec::new(), 1200, 0, &mut frames, false)
        .unwrap();
    assert_eq!(conn.data_sent, 6);
    conn.retire(4, 0x10c);
    conn.retire(8, 0x10c);
    assert_eq!(conn.reset_pending, [(4, 0x10c, 2), (8, 0x10c, 0)]);
    conn.on_frame_acked(frames[0]);
    conn.retire(0, 0x10c);
    assert!(conn.pool.spares.is_empty());
    let (id, len) = conn.send_oneshot(b"next").unwrap();
    assert_eq!(len, 4);
    assert_eq!(
        conn.test_buffered_request(id),
        Some((b"next".as_slice(), true))
    );
}

#[test]
fn late_whole_ack_cancels_queued_retransmission_without_spending_credit() {
    let (mut conn, frames) = sent_whole_requests();
    conn.on_frame_lost(Space::Data, frames[0]);
    assert!(conn.send_mut(0).unwrap().has_pending());
    conn.on_frame_acked(frames[0]);
    let mut retry = Vec::new();
    conn.fill_data_payload(&mut Vec::new(), 1200, 0, &mut retry, false)
        .unwrap();
    assert!(retry.is_empty());
    assert_eq!(conn.data_sent, 8);
    conn.retire(0, 0x10c);
    assert!(conn.stream_mut(0).is_none());
}

#[test]
fn direct_response_preserves_final_size_and_credit_for_late_frames() {
    let (mut conn, a, b) = fixture();
    for id in [a, b] {
        conn.on_stream_with(id, 0, b"abc", true, &mut |_, _, _| true)
            .unwrap();
        assert!(conn.streams.get_mut(id).unwrap().buffers.is_none());
    }
    assert_eq!(conn.take_completions(), [a, b]);
    conn.max_data_local = conn.data_received;
    conn.on_stream_with(a, 0, b"abc", true, &mut |_, _, _| panic!())
        .unwrap();
    conn.on_reset(b, 0, 3).unwrap();
    for err in [
        conn.on_stream(a, 3, b"d", false).unwrap_err(),
        conn.on_reset(b, 0, 2).unwrap_err(),
    ] {
        assert_eq!(err.downcast_ref::<RecvError>(), Some(&RecvError::FinalSize));
    }
    assert_eq!(conn.data_received, 6);
    assert_eq!(conn.unanswered, 0);
    assert!(events(&mut conn).is_empty());
}

#[test]
fn direct_response_checks_both_limits_before_delivery() {
    for stream_limit in [false, true] {
        let mut conn = client();
        conn.max_streams_bidi = 1;
        if stream_limit {
            conn.pool.window = 2;
        } else {
            conn.max_data_local = 2;
        }
        let id = conn.open_bi().unwrap();
        let error = conn
            .on_stream_with(id, 0, b"abc", true, &mut |_, _, _| panic!())
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<RecvError>(),
            Some(&RecvError::FlowControl)
        );
        assert_eq!(conn.data_received, 0);
        assert_eq!(conn.unanswered, 1);
        conn.on_stream_with(id, 0, b"ab", true, &mut |_, _, _| true)
            .unwrap();
        assert_eq!(conn.take_completions(), [id]);
    }
}

#[test]
fn whole_exchange_never_acquires_buffers_even_when_a_spare_is_available() {
    let (mut conn, frames) = sent_whole_requests();
    let spare = conn.pool.acquire();
    conn.pool.spares.push(spare);
    conn.on_frame_acked(frames[0]);
    for id in [0, 4] {
        conn.on_stream_with(id, 0, b"ok", true, &mut |_, _, result| {
            *result.unwrap() = 200;
            true
        })
        .unwrap();
        assert!(conn.stream_mut(id).unwrap().buffers.is_none());
        assert_eq!(conn.retire_finished(id, 0x10c), 200);
    }
    conn.on_frame_acked(frames[1]);
    assert!(conn.streams.is_empty());
    assert_eq!(conn.pool.spares.len(), 1);
    conn.max_streams_bidi = 3;
    let request = conn.request.clone().unwrap();
    let (id, _) = conn.send_oneshot(&request).unwrap();
    assert!(conn.stream_mut(id).unwrap().buffers.is_none());
    conn.on_stream(id, 2, b"ok", true).unwrap();
    assert!(conn.stream_mut(id).unwrap().buffers.is_some());
    assert!(conn.pool.spares.is_empty());
}

#[test]
fn batch_slots_keep_the_shared_request_across_the_datagram_threshold() {
    for len in [MAX_DATAGRAM, MAX_DATAGRAM + 1] {
        let request = Arc::new(SharedRequest::new(vec![42; len]));
        let mut conn = client().with_request(Some(request.clone()));
        conn.test_send_limits(3, len as u64);
        assert_eq!(conn.send_batch(&request, 3), Some((0, 3)));
        for id in [0, 4, 8] {
            assert_eq!(
                conn.stream_mut(id).unwrap().buffers.is_none(),
                len <= MAX_DATAGRAM
            );
            assert_eq!(
                conn.test_buffered_request(id),
                Some((request.as_slice(), true))
            );
        }
        assert_eq!(conn.send_queue.ids(), [0, 4, 8]);
    }
}

#[test]
fn consecutive_requests_match_individual_stream_frames_across_width_changes() {
    for first in [0x3ffc, 0x4000, 0x4000_0000 - 8] {
        for len in [1, 27, 63, 64] {
            let request = Arc::new(SharedRequest::new(vec![0xaa; len]));
            let mut conn = client().with_request(Some(request.clone()));
            conn.next_bidi = first / 4;
            conn.test_send_limits(conn.next_bidi + 4, len as u64);
            conn.max_data_peer = (4 * len) as u64;
            assert_eq!(conn.send_batch(&request, 4), Some((first, 4)));
            let mut out = vec![0x42; 3];
            let mut expected = out.clone();
            let mut frames = Vec::new();
            conn.fill_data_payload(&mut out, 1200, 3, &mut frames, false)
                .unwrap();
            for i in 0..4 {
                frame::put_stream(&mut expected, first + 4 * i, 0, true, &request);
            }
            assert_eq!(out, expected);
            assert!(conn.send_queue.is_empty());
            assert_eq!(conn.data_sent, conn.max_data_peer);

            // ACK all records, including any tail outside the four-byte ID range.
            for f in frames {
                conn.on_frame_acked(f);
            }
            for i in 0..4 {
                let pair = conn.streams.get_mut(first + 4 * i).unwrap();
                assert!(pair.send_mut(&mut conn.pool).is_settled());
            }
        }
    }
}

#[test]
fn batch_ack_recycles_only_retired_requests() {
    let first = 0x4000;
    let request = Arc::new(SharedRequest::new(b"test".to_vec()));
    let mut conn = client().with_request(Some(request.clone()));
    conn.next_bidi = first / 4;
    conn.test_send_limits(conn.next_bidi + 3, 4);
    conn.max_data_peer = 12;
    assert_eq!(conn.send_batch(&request, 3), Some((first, 3)));
    let mut frames = Vec::new();
    conn.fill_data_payload(&mut Vec::new(), 1200, 0, &mut frames, false)
        .unwrap();
    assert!(matches!(
        frames.as_slice(),
        [SentFrame::StreamBatch { count: 3, .. }]
    ));
    for id in [first, first + 8] {
        conn.on_stream(id, 0, b"ok", true).unwrap();
        conn.retire_finished(id, 0x10c);
    }
    conn.on_frame_acked(frames[0]);
    assert_eq!(conn.pool.spares.len(), 2);
    assert_eq!(conn.streams.len(), 1);
    assert!(conn.streams.get_mut(first + 4).unwrap().whole == WholeSend::Acked);
    conn.on_stream(first + 4, 0, b"ok", true).unwrap();
    conn.retire_finished(first + 4, 0x10c);
    assert!(conn.streams.is_empty());
}

#[test]
fn lost_batch_requeues_each_request_without_spending_credit_again() {
    let first = 0x4000;
    let len = 4;
    let request = Arc::new(SharedRequest::new(vec![0xaa; len]));
    let mut conn = client().with_request(Some(request.clone()));
    conn.next_bidi = first / 4;
    conn.test_send_limits(conn.next_bidi + 4, len as u64);
    conn.max_data_peer = (4 * len) as u64;
    assert_eq!(conn.send_batch(&request, 4), Some((first, 4)));
    let mut out = Vec::new();
    let mut frames = Vec::new();
    conn.fill_data_payload(&mut out, 1200, 0, &mut frames, false)
        .unwrap();
    assert_eq!(
        frames,
        [SentFrame::StreamBatch {
            first,
            count: 4,
            len
        }]
    );
    conn.on_frame_lost(Space::Data, frames[0]);
    assert_eq!(
        conn.send_queue.ids(),
        [first, first + 4, first + 8, first + 12]
    );
    // Recovery sends the lost ranges first, followed by separate FINs.
    for (offset, fin, data) in [(0, false, request.as_slice()), (len as u64, true, &[][..])] {
        out.clear();
        frames.clear();
        conn.fill_data_payload(&mut out, 1200, 0, &mut frames, false)
            .unwrap();
        let mut expected = Vec::new();
        for i in 0..4 {
            let id = first + 4 * i;
            frame::put_stream(&mut expected, id, offset, fin, data);
            assert_eq!(
                frames[i as usize],
                SentFrame::Stream {
                    id,
                    offset,
                    len: data.len(),
                    fin
                }
            );
        }
        assert_eq!(out, expected);
    }
    assert!(conn.send_queue.is_empty());
    assert_eq!(conn.data_sent, conn.max_data_peer);
}

#[test]
fn short_stream_batch_respects_packet_room_credit_and_queue_order() {
    let request = Arc::new(SharedRequest::new(b"test".to_vec()));
    for (budget, credit) in [(1200, 10), (38, 16)] {
        let mut conn = client().with_request(Some(request.clone()));
        conn.next_bidi = 4096;
        conn.test_send_limits(4100, 4);
        conn.max_data_peer = credit;
        conn.send_batch(&request, 4).unwrap();
        swap_queued(&mut conn, 2, 3);
        let mut out = Vec::new();
        let mut frames = Vec::new();
        conn.fill_data_payload(&mut out, budget, 0, &mut frames, false)
            .unwrap();
        let mut expected = Vec::new();
        for id in [16384, 16388] {
            frame::put_stream(&mut expected, id, 0, true, &request);
        }
        frame::put_stream(&mut expected, 16396, 0, false, b"te");
        assert_eq!(out, expected);
        assert_eq!(conn.data_sent, 10);
        assert_eq!(
            frames,
            [
                SentFrame::StreamBatch {
                    first: 16384,
                    count: 2,
                    len: 4
                },
                SentFrame::Stream {
                    id: 16396,
                    offset: 0,
                    len: 2,
                    fin: false
                },
            ]
        );
        // The last stream gets a turn only if the packet has room left.
        if budget == 38 {
            assert_eq!(conn.send_queue.ids(), [16392, 16396]);
        } else {
            assert_eq!(conn.send_queue.ids(), [16396, 16392]);
        }
    }
}

#[test]
fn short_batch_keeps_only_the_ready_prefix() {
    let first = 0x4000;
    let request = SharedRequest::new(b"test".to_vec());
    for stop in [0, 1, 3] {
        for hole in [false, true] {
            let mut slots = std::array::from_fn::<_, 4, _>(|_| {
                let mut pair = StreamPair::new();
                pair.whole = WholeSend::Ready;
                pair.queued = true;
                Some(pair)
            });
            if hole {
                slots[stop] = None;
            } else {
                slots[stop].as_mut().unwrap().whole = WholeSend::General;
            }
            let mut out = vec![0xaa, 0xbb];
            let mut expected = out.clone();
            let mut frames = Vec::new();
            assert_eq!(
                request.put_batch(&mut out, &mut frames, first, &mut slots),
                stop
            );
            for (i, slot) in slots.iter().enumerate() {
                if i < stop {
                    frame::put_stream(&mut expected, first + 4 * i as u64, 0, true, &request);
                    assert!(
                        slot.as_ref()
                            .is_some_and(|pair| !pair.queued && pair.whole == WholeSend::Sent)
                    );
                } else if i > stop {
                    assert!(
                        slot.as_ref()
                            .is_some_and(|pair| pair.queued && pair.whole == WholeSend::Ready)
                    );
                }
            }
            assert_eq!(out, expected);
            if stop == 0 {
                assert!(frames.is_empty());
            } else {
                assert_eq!(
                    frames,
                    [SentFrame::StreamBatch {
                        first,
                        count: stop,
                        len: request.len()
                    }]
                );
            }
        }
    }
}

#[test]
fn short_batch_matches_individual_sends_at_room_and_credit_boundaries() {
    let first = 0x4000;
    for len in [1, 27, 63] {
        let room = 2 * (len + 6) + 10;
        let credit = (2 * len) as u64;
        for budget in [room - 1, room, room + 1, MAX_DATAGRAM] {
            for window in [credit - 1, credit, credit + 1, u64::MAX] {
                let send = |batched: bool| {
                    let mut request = SharedRequest::new(vec![42; len]);
                    if !batched {
                        request.template = Box::default();
                    }
                    let request = Arc::new(request);
                    let mut conn = client().with_request(Some(request.clone()));
                    conn.next_bidi = first / 4;
                    conn.test_send_limits(conn.next_bidi + 4, len as u64);
                    conn.max_data_peer = window;
                    conn.send_batch(&request, 4).unwrap();
                    let mut out = Vec::new();
                    conn.fill_data_payload(&mut out, budget, 0, &mut Vec::new(), false)
                        .unwrap();
                    (out, conn.send_queue.ids(), conn.data_sent)
                };
                assert_eq!(send(true), send(false), "{len}/{budget}/{window}");
            }
        }
    }
}

fn swap_queued(conn: &mut Connection, a: usize, b: usize) {
    let mut ids = conn.send_queue.ids();
    ids.swap(a, b);
    conn.send_queue = SendQueue::default();
    for id in ids {
        conn.send_queue.push_batch(id, 1);
    }
}

#[test]
#[cfg(target_pointer_width = "64")]
fn direct_result_fits_in_pair() {
    assert_eq!(std::mem::size_of::<Option<StreamPair>>(), 16);
}
