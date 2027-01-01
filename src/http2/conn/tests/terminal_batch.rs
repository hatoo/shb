use super::*;

fn ends(events: &[Event]) -> Vec<(u32, u16, Instant)> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::End {
                stream_id,
                status,
                start,
            } => Some((*stream_id, *status, *start)),
            _ => None,
        })
        .collect()
}

#[test]
fn terminal_headers_keep_shared_batches_across_every_receive_split() {
    let codes = [200, 204, 304, 400, 404, 500, 206, 200];
    let indices = [0x88, 0x89, 0x8b, 0x8c, 0x8d, 0x8e, 0x8a, 0x88];
    let mut wire = Vec::new();
    for (i, status) in indices.into_iter().enumerate() {
        wire.extend(frame(
            HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            2 * i as u32 + 1,
            &[status],
        ));
    }
    for status_events in [false, true] {
        for split in 0..=wire.len() + 1 {
            let mut c = connected();
            c.set_status_events(status_events);
            c.set_head_request();
            let headers = RequestHeaders::new(vec![0x82; 20], 8);
            assert_eq!(c.start_batch(&headers, 8, 3), Some(3));
            let first = c.open.slot(0).unwrap().start;
            assert_eq!(c.start_batch(&headers, 8, 5), Some(5));
            let second = c.open.slot(3).unwrap().start;
            c.take_output();
            let mut events = Vec::new();
            if split > wire.len() {
                for piece in wire.chunks(1) {
                    c.feed(piece, &mut events).unwrap();
                    assert_eq!(c.open.batched, c.open.len());
                }
            } else {
                c.feed(&wire[..split], &mut events).unwrap();
                assert_eq!(c.open.batched, 8 - split / 10);
                assert!(c.open.ring.is_empty());
                c.feed(&wire[split..], &mut events).unwrap();
            }
            assert!(c.open.is_empty());
            assert!(c.pending.is_empty());
            assert_eq!(c.recv_consumed, 0);
            assert!(c.take_output().is_none());
            let expected: Vec<_> = codes
                .iter()
                .enumerate()
                .map(|(i, &code)| (2 * i as u32 + 1, code, if i < 3 { first } else { second }))
                .collect();
            assert_eq!(ends(&events), expected);
            assert_eq!(events.len(), 8 * (1 + usize::from(status_events)));
            if status_events {
                let (pairs, rest) = events.as_chunks::<2>();
                assert!(rest.is_empty());
                for ((&code, i), pair) in codes.iter().zip(0u32..).zip(pairs) {
                    assert!(
                        matches!(pair, [Event::Status {stream_id, status}, Event::End {stream_id: completed, status: final_status, ..}] if *stream_id==2*i+1 && *completed==*stream_id && *status==code && *final_status==code)
                    );
                }
            }
        }
    }
}

#[test]
fn terminal_headers_fall_back_for_out_of_order_duplicate_and_invalid_headers() {
    let mut wire = frame(HEADERS, 5, 1, &[0x88]);
    wire.extend(frame(HEADERS, 5, 5, &[0x89]));
    wire.extend(frame(HEADERS, 5, 5, &[0x88])); // duplicate
    wire.extend(frame(HEADERS, 5, 3, &[8, 3, b'1', b'0', b'3'])); // invalid interim END_STREAM
    wire.extend(frame(HEADERS, 4, 7, &[0x88]));
    wire.extend(frame(HEADERS, 5, 7, &[0x88])); // invalid second final
    wire.extend(frame(HEADERS, 5, 9, &[])); // invalid missing initial status
    wire.extend(frame(HEADERS, 4, 11, &[0x88]));
    wire.extend(frame(DATA, 0, 11, b"abc"));
    wire.extend(frame(HEADERS, 5, 11, &[])); // valid trailer
    for cut in 0..=wire.len() + 1 {
        let mut c = connected();
        let headers = RequestHeaders::new(vec![0x82; 20], 6);
        assert_eq!(c.start_batch(&headers, 6, 6), Some(6));
        let start = c.open.slot(0).unwrap().start;
        c.take_output();
        let mut events = Vec::new();
        if cut == wire.len() + 1 {
            for piece in wire.chunks(1) {
                c.feed(piece, &mut events).unwrap();
            }
        } else {
            c.feed(&wire[..cut], &mut events).unwrap();
            c.feed(&wire[cut..], &mut events).unwrap();
        }
        assert_eq!(
            ends(&events),
            [(1, 200, start), (5, 204, start), (11, 200, start)]
        );
        assert_eq!(
            events
                .iter()
                .filter_map(|e| match e {
                    Event::Reset { stream_id } => Some(*stream_id),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            [3, 7, 9]
        );
        assert_eq!(c.recv_consumed, 3);
        assert!(c.open.is_empty());
        let expected: Vec<_> = [3, 7, 9]
            .into_iter()
            .flat_map(|id| frame(RST_STREAM, 0, id, &[0, 0, 0, 1]))
            .collect();
        assert_eq!(c.take_output().unwrap(), expected);
    }
}

#[test]
fn terminal_headers_preserve_dynamic_table_updates_and_commit_before_decode_error() {
    for cut in 0..=36 {
        let mut c = Connection::<Box<hpack::DynamicTable>>::with_table();
        c.initiate();
        c.take_output();
        c.feed(&frame(SETTINGS, 0, 0, &[]), &mut Vec::new())
            .unwrap();
        c.take_output();
        c.next_id = MAX_STREAM_ID - 4;
        let headers = RequestHeaders::new(vec![0x82; 20], 3);
        assert_eq!(c.start_batch(&headers, 3, 3), Some(3));
        let start = c.open.slot(0).unwrap().start;
        c.take_output();
        let mut wire = frame(HEADERS, 5, MAX_STREAM_ID - 4, &[0x48, 3, b'2', b'0', b'1']); // insert :status 201
        wire.extend(frame(HEADERS, 5, MAX_STREAM_ID - 2, &[0xbe])); // dynamic index 62
        wire.extend(frame(HEADERS, 5, MAX_STREAM_ID, &[0xff])); // truncated index
        let cut = cut.min(wire.len());
        let mut events = Vec::new();
        assert!(
            c.feed(&wire[..cut], &mut events)
                .and_then(|_| c.feed(&wire[cut..], &mut events))
                .is_err()
        );
        assert_eq!(
            ends(&events),
            [
                (MAX_STREAM_ID - 4, 201, start),
                (MAX_STREAM_ID - 2, 201, start)
            ]
        );
        assert_eq!(c.open.batched, 1);
        assert_eq!(c.open.slot(0).unwrap().id, MAX_STREAM_ID);
        assert!(c.take_output().is_none());
    }
}
