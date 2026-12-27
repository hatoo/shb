use super::*;

fn headers(status: u16, length: Option<&[u8]>) -> Vec<u8> {
    let mut block = vec![8, 3];
    block.extend_from_slice(format!("{status:03}").as_bytes());
    if let Some(length) = length {
        block.extend_from_slice(&[15, 13, length.len() as u8]);
        block.extend_from_slice(length);
    }
    block
}

fn check(wire: &[u8], head: bool, valid: bool) {
    // Test all TCP segmentation boundaries and byte-at-a-time delivery.
    for cut in 0..=wire.len() + 1 {
        let mut c = connected();
        if head {
            c.set_head_request();
        }
        assert_eq!(c.start_stream(&[0x82], b""), Some(1));
        c.take_output();
        let mut events = Vec::new();
        if cut > wire.len() {
            for part in wire.chunks(1) {
                c.feed(part, &mut events).unwrap();
            }
        } else {
            c.feed(&wire[..cut], &mut events).unwrap();
            c.feed(&wire[cut..], &mut events).unwrap();
        }
        let ended = events
            .iter()
            .filter(|e| matches!(e, Event::End { stream_id: 1, .. }))
            .count();
        let errors = events
            .iter()
            .filter(|e| matches!(e, Event::Reset { stream_id: 1 }))
            .count();
        assert_eq!(
            (ended, errors),
            (usize::from(valid), usize::from(!valid)),
            "cut={cut}, wire={wire:?}"
        );
        assert!(c.open.is_empty());
        assert!(c.pending.is_empty());
        if !valid {
            assert_eq!(
                c.take_output().unwrap(),
                frame(RST_STREAM, 0, 1, &[0, 0, 0, 1])
            );
        }
    }
}

#[test]
fn completion_uses_end_stream_instead_of_content_length() {
    for body in [
        b"".as_slice(),
        b"short",
        b"hello world!!",
        b"hello world!!!",
    ] {
        for padding in [0u8, 1, 7, 255] {
            let mut wire = frame(HEADERS, 4, 1, &headers(200, Some(b"13")));
            let mut payload = vec![padding];
            payload.extend_from_slice(body);
            payload.resize(payload.len() + padding as usize, 0);
            wire.extend(frame(DATA, FLAG_PADDED | FLAG_END_STREAM, 1, &payload));
            check(&wire, false, true);
        }
    }
    for length in [None, Some(b"0".as_slice()), Some(b"13")] {
        check(&frame(HEADERS, 5, 1, &headers(200, length)), false, true);
    }
    let mut wire = frame(HEADERS, 4, 1, &headers(200, None));
    wire.extend(frame(DATA, 1, 1, b"unknown length"));
    check(&wire, false, true);
}

#[test]
fn head_and_status_without_content_preserve_representation_lengths() {
    for (head, status, length, valid) in [
        (true, 200, Some(b"13".as_slice()), true),
        (false, 304, Some(b"13"), true),
        (false, 204, None, true),
        (false, 204, Some(b"0"), true),
    ] {
        check(&frame(HEADERS, 5, 1, &headers(status, length)), head, valid);
        let mut wire = frame(HEADERS, 4, 1, &headers(status, length));
        wire.extend(frame(DATA, 1, 1, b"x"));
        check(&wire, head, false);
    }
}

#[test]
fn interim_continuation_and_trailers_cannot_replace_final_metadata() {
    let block = headers(200, Some(b"13"));
    for split in 0..=block.len() {
        let mut wire = frame(HEADERS, 4, 1, &headers(103, None));
        wire.extend(frame(HEADERS, 0, 1, &block[..split]));
        wire.extend(frame(CONTINUATION, 4, 1, &block[split..]));
        wire.extend(frame(DATA, 0, 1, b"hello"));
        wire.extend(frame(DATA, 0, 1, b" world!!"));
        wire.extend(frame(HEADERS, 1, 1, &[]));
        wire.extend(frame(CONTINUATION, 4, 1, b"\0\x01x\x01y"));
        check(&wire, false, true);
    }
    let initial = frame(HEADERS, 4, 1, &headers(200, Some(b"0")));
    for (flags, block) in [
        (4, b"\0\x01x\x01y".as_slice()), // trailers without END_STREAM
        (5, b"\x88"),                    // second final status
        (5, b"\x0f\x0d\x010"),           // length in trailers
    ] {
        let mut wire = initial.clone();
        wire.extend(frame(HEADERS, flags, 1, block));
        check(&wire, false, block == b"\x0f\x0d\x010");
    }
    for status in [99, 101, 103, 600] {
        check(&frame(HEADERS, 5, 1, &headers(status, None)), false, false);
    }
    let mut interim = frame(HEADERS, 4, 1, &headers(103, Some(b"0")));
    interim.extend(frame(HEADERS, 5, 1, &headers(200, None)));
    check(&interim, false, true);
    check(&frame(DATA, 1, 1, &[]), false, false);
    check(&frame(HEADERS, 5, 1, &[]), false, false);
}

#[test]
fn padding_keeps_its_full_flow_control_charge_and_rejects_invalid_frames() {
    let mut c = connected();
    c.start_stream(&[0x82], b"").unwrap();
    let mut events = Vec::new();
    c.feed(
        &frame(HEADERS, 4, 1, &headers(200, Some(b"3"))),
        &mut events,
    )
    .unwrap();
    c.take_output();
    c.recv_consumed = WINDOW_REFRESH - 5;
    c.feed(&frame(DATA, 9, 1, b"\x02abc\0\0"), &mut events)
        .unwrap();
    assert_eq!(c.recv_consumed, 0);
    assert_eq!(
        c.take_output().unwrap(),
        frame(WINDOW_UPDATE, 0, 0, &(WINDOW_REFRESH + 1).to_be_bytes())
    );
    assert!(matches!(
        events.last(),
        Some(Event::End { stream_id: 1, .. })
    ));
    for wire in [
        frame(DATA, 9, 1, &[]),
        frame(DATA, 9, 1, &[1]),
        frame(DATA, 1, 0, &[]),
    ] {
        assert!(connected().feed(&wire, &mut Vec::new()).is_err());
    }
}

#[test]
fn bodyless_responses_allow_padding_but_reject_content_before_end_stream() {
    for (head, status) in [(true, 200), (false, 204), (false, 304)] {
        let mut wire = frame(HEADERS, FLAG_END_HEADERS, 1, &headers(status, None));
        wire.extend(frame(DATA, FLAG_PADDED, 1, &[1, 0]));
        let mut valid = wire.clone();
        valid.extend(frame(DATA, FLAG_END_STREAM, 1, &[]));
        check(&valid, head, true);
        wire.extend(frame(DATA, FLAG_PADDED, 1, &[1, b'x', 0]));
        check(&wire, head, false);
    }
}

#[test]
fn unterminated_header_carry_is_bounded() {
    let mut c = connected();
    c.feed(&frame(HEADERS, 0, 1, &[]), &mut Vec::new()).unwrap();
    let block = vec![0; DEFAULT_MAX_FRAME as usize];
    for _ in 0..MAX_HEADER_BLOCK / block.len() {
        c.feed(&frame(CONTINUATION, 0, 1, &block), &mut Vec::new())
            .unwrap();
    }
    assert_eq!(c.header_block.len(), MAX_HEADER_BLOCK);
    assert!(
        c.feed(&frame(CONTINUATION, 0, 1, &[0]), &mut Vec::new())
            .is_err()
    );
    assert_eq!(c.header_block.len(), MAX_HEADER_BLOCK);
}

#[test]
fn adjacent_data_matches_split_delivery_at_window_refresh() {
    for (status, duplicate) in [
        (200, false),
        (204, false),
        (304, false),
        (404, false),
        (200, true),
    ] {
        let first = frame(HEADERS, FLAG_END_HEADERS, 1, &headers(status, None));
        let last = frame(DATA, FLAG_END_STREAM, 1, b"body");
        let run = |split: bool| {
            let mut c = connected();
            c.start_stream(&[0x82], b"").unwrap();
            c.take_output();
            c.recv_consumed = WINDOW_REFRESH - 4;
            let mut events = Vec::new();
            if duplicate {
                c.feed(&first, &mut events).unwrap();
            }
            if split {
                c.feed(&first, &mut events).unwrap();
                c.feed(&last, &mut events).unwrap();
            } else {
                c.feed(&[first.as_slice(), last.as_slice()].concat(), &mut events)
                    .unwrap();
            }
            assert_eq!(c.recv_consumed, 0);
            assert!(c.open.is_empty());
            (events, c.take_output())
        };
        assert_eq!(run(false), run(true));
    }
}

#[test]
fn unpadded_data_waits_for_last_byte_without_staging_payload() {
    for cut in 1..=9 {
        let mut c = connected();
        let id = c.start_stream(&[0x82], b"").unwrap();
        c.take_output();
        let mut events = Vec::new();
        c.feed(&frame(HEADERS, FLAG_END_HEADERS, id, &[0x88]), &mut events)
            .unwrap();
        events.clear();
        let data = frame(DATA, FLAG_END_STREAM, id, &[42; 16384]);
        c.recv_consumed = WINDOW_REFRESH - 1;
        c.feed(&data[..cut], &mut events).unwrap();
        for part in data[cut..data.len() - 1].chunks(53) {
            c.feed(part, &mut events).unwrap();
        }
        assert!(events.is_empty());
        assert_eq!(c.recv_consumed, WINDOW_REFRESH - 1);
        assert!(c.take_output().is_none());
        assert!(c.pending.capacity() <= 16);
        let mut rest = vec![42];
        rest.extend(frame(PING, 0, 0, b"12345678"));
        c.feed(&rest, &mut events).unwrap();
        assert!(matches!(
            events.as_slice(),
            [Event::End { status: 200, .. }]
        ));
        let mut expected = frame(WINDOW_UPDATE, 0, 0, &(WINDOW_REFRESH + 16383).to_be_bytes());
        expected.extend(frame(PING, FLAG_ACK, 0, b"12345678"));
        assert_eq!(c.take_output().unwrap(), expected);
        assert!(c.data_tail.is_none());
    }
}

#[test]
fn split_nonfinal_data_can_be_followed_by_split_padded_data() {
    let mut c = connected();
    let id = c.start_stream(&[0x82], b"").unwrap();
    let mut events = Vec::new();
    c.feed(&frame(HEADERS, FLAG_END_HEADERS, id, &[0x88]), &mut events)
        .unwrap();
    events.clear();

    let first = frame(DATA, 0, id, b"abc");
    let last = frame(DATA, FLAG_PADDED | FLAG_END_STREAM, id, &[1, b'd', 0]);
    c.feed(&first[..10], &mut events).unwrap();
    assert_eq!(c.recv_consumed, 0);
    let mut middle = first[10..].to_vec();
    middle.extend_from_slice(&last[..10]);
    c.feed(&middle, &mut events).unwrap();
    assert_eq!(c.recv_consumed, 3);
    assert!(events.is_empty());
    c.feed(&last[10..], &mut events).unwrap();
    assert_eq!(c.recv_consumed, 6);
    assert!(matches!(
        events.as_slice(),
        [Event::End { status: 200, .. }]
    ));
}
