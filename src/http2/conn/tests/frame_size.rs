use super::*;

fn declaration(kind: u8, len: u32) -> Vec<u8> {
    let mut wire = frame(kind, 0, 1, &[]);
    wire[..3].copy_from_slice(&len.to_be_bytes()[1..]);
    wire
}

#[test]
fn oversized_declarations_fail_before_waiting_for_payload() {
    // Unknown frame types have the same receive-size limit as known ones.
    for kind in 0..=u8::MAX {
        for len in [DEFAULT_MAX_FRAME + 1, MAX_FRAME_CEILING] {
            for cut in 0..FRAME_HEADER_LEN {
                let mut c = connected();
                c.start_stream(&[0x82], b"").unwrap();
                let mut events = Vec::new();
                let wire = declaration(kind, len);
                c.feed(&wire[..cut], &mut events).unwrap();
                let error = c.feed(&wire[cut..], &mut events).unwrap_err();
                assert!(error.to_string().contains("frame size"), "{error}");
                assert!(events.is_empty());
                assert_eq!(c.open.len(), 1);
                assert!(c.pending.is_empty());
                assert_eq!(c.pending.capacity(), 0);
                assert_eq!(c.recv_consumed, 0);
            }
        }
    }
}

#[test]
fn oversized_first_settings_fail_from_the_header() {
    for cut in 0..FRAME_HEADER_LEN {
        let mut c = preface_sent();
        let mut wire = declaration(SETTINGS, DEFAULT_MAX_FRAME + 2);
        wire[5..].fill(0);
        let mut events = Vec::new();
        c.feed(&wire[..cut], &mut events).unwrap();
        let error = c.feed(&wire[cut..], &mut events).unwrap_err();
        assert!(error.to_string().contains("frame size"), "{error}");
        assert!(events.is_empty());
        assert!(c.take_output().is_none());
    }
}

#[test]
fn peer_max_frame_size_only_changes_outbound_frames() {
    let mut c = connected();
    let mut settings = SETTINGS_MAX_FRAME_SIZE.to_be_bytes().to_vec();
    settings.extend_from_slice(&MAX_FRAME_CEILING.to_be_bytes());
    c.feed(&frame(SETTINGS, 0, 0, &settings), &mut Vec::new())
        .unwrap();
    c.take_output();
    let body = vec![b'x'; DEFAULT_MAX_FRAME as usize + 1];
    c.start_stream(&[0x82], &body).unwrap();
    let outgoing = c.take_output().unwrap();
    assert_eq!(&outgoing[10..], frame(DATA, FLAG_END_STREAM, 1, &body));
    let error = c
        .feed(&declaration(DATA, body.len() as u32), &mut Vec::new())
        .unwrap_err();
    assert!(error.to_string().contains("frame size"), "{error}");
}

#[test]
fn complete_oversized_data_cannot_complete_a_response() {
    let mut c = connected();
    c.start_stream(&[0x82], b"").unwrap();
    let mut events = Vec::new();
    c.feed(&frame(HEADERS, FLAG_END_HEADERS, 1, &[0x88]), &mut events)
        .unwrap();
    events.clear();
    let wire = frame(DATA, FLAG_END_STREAM, 1, &vec![0; 16385]);
    assert!(c.feed(&wire, &mut events).is_err());
    assert!(events.is_empty());
    assert_eq!(c.open.get_mut(1).unwrap().received, 0);
    assert_eq!(c.recv_consumed, 0);
}

#[test]
fn oversized_continuation_does_not_extend_the_field_block() {
    let mut c = connected();
    c.start_stream(&[0x82], b"").unwrap();
    let mut events = Vec::new();
    c.feed(&frame(HEADERS, FLAG_END_STREAM, 1, &[0x88]), &mut events)
        .unwrap();
    let wire = declaration(CONTINUATION, DEFAULT_MAX_FRAME + 1);
    assert!(c.feed(&wire, &mut events).is_err());
    assert!(events.is_empty());
    assert_eq!(c.header_block, [0x88]);
    assert_eq!(c.header_stream, 1);
}

#[test]
fn preceding_complete_response_is_preserved_on_oversized_frame() {
    let mut c = connected();
    c.start_stream(&[0x82], b"").unwrap();
    c.start_stream(&[0x82], b"").unwrap();
    let mut wire = frame(HEADERS, FLAG_END_STREAM | FLAG_END_HEADERS, 1, &[0x88]);
    wire.extend(declaration(0xff, DEFAULT_MAX_FRAME + 1));
    let mut events = Vec::new();
    assert!(c.feed(&wire, &mut events).is_err());
    assert_eq!(events.len(), 2);
    assert!(matches!(
        events[0],
        Event::Status {
            stream_id: 1,
            status: 200
        }
    ));
    assert!(matches!(events[1], Event::End { stream_id: 1, .. }));
    assert_eq!(c.open.len(), 1);
    assert!(c.open.get_mut(3).is_some());
}

#[test]
fn exact_limit_frames_and_larger_fragmented_responses_remain_valid() {
    // A status plus one unindexed field, exactly 32768 HPACK bytes. The
    // value length is 32760 = 127 + 121 + 126*128 + 1*16384.
    let mut block = vec![0x88, 0, 1, b'x', 127, 249, 254, 1];
    block.resize(32768, b'a');
    assert_eq!(hpack::decode_response(&block).unwrap().status, Some(200));
    let mut wire = frame(0xff, 0, 0, &vec![0; 16384]);
    wire.extend(frame(HEADERS, 0, 1, &block[..16384]));
    wire.extend(frame(CONTINUATION, FLAG_END_HEADERS, 1, &block[16384..]));
    wire.extend(frame(DATA, 0, 1, &vec![b'x'; 16384]));
    wire.extend(frame(DATA, FLAG_END_STREAM, 1, &vec![b'y'; 16384]));
    for chunk in [1, 8, 9, 16384, wire.len()] {
        let mut c = connected();
        c.start_stream(&[0x82], b"").unwrap();
        let mut events = Vec::new();
        for part in wire.chunks(chunk) {
            c.feed(part, &mut events).unwrap();
        }
        assert_eq!(events.len(), 2);
        assert!(matches!(events[1], Event::End { stream_id: 1, .. }));
        assert!(c.pending.is_empty());
        assert!(c.open.is_empty());
        assert_eq!(c.recv_consumed, 32768);
    }
}
