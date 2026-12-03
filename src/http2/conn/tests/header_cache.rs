use super::*;

const BLOCK: &[u8] = b"\x88\x0f\x10\x0atext/plain\x0f\x0d\x0213";

fn compare(cached: &Connection, oracle: &Connection, a: &[Event], b: &[Event]) {
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
    assert_eq!(cached.out, oracle.out);
    assert_eq!(cached.pending, oracle.pending);
    assert_eq!(cached.header_block, oracle.header_block);
    assert_eq!(cached.header_stream, oracle.header_stream);
    assert_eq!(cached.header_end_stream, oracle.header_end_stream);
    assert_eq!(cached.recv_consumed, oracle.recv_consumed);
    let streams = |c: &Connection| {
        c.open
            .iter()
            .map(|s| {
                (
                    s.id, s.sent, s.window, s.received, s.length, s.status, s.no_body,
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(streams(cached), streams(oracle));
}

fn feed(cached: &mut Connection, oracle: &mut Connection, wire: &[u8]) {
    let (mut a, mut b) = (Vec::new(), Vec::new());
    // Bytewise delivery checks every frame boundary. The oracle cannot hit:
    // its decoder is replaced before each possible complete field block.
    for part in wire.chunks(1) {
        oracle.response_decoder = hpack::ResponseDecoder::new();
        assert_eq!(
            cached.feed(part, &mut a).map_err(|e| e.to_string()),
            oracle.feed(part, &mut b).map_err(|e| e.to_string())
        );
        compare(cached, oracle, &a, &b);
    }
}

#[test]
fn cached_metadata_keeps_per_stream_body_and_method_rules() {
    for head in [false, true] {
        let (mut cached, mut oracle) = (connected(), connected());
        if head {
            cached.set_head_request();
            oracle.set_head_request();
        }
        for body in [
            b"hello world!!".as_slice(),
            b"short",
            b"",
            b"hello world!!!",
        ] {
            let id = cached.start_stream(&[0x82], b"").unwrap();
            assert_eq!(oracle.start_stream(&[0x82], b""), Some(id));
            feed(&mut cached, &mut oracle, &frame(HEADERS, 4, id, BLOCK));
            feed(&mut cached, &mut oracle, &frame(DATA, 1, id, body));
            assert!(cached.open.is_empty());
        }
    }
}

#[test]
fn cache_hits_do_not_bypass_status_trailer_or_continuation_rules() {
    let (mut cached, mut oracle) = (connected(), connected());
    // Repeat each block across streams, as final headers, trailers, incomplete
    // CONTINUATION, and headers on already finished streams.
    for block in [
        BLOCK,
        b"\x89",
        b"\x8b",
        b"\x08\x03103",
        b"",
        b"\x88\x0f\x0d\x010",
    ] {
        for _ in 0..2 {
            let id = cached.start_stream(&[0x82], b"").unwrap();
            assert_eq!(oracle.start_stream(&[0x82], b""), Some(id));
            feed(&mut cached, &mut oracle, &frame(HEADERS, 4, id, block));
            feed(&mut cached, &mut oracle, &frame(HEADERS, 5, id, block));
            // Decode even on closed streams, preserving compression errors.
            feed(&mut cached, &mut oracle, &frame(HEADERS, 5, id, block));
        }
        for split in 0..=block.len() {
            let id = cached.start_stream(&[0x82], b"").unwrap();
            assert_eq!(oracle.start_stream(&[0x82], b""), Some(id));
            feed(
                &mut cached,
                &mut oracle,
                &frame(HEADERS, 1, id, &block[..split]),
            );
            assert!(cached.open.get_mut(id as u64).is_some());
            feed(
                &mut cached,
                &mut oracle,
                &frame(CONTINUATION, 4, id, &block[split..]),
            );
            assert!(cached.open.is_empty());
        }
    }
}

#[test]
fn hit_and_changed_block_multiplexing_matches_uncached_decode() {
    let (mut cached, mut oracle) = (connected(), connected());
    for _ in 0..32 {
        assert_eq!(
            cached.start_stream(&[0x82], b""),
            oracle.start_stream(&[0x82], b"")
        );
    }
    for i in (0..32).rev() {
        let id = 2 * i + 1;
        let block = if i % 3 == 0 {
            b"\x88\x0f\x0d\x010".as_slice()
        } else {
            BLOCK
        };
        feed(&mut cached, &mut oracle, &frame(HEADERS, 4, id, block));
        let body = if i % 3 == 0 {
            b"".as_slice()
        } else {
            b"hello world!!"
        };
        feed(&mut cached, &mut oracle, &frame(DATA, 1, id, body));
    }
    assert!(cached.open.is_empty());
    // A late malformed field block must still report a connection error.
    feed(&mut cached, &mut oracle, &frame(HEADERS, 5, 1, b"\x88\xbe"));
}

#[test]
fn hit_changing_and_recovered_phases_keep_completion_validation() {
    let (mut cached, mut oracle) = (connected(), connected());
    for phase in 0..3 {
        for response in 0..64 {
            let id = cached.start_stream(&[0x82], b"").unwrap();
            assert_eq!(oracle.start_stream(&[0x82], b""), Some(id));
            let mut block = BLOCK.to_vec();
            if phase == 1 {
                block[5] = response;
            }
            let split = response as usize % (block.len() + 1);
            feed(
                &mut cached,
                &mut oracle,
                &frame(HEADERS, 0, id, &block[..split]),
            );
            feed(
                &mut cached,
                &mut oracle,
                &frame(CONTINUATION, 4, id, &block[split..]),
            );
            // The same metadata can precede a correct or truncated body in
            // any admission phase. Per-stream validation must always run.
            let body = if response % 3 == 0 {
                b"short".as_slice()
            } else {
                b"hello world!!"
            };
            feed(&mut cached, &mut oracle, &frame(DATA, 1, id, body));
            assert!(cached.open.is_empty());
        }
    }
}
