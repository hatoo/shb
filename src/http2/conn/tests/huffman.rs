use super::*;

fn ignored(bad: &[u8]) -> Vec<u8> {
    let mut block = vec![0x88, 0, 1, b'x', 0x80 | bad.len() as u8];
    block.extend_from_slice(bad);
    block
}

#[test]
fn cached_headers_use_exact_bytes_and_keep_stream_validation() {
    let mut c = connected();
    let mut events = Vec::new();
    let headers = b"\x88\x0f\x0d\x011";
    for (id, body) in [(1, b"x".as_slice()), (3, b""), (5, b"x")] {
        assert_eq!(c.start_stream(&[0x82], b""), Some(id));
        c.feed(&frame(HEADERS, FLAG_END_HEADERS, id, headers), &mut events)
            .unwrap();
        c.feed(&frame(DATA, FLAG_END_STREAM, id, body), &mut events)
            .unwrap();
    }
    assert!(matches!(events[1], Event::End { stream_id: 1, .. }));
    assert!(matches!(events[3], Event::End { stream_id: 3, .. }));
    assert!(matches!(events[5], Event::End { stream_id: 5, .. }));

    assert_eq!(c.start_stream(&[0x82], b""), Some(7));
    let mut changed = headers.to_vec();
    changed.extend_from_slice(&ignored(b"\xfe")[1..]);
    c.feed(&frame(HEADERS, FLAG_END_HEADERS, 7, &changed), &mut events)
        .unwrap();
    assert_eq!(events.len(), 7);
}

#[test]
fn ignored_huffman_completes_only_after_the_entire_header_block() {
    for bad in [
        b"\xff\xff\xff\xff".as_slice(),
        b"\x18",
        b"\x1f\xff",
        b"\xfe",
    ] {
        let block = ignored(bad);
        for split in 0..=block.len() {
            let mut wire = frame(HEADERS, FLAG_END_STREAM, 1, &block[..split]);
            wire.extend(frame(CONTINUATION, FLAG_END_HEADERS, 1, &block[split..]));
            for cut in 0..=wire.len() + 1 {
                let mut c = connected();
                c.start_stream(&[0x82], b"").unwrap();
                let mut events = Vec::new();
                let result = if cut > wire.len() {
                    wire.chunks(1).try_for_each(|b| c.feed(b, &mut events))
                } else {
                    c.feed(&wire[..cut], &mut events)
                        .and_then(|()| c.feed(&wire[cut..], &mut events))
                };
                result.unwrap();
                assert_eq!(
                    events
                        .iter()
                        .filter(|e| matches!(e, Event::End { .. }))
                        .count(),
                    1,
                    "split={split}, cut={cut}"
                );
            }
        }
        let mut c = connected();
        c.start_stream(&[0x82], b"").unwrap();
        let mut events = Vec::new();
        c.feed(&frame(HEADERS, 5, 1, &block), &mut events).unwrap();
        assert!(matches!(events.last(), Some(Event::End { .. })));
    }
}

#[test]
fn ignored_huffman_trailers_preserve_completion_accounting() {
    for fragmented in [false, true] {
        let mut c = connected();
        for id in [1, 3, 5] {
            assert_eq!(c.start_stream(&[0x82], b""), Some(id));
        }
        let mut wire = frame(HEADERS, 5, 1, b"\x88");
        wire.extend(frame(HEADERS, 4, 3, b"\x88\x0f\x0d\x0213"));
        wire.extend(frame(DATA, 0, 3, b"hello world!!"));
        let block = ignored(b"\xff\xff\xff\xff");
        wire.extend(frame(HEADERS, 5, 3, &block[1..]));
        wire.extend(frame(HEADERS, 5, 5, b"\x88"));
        let mut events = Vec::new();
        let result = if fragmented {
            wire.chunks(1).try_for_each(|b| c.feed(b, &mut events))
        } else {
            c.feed(&wire, &mut events)
        };
        result.unwrap();
        let ends: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                Event::End { stream_id, .. } => Some(*stream_id),
                _ => None,
            })
            .collect();
        assert_eq!(ends, [1, 3, 5]);
        assert_eq!(c.open.len(), 0);
    }
}

#[test]
fn ignored_huffman_cannot_resurrect_a_retired_stream() {
    for reset in [false, true] {
        let mut c = connected();
        c.start_stream(&[0x82], b"").unwrap();
        let mut events = Vec::new();
        if reset {
            c.feed(&frame(RST_STREAM, 0, 1, &[0, 0, 0, 8]), &mut events)
                .unwrap();
        } else {
            // Model a stream that was already retired without a peer reset.
            assert!(c.finish_stream(1));
        }
        events.clear();
        c.feed(&frame(HEADERS, 5, 1, &ignored(b"\xfe")), &mut events)
            .unwrap();
        assert!(events.is_empty());
        assert!(c.open.is_empty());
    }
}
