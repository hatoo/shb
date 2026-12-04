use super::*;

/// One status and one uncompressed server value, with exactly `size` HPACK bytes.
fn block(size: usize) -> Vec<u8> {
    for value_len in size.saturating_sub(12)..size {
        let mut bytes = vec![0x88, 0x0f, 39]; // :status 200; literal server (index 54)
        let mut n = value_len;
        if n < 127 {
            bytes.push(n as u8);
        } else {
            bytes.push(127);
            n -= 127;
            while n >= 128 {
                bytes.push((n as u8 & 127) | 128);
                n >>= 7;
            }
            bytes.push(n as u8);
        }
        if bytes.len() + value_len == size {
            bytes.resize(size, b'x');
            return bytes;
        }
    }
    panic!("cannot encode block of size {size}");
}

/// Leave END_HEADERS to the caller so the full retained buffer can be inspected.
fn assemble(c: &mut Connection, id: u32, block: &[u8], chunk: usize, got: &mut Vec<Event>) {
    for (i, bytes) in block.chunks(chunk).enumerate() {
        c.feed(
            &frame(
                if i == 0 { HEADERS } else { CONTINUATION },
                if i == 0 { FLAG_END_STREAM } else { 0 },
                id,
                bytes,
            ),
            got,
        )
        .unwrap();
        assert!(
            got.is_empty(),
            "a partial field block cannot finish a response"
        );
        assert!(c.header_block.capacity() <= MAX_HEADER_BLOCK);
    }
    assert_eq!(c.header_block, block);
}

fn finish(c: &mut Connection, id: u32, got: &mut Vec<Event>) {
    c.feed(&frame(CONTINUATION, FLAG_END_HEADERS, id, &[]), got)
        .unwrap();
    assert!(
        matches!(got[..], [Event::Status {stream_id, status: 200}, Event::End {stream_id: end}] if stream_id == id && end == id)
    );
    assert!(c.header_block.is_empty());
    assert_eq!(c.header_stream, 0);
    assert_eq!(c.open.len(), 0);
    got.clear();
}

#[test]
fn non_power_of_two_fragments_keep_capacity_within_the_field_block_limit() {
    for size in [MAX_HEADER_BLOCK - 1, MAX_HEADER_BLOCK] {
        let bytes = block(size);
        for chunk in [8_191, 16_000, 16_383, 16_384] {
            let mut c = connected();
            let id = c.start_stream(&[0x82], b"").unwrap();
            let mut got = Vec::new();
            assemble(&mut c, id, &bytes, chunk, &mut got);
            let storage = c.header_block.as_ptr();
            finish(&mut c, id, &mut got);
            assert_eq!(c.header_block.as_ptr(), storage);
            assert_eq!(c.header_block.capacity(), MAX_HEADER_BLOCK);
        }
    }
}

#[test]
fn capped_storage_is_reused_across_large_small_and_complete_blocks() {
    let mut c = connected();
    let mut got = Vec::new();
    let large = block(MAX_HEADER_BLOCK);
    let small = block(64);
    let mut storage = std::ptr::null::<u8>();
    for bytes in [&large, &small, &large, &small] {
        let id = c.start_stream(&[0x82], b"").unwrap();
        assemble(&mut c, id, bytes, 16_000, &mut got);
        if storage.is_null() {
            storage = c.header_block.as_ptr();
        }
        finish(&mut c, id, &mut got);
        assert_eq!(c.header_block.capacity(), MAX_HEADER_BLOCK);
        assert_eq!(c.header_block.as_ptr(), storage);

        let id = c.start_stream(&[0x82], b"").unwrap();
        c.feed(
            &frame(HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, id, &[0x88]),
            &mut got,
        )
        .unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(c.open.len(), 0);
        assert!(c.header_block.is_empty());
        assert_eq!(c.header_block.as_ptr(), storage);
        got.clear();
    }
}

#[test]
fn oversized_continuations_fail_before_allocating_or_completing() {
    for size in [MAX_HEADER_BLOCK - 1, MAX_HEADER_BLOCK] {
        let mut c = connected();
        let id = c.start_stream(&[0x82], b"").unwrap();
        let mut got = Vec::new();
        let bytes = block(size);
        assemble(&mut c, id, &bytes, 16_000, &mut got);
        let storage = c.header_block.as_ptr();
        let capacity = c.header_block.capacity();
        let error = c
            .feed(
                &frame(CONTINUATION, FLAG_END_HEADERS, id, &[0; 2]),
                &mut got,
            )
            .unwrap_err();
        assert!(error.to_string().contains("oversized HTTP/2 field block"));
        assert!(got.is_empty());
        assert_eq!(c.open.len(), 1);
        assert_eq!(c.header_block, bytes);
        assert_eq!(c.header_block.capacity(), capacity);
        assert_eq!(c.header_block.as_ptr(), storage);
    }
}

#[test]
fn malformed_tail_at_the_capacity_limit_does_not_complete_a_response() {
    let mut c = connected();
    let id = c.start_stream(&[0x82], b"").unwrap();
    let mut got = Vec::new();
    let mut bytes = block(MAX_HEADER_BLOCK - 1);
    bytes.push(0x0f); // Unterminated HPACK integer after the otherwise valid block.
    assemble(&mut c, id, &bytes, 16_000, &mut got);
    assert!(
        c.feed(&frame(CONTINUATION, FLAG_END_HEADERS, id, &[]), &mut got)
            .is_err()
    );
    assert!(got.is_empty());
    assert_eq!(c.open.len(), 1);
    assert!(c.header_block.is_empty());
    assert_eq!(c.header_stream, 0);
    assert_eq!(c.header_block.capacity(), MAX_HEADER_BLOCK);
}

#[test]
fn complete_blocks_keep_the_borrowed_path_and_small_fragments_keep_normal_growth() {
    let mut c = connected();
    let id = c.start_stream(&[0x82], b"").unwrap();
    let mut got = Vec::new();
    c.feed(
        &frame(HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, id, &[0x88]),
        &mut got,
    )
    .unwrap();
    assert_eq!(got.len(), 2);
    assert_eq!(c.header_block.capacity(), 0);
    got.clear();
    let id = c.start_stream(&[0x82], b"").unwrap();
    assemble(&mut c, id, &[0x88], 1, &mut got);
    assert_eq!(c.header_block.capacity(), 8);
    finish(&mut c, id, &mut got);
}
