use super::*;

const ORDINARY: &[u8] = b"\x88\x0f\x10\x0atext/plain\x0f\x0d\x0213";

fn oracle(decoder: &mut ResponseDecoder, block: &[u8]) {
    let expected = decode_response(block).map_err(|e| e.to_string());
    assert_eq!(decoder.decode(block).map_err(|e| e.to_string()), expected);
    // A second visit also checks admission of malformed or changed keys.
    assert_eq!(decoder.decode(block).map_err(|e| e.to_string()), expected);
}

#[test]
fn every_byte_of_the_key_and_its_length_must_match() {
    let mut decoder = ResponseDecoder::new();
    for pos in 0..ORDINARY.len() {
        for byte in 0..=255 {
            oracle(&mut decoder, ORDINARY);
            let mut changed = ORDINARY.to_vec();
            changed[pos] = byte;
            oracle(&mut decoder, &changed);
        }
    }
    for len in 0..ORDINARY.len() {
        oracle(&mut decoder, ORDINARY);
        oracle(&mut decoder, &ORDINARY[..len]);
    }
    for suffix in [
        b"\x80".as_slice(),
        b"\xbe",
        b"\x0f",
        b"\x88",
        b"\x0f\x0d\x011",
    ] {
        oracle(&mut decoder, ORDINARY);
        let mut changed = ORDINARY.to_vec();
        changed.extend_from_slice(suffix);
        oracle(&mut decoder, &changed);
    }
}

#[test]
fn only_valid_stateless_blocks_enter_the_cache() {
    for block in [
        b"\x20\x88".as_slice(),                  // Table update.
        b"\x3f\xe1\x1f\x88",                     // Nonzero table update.
        b"\x48\x03200",                          // Incremental indexing.
        b"\x88\x88",                             // Duplicate status.
        b"\x88\x0f\x0d\x02xx",                   // Invalid content length.
        b"\xbe",                                 // Dynamic reference.
        b"\x88\x0f\x0d\x1418446744073709551616", // Overflow.
        b"\x88\xff\xff\xff\xff\xff",             // Integer overflow.
        b"\x88\x0f",                             // Truncation after valid status.
    ] {
        let mut decoder = ResponseDecoder::new();
        oracle(&mut decoder, block);
        assert_eq!(decoder.len, u8::MAX, "{block:?}");
        oracle(&mut decoder, ORDINARY);
        oracle(&mut decoder, block);
        assert_eq!(decoder.len as usize, ORDINARY.len());
        assert_eq!(&decoder.block[..ORDINARY.len()], ORDINARY);
    }
    // Never-indexed literals are stateless too.
    let mut decoder = ResponseDecoder::new();
    oracle(&mut decoder, b"\x18\x03200");
    assert_eq!(decoder.len, 5);
}

#[test]
fn storage_is_bounded_and_owns_the_key() {
    assert!(std::mem::size_of::<ResponseDecoder>() <= 96);
    let mut decoder = ResponseDecoder::new();
    let mut block = ORDINARY.to_vec();
    oracle(&mut decoder, &block);
    block.fill(0);
    oracle(&mut decoder, ORDINARY);
    assert_eq!(decoder.headers.length, Some(13));
    for len in [63, 64, 65, 255, 1024] {
        // Each indexed "server: " is a complete, ignored static field.
        let mut block = vec![0xb6; len];
        block[0] = 0x88;
        oracle(&mut decoder, &block);
        assert_eq!(decoder.len as usize, len.min(64));
    }
    oracle(&mut decoder, &[]);
    assert_eq!(decoder.len, 0);
    assert_eq!(decoder.headers.status, None);
    let mut replacement = ResponseDecoder::new();
    assert_eq!(replacement.len, u8::MAX);
    oracle(&mut replacement, &[]);
    assert_eq!(replacement.len, 0);
}
