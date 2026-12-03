use super::*;

const ORDINARY: &[u8] = b"\x88\x0f\x10\x0atext/plain\x0f\x0d\x0213";

fn oracle(decoder: &mut ResponseDecoder, block: &[u8]) {
    let expected = decode_response(block).map_err(|e| e.to_string());
    assert_eq!(decoder.decode(block).map_err(|e| e.to_string()), expected);
    // A second visit also checks admission of malformed or changed keys.
    assert_eq!(decoder.decode(block).map_err(|e| e.to_string()), expected);
}

fn admit(decoder: &mut ResponseDecoder, block: &[u8]) {
    for _ in 0..=CACHE_SKIP {
        oracle(decoder, block);
    }
    assert_eq!(decoder.len as usize, block.len());
    assert_eq!(&decoder.block[..block.len()], block);
    assert_eq!((decoder.misses, decoder.skip), (0, 0));
}

#[test]
fn every_byte_of_the_key_and_its_length_must_match() {
    let mut decoder = ResponseDecoder::new();
    for pos in 0..ORDINARY.len() {
        for byte in 0..=255 {
            admit(&mut decoder, ORDINARY);
            let mut changed = ORDINARY.to_vec();
            changed[pos] = byte;
            oracle(&mut decoder, &changed);
        }
    }
    for len in 0..ORDINARY.len() {
        admit(&mut decoder, ORDINARY);
        oracle(&mut decoder, &ORDINARY[..len]);
    }
    for suffix in [
        b"\x80".as_slice(),
        b"\xbe",
        b"\x0f",
        b"\x88",
        b"\x0f\x0d\x011",
    ] {
        admit(&mut decoder, ORDINARY);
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
        admit(&mut decoder, ORDINARY);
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
        if len <= 64 {
            admit(&mut decoder, &block);
        } else {
            oracle(&mut decoder, &block);
        }
        assert_eq!(decoder.len as usize, len.min(64));
    }
    admit(&mut decoder, &[]);
    assert_eq!(decoder.len, 0);
    assert_eq!(decoder.headers.status, None);
    let mut replacement = ResponseDecoder::new();
    assert_eq!(replacement.len, u8::MAX);
    oracle(&mut replacement, &[]);
    assert_eq!(replacement.len, 0);
}

#[test]
fn changing_blocks_bound_admission_and_recover_when_stable() {
    let mut decoder = ResponseDecoder::new();
    admit(&mut decoder, ORDINARY);
    let mut changed = ORDINARY.to_vec();
    let mut admissions = 0;
    for value in 0..=255 {
        // This ignored content-type byte changes on every response. No old
        // key can match accidentally at a periodic probe.
        changed[5] = value;
        let previous = decoder.block;
        assert_eq!(
            decoder.decode(&changed).unwrap(),
            decode_response(&changed).unwrap()
        );
        admissions += usize::from(decoder.block != previous);
    }
    assert!(admissions > 1 && admissions <= 18, "{admissions}");
    // Recover both the former hit key and a new stable key in bounded time.
    admit(&mut decoder, ORDINARY);
    admit(&mut decoder, &changed);
    for _ in 0..128 {
        oracle(&mut decoder, &changed);
        assert_eq!((decoder.misses, decoder.skip), (0, 0));
    }
}

#[test]
fn every_backoff_phase_recovers_and_preserves_errors() {
    for remaining in 0..=CACHE_SKIP {
        let mut decoder = ResponseDecoder::new();
        admit(&mut decoder, ORDINARY);
        decoder.misses = 2;
        decoder.skip = remaining;
        for block in [b"\x88\xbe".as_slice(), b"\x88\x0f", b"\x88\x88"] {
            oracle(&mut decoder, block);
            assert_eq!(&decoder.block[..ORDINARY.len()], ORDINARY);
        }
        admit(&mut decoder, b"\x89");
    }
}

#[test]
fn oversized_blocks_bypass_admission_but_keep_full_validation() {
    let mut decoder = ResponseDecoder::new();
    admit(&mut decoder, ORDINARY);
    let mut oversized = vec![0xb6; 65];
    oversized[0] = 0x88;
    for suffix in [b"".as_slice(), b"\x88", b"\xbe", b"\x0f", b"\x20"] {
        let mut block = oversized.clone();
        block.extend_from_slice(suffix);
        oracle(&mut decoder, &block);
        assert_eq!((decoder.misses, decoder.skip), (0, 0));
        assert_eq!(&decoder.block[..ORDINARY.len()], ORDINARY);
    }
    oracle(&mut decoder, ORDINARY);
}

#[test]
fn stateful_blocks_never_enter_cache_across_probe_intervals() {
    let mut decoder = ResponseDecoder::new();
    for block in [b"\x20\x88".as_slice(), b"\x48\x03200", b"\x88\x88"] {
        for _ in 0..128 {
            oracle(&mut decoder, block);
            assert_eq!(decoder.len, u8::MAX);
        }
    }
    admit(&mut decoder, &[]);
    assert_eq!(decoder.headers.status, None);
}
