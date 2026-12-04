//! Adapted from hatoo/xdp-http src/http2/huffman.rs at ec43cb6 (C489).
//!
//! Validate ignored HPACK and QPACK strings without materializing their decoded octets.
//!
//! Symbol identities do not matter here. RFC 7541 Appendix B assigns contiguous
//! code ranges at each length, so these ranges describe the entire code tree.
use anyhow::{Result, bail};

const CODES: [(u32, u32, u32); 21] = [
    (5, 0x0, 0x9),
    (6, 0x14, 0x2d),
    (7, 0x5c, 0x7b),
    (8, 0xf8, 0xfd),
    (10, 0x3f8, 0x3fc),
    (11, 0x7fa, 0x7fc),
    (12, 0xffa, 0xffb),
    (13, 0x1ff8, 0x1ffd),
    (14, 0x3ffc, 0x3ffd),
    (15, 0x7ffc, 0x7ffe),
    (19, 0x7fff0, 0x7fff2),
    (20, 0xfffe6, 0xfffed),
    (21, 0x1fffdc, 0x1fffe8),
    (22, 0x3fffd2, 0x3fffeb),
    (23, 0x7fffd8, 0x7ffff4),
    (24, 0xffffea, 0xfffff5),
    (25, 0x1ffffec, 0x1ffffef),
    (26, 0x3ffffe0, 0x3ffffee),
    (27, 0x7ffffde, 0x7fffff0),
    (28, 0xfffffe2, 0xffffffe),
    (30, 0x3ffffffc, 0x3fffffff),
];

const INVALID: usize = 256;
const LEAF: u16 = 257;
const MISSING: u16 = u16::MAX;
struct Tables {
    next: [[u16; 16]; 257],
    accepting: [bool; 257],
}

// Build at compile time. The 257 symbols (including EOS) have 256 internal
// nodes. Nibble transitions consume input in two lookups per byte; a decoded
// octet returns to the root, while EOS enters an absorbing invalid state.
const fn tables() -> Tables {
    let mut tree = [[MISSING; 2]; 256];
    let mut nodes = 1;
    let mut group = 0;
    while group < CODES.len() {
        let (length, first, last) = CODES[group];
        let mut code = first;
        while code <= last {
            let mut node = 0;
            let mut bit = length;
            while bit > 0 {
                bit -= 1;
                let side = ((code >> bit) & 1) as usize;
                if bit == 0 {
                    assert!(tree[node][side] == MISSING);
                    tree[node][side] = if code == 0x3fffffff {
                        INVALID as u16
                    } else {
                        LEAF
                    };
                } else {
                    if tree[node][side] == MISSING {
                        tree[node][side] = nodes as u16;
                        nodes += 1;
                    }
                    node = tree[node][side] as usize;
                }
            }
            code += 1;
        }
        group += 1;
    }
    assert!(nodes == 256);
    let mut result = Tables {
        next: [[INVALID as u16; 16]; 257],
        accepting: [false; 257],
    };
    let mut state = 0;
    while state < 256 {
        let mut nibble = 0;
        while nibble < 16 {
            let mut node = state;
            let mut bit = 4;
            while bit > 0 && node != INVALID {
                bit -= 1;
                let edge = tree[node][(nibble >> bit) & 1];
                assert!(edge != MISSING);
                node = if edge == LEAF { 0 } else { edge as usize };
            }
            result.next[state][nibble] = node as u16;
            nibble += 1;
        }
        state += 1;
    }
    // RFC 7541 section 5.2: no remainder, or up to seven all-one EOS bits.
    result.accepting[0] = true;
    let mut node = 0;
    let mut padding = 0;
    while padding < 7 {
        node = tree[node][1] as usize;
        result.accepting[node] = true;
        padding += 1;
    }
    result
}

static TABLES: Tables = tables();

pub(crate) fn validate(bytes: &[u8]) -> Result<()> {
    let mut state = 0;
    for &byte in bytes {
        state = TABLES.next[state][(byte >> 4) as usize] as usize;
        state = TABLES.next[state][(byte & 15) as usize] as usize;
        if state == INVALID {
            bail!("HPACK Huffman EOS");
        }
    }
    if !TABLES.accepting[state] {
        bail!("invalid HPACK Huffman padding");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encoded(codes: &[(u32, u32)]) -> Vec<u8> {
        let mut bits = Vec::new();
        for &(length, code) in codes {
            for bit in (0..length).rev() {
                bits.push(((code >> bit) & 1) as u8);
            }
        }
        while !bits.len().is_multiple_of(8) {
            bits.push(1);
        }
        bits.chunks(8)
            .map(|b| b.iter().fold(0, |n, &bit| (n << 1) | bit))
            .collect()
    }

    #[test]
    fn every_code_pair_and_padding_boundary() {
        let codes: Vec<_> = CODES
            .iter()
            .flat_map(|&(len, first, last)| (first..=last).map(move |code| (len, code)))
            .collect();
        assert_eq!(codes.len(), 257);
        let mut padding_seen = [false; 8];
        for &a in &codes {
            for &b in &codes {
                let wire = encoded(&[a, b]);
                let good = a.1 != 0x3fffffff && b.1 != 0x3fffffff;
                assert_eq!(validate(&wire).is_ok(), good, "{a:?} {b:?}");
                if good {
                    padding_seen[((8 - (a.0 + b.0) % 8) % 8) as usize] = true;
                    let mut overlong = wire.clone();
                    overlong.push(0xff);
                    assert!(validate(&overlong).is_err());
                }
            }
        }
        assert!(padding_seen.into_iter().all(|seen| seen));
    }

    #[test]
    fn every_short_string_matches_independent_python_hpack() {
        // Exhaustive python-hpack 4.1.0 decode_huffman results, in unsigned
        // big-endian order. FNV-1a hashes include each individual accept/reject
        // decision, not just the number of accepted encodings.
        for (len, count, digest) in [
            (0, 1, 0xaf63bc4c8601b62cu64),
            (1, 74, 0xd0b7e89adfda71d3),
            (2, 14717, 0x86d60c30ef0181f6),
        ] {
            let (mut accepted, mut hash) = (0, 14695981039346656037u64);
            for value in 0..(1u32 << (8 * len)) {
                let bytes = value.to_be_bytes();
                let ok = validate(&bytes[4 - len..]).is_ok();
                accepted += usize::from(ok);
                hash = (hash ^ u64::from(ok)).wrapping_mul(1099511628211);
            }
            assert_eq!((accepted, hash), (count, digest), "length {len}");
        }
    }

    #[test]
    fn longer_strings_match_independent_python_hpack() {
        let (mut state, mut hash, mut accepted) = (0x489u64, 14695981039346656037u64, 0);
        for i in 0..16384 {
            let mut bytes = vec![0; 3 + i % 29];
            for byte in &mut bytes {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                *byte = (state >> 56) as u8;
            }
            let ok = validate(&bytes).is_ok();
            accepted += usize::from(ok);
            hash = (hash ^ u64::from(ok)).wrapping_mul(1099511628211);
        }
        assert_eq!((accepted, hash), (5514, 0xbea04a03f8044d4b));
    }

    #[test]
    fn rejects_eos_invalid_padding_and_truncated_codes() {
        for wire in [
            &b"\xff\xff\xff\xff"[..],
            b"\x18",
            b"\x1f\xff",
            b"\xfe",
            b"\xff",
            b"\xff\xff\xff",
        ] {
            assert!(validate(wire).is_err(), "{wire:?}");
        }
        assert!(validate(b"").is_ok());
        assert!(validate(b"\x1f").is_ok()); // a
        assert!(validate(b"\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff").is_ok()); // RFC www.example.com
    }
}
