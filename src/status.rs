//! Reading a `:status`, which HTTP/2 and HTTP/3 encode the same way
//!
//! QPACK reuses HPACK's Huffman code (RFC 9204 Section 5) and a status is
//! always three digits, so both header encodings read one identically. It sits
//! here rather than in each of them.

use anyhow::{Result, bail};

/// Decode a three-digit status value
///
/// Only the ten digit symbols can appear here, and all of them are 5 to 6 bits
/// long, so the Huffman case needs a handful of codes rather than the whole
/// 256-entry table (RFC 7541 Appendix B).
pub fn status_value(s: &[u8], huffman: bool) -> Result<u16> {
    if !huffman {
        if s.len() != 3 || !s.iter().all(|c| c.is_ascii_digit()) {
            bail!("malformed :status");
        }
        return Ok((s[0] - b'0') as u16 * 100 + (s[1] - b'0') as u16 * 10 + (s[2] - b'0') as u16);
    }
    // Decode the bounded value from a single accumulator: three digit codes
    // occupy 15..=18 bits, followed by at most seven EOS-prefix padding bits.
    let (mut bits, mut nbits) = match s {
        [a, b] => ((u32::from(*a) << 8) | u32::from(*b), 16),
        [a, b, c] => (
            (u32::from(*a) << 16) | (u32::from(*b) << 8) | u32::from(*c),
            24,
        ),
        _ => bail!("malformed Huffman :status length"),
    };
    let mut status = 0;
    for _ in 0..3 {
        let Some((digit, used)) = huffman_digit(bits, nbits) else {
            bail!("malformed :status");
        };
        status = status * 10 + u16::from(digit - b'0');
        nbits -= used;
        bits &= (1u32 << nbits) - 1;
    }
    if nbits > 7 || bits != (1u32 << nbits) - 1 {
        bail!("malformed :status");
    }
    Ok(status)
}

/// Match the next Huffman code against the ten digit symbols
///
/// Returns None when the accumulated bits do not (yet) spell a digit, which
/// means either more input is needed or the padding has been reached.
fn huffman_digit(bits: u32, nbits: u32) -> Option<(u8, u32)> {
    if nbits >= 5 {
        // '0' 00000, '1' 00001, '2' 00010
        let top5 = (bits >> (nbits - 5)) & 0x1f;
        if top5 <= 0b00010 {
            return Some((b'0' + top5 as u8, 5));
        }
    }
    if nbits >= 6 {
        // '3' through '9' are 011001 through 011111
        let top6 = (bits >> (nbits - 6)) & 0x3f;
        if (0b011001..=0b011111).contains(&top6) {
            return Some((b'3' + (top6 - 0b011001) as u8, 6));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_status_is_three_digits() {
        assert_eq!(status_value(b"200", false).unwrap(), 200);
        assert_eq!(status_value(b"503", false).unwrap(), 503);
        assert!(status_value(b"20", false).is_err(), "too short");
        assert!(status_value(b"2x0", false).is_err(), "not a digit");
    }

    #[test]
    fn huffman_padding_and_extra_symbols_are_rejected() {
        assert_eq!(status_value(&[0x10, 0x01], true).unwrap(), 200);
        for bytes in [
            &b""[..],
            &[0x10],
            &[0x10, 0x00],       // zero padding
            &[0x10, 0x01, 0xff], // more than seven padding bits
            &[0x10, 0x00, 0x0f], // a fourth digit
            &[0x10, 0x01, 0xff, 0xff, 0xff, 0xff],
        ] {
            assert!(status_value(bytes, true).is_err(), "{bytes:?}");
        }
    }

    #[test]
    fn every_three_digit_huffman_status_has_one_valid_encoding() {
        // RFC 7541 Appendix B's ten digit codewords, independently packed
        // from left to right. Only EOS-prefix padding is allowed.
        let codes: [(u32, u32); 10] = [
            (0x0, 5),
            (0x1, 5),
            (0x2, 5),
            (0x19, 6),
            (0x1a, 6),
            (0x1b, 6),
            (0x1c, 6),
            (0x1d, 6),
            (0x1e, 6),
            (0x1f, 6),
        ];
        let mut valid_two = std::collections::HashMap::new();
        let mut valid_three = std::collections::HashMap::new();
        for status in 0..1000u16 {
            let mut bits = 0u32;
            let mut len = 0;
            for digit in [status / 100, status / 10 % 10, status % 10] {
                let (code, width) = codes[usize::from(digit)];
                bits = (bits << width) | code;
                len += width;
            }
            let padding = (8 - len % 8) % 8;
            bits = (bits << padding) | ((1 << padding) - 1);
            let bytes = bits.to_be_bytes();
            let encoded = &bytes[4 - ((len + padding) / 8) as usize..];
            assert_eq!(status_value(encoded, true).unwrap(), status);
            if encoded.len() == 2 {
                assert!(valid_two.insert(bits, status).is_none());
            } else {
                assert!(valid_three.insert(bits, status).is_none());
            }
            if padding != 0 {
                let mut malformed = encoded.to_vec();
                *malformed.last_mut().unwrap() &= 0xfe;
                assert!(status_value(&malformed, true).is_err());
            }
            let mut extra = encoded.to_vec();
            extra.push(0xff);
            assert!(status_value(&extra, true).is_err());
        }
        for bits in 0..=u16::MAX {
            assert_eq!(
                status_value(&bits.to_be_bytes(), true).ok(),
                valid_two.get(&u32::from(bits)).copied(),
            );
        }
        // Exercise malformed longer prefixes without a 16-million-case
        // debug test. All valid longer encodings were already covered.
        let mut state = 0x9e3779b9u32;
        for _ in 0..65_536 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let bits = state & 0x00ff_ffff;
            assert_eq!(
                status_value(&bits.to_be_bytes()[1..], true).ok(),
                valid_three.get(&bits).copied(),
            );
        }
    }

    /// The table is two runs, and the boundary between them is where a wrong
    /// entry would hide (RFC 7541 Appendix B)
    #[test]
    fn the_digit_codes_are_five_bits_then_six() {
        for (digit, code, len) in [
            (b'0', 0b00000, 5),
            (b'1', 0b00001, 5),
            (b'2', 0b00010, 5),
            (b'3', 0b011001, 6),
            (b'9', 0b011111, 6),
        ] {
            assert_eq!(huffman_digit(code, len), Some((digit, len)), "'{digit}'");
        }
        assert_eq!(huffman_digit(0b00011, 5), None, "not a digit");
    }
}
