//! Reading a `:status`, which HTTP/2 and HTTP/3 encode the same way
//!
//! QPACK reuses HPACK's Huffman code (RFC 9204 Section 5) and a status is
//! always three digits, so both header encodings read one identically. It sits
//! here rather than in each of them.

use anyhow::{Result, bail};

/// Decode a three-digit status value
///
/// Only the ten digit symbols can appear here, and all of them are 5 to 7 bits
/// long, so the Huffman case needs a handful of codes rather than the whole
/// 256-entry table (RFC 7541 Appendix B).
pub fn status_value(s: &[u8], huffman: bool) -> Result<u16> {
    if !huffman {
        if s.len() != 3 || !s.iter().all(|c| c.is_ascii_digit()) {
            bail!("malformed :status");
        }
        return Ok((s[0] - b'0') as u16 * 100 + (s[1] - b'0') as u16 * 10 + (s[2] - b'0') as u16);
    }
    // Three digit codes occupy 15..=18 bits. Bound the input before shifting
    // into the accumulator, including on malformed peer input.
    if !(2..=3).contains(&s.len()) {
        bail!("malformed Huffman :status length");
    }
    let mut bits: u32 = 0;
    let mut nbits: u32 = 0;
    let mut digits = [0u8; 3];
    let mut n = 0;
    for &byte in s {
        bits = (bits << 8) | byte as u32;
        nbits += 8;
        // Decode while the accumulated bits are enough to identify a symbol.
        // Stopping early is normal: the tail is the all-ones padding, which
        // matches no digit.
        while n < 3 {
            let Some((digit, used)) = huffman_digit(bits, nbits) else {
                break;
            };
            digits[n] = digit;
            n += 1;
            nbits -= used;
            bits &= (1u32 << nbits) - 1;
        }
    }
    // RFC 7541 Section 5.2: padding is at most seven bits and must be the
    // prefix of EOS (all ones). Extra symbols are not padding.
    if n != 3 || nbits > 7 || bits != (1u32 << nbits) - 1 {
        bail!("malformed :status");
    }
    Ok(
        (digits[0] - b'0') as u16 * 100
            + (digits[1] - b'0') as u16 * 10
            + (digits[2] - b'0') as u16,
    )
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

/// Decimal Content-Length, including digit-only Huffman values.
/// Adapted from hatoo/xdp-http (MIT); QPACK shares this Huffman alphabet.
pub fn decimal_value(s: &[u8], huffman: bool) -> Result<u64> {
    let mut value = 0u64;
    let mut digits = 0;
    let mut append = |digit: u8| -> Result<()> {
        value = value
            .checked_mul(10)
            .and_then(|n| n.checked_add((digit - b'0') as u64))
            .ok_or_else(|| anyhow::anyhow!("content-length overflow"))?;
        digits += 1;
        Ok(())
    };
    if huffman {
        let (mut bits, mut nbits) = (0u32, 0u32);
        for &b in s {
            if nbits > 7 {
                bail!("invalid Huffman content-length");
            }
            bits = (bits << 8) | b as u32;
            nbits += 8;
            while let Some((digit, used)) = huffman_digit(bits, nbits) {
                append(digit)?;
                nbits -= used;
                bits &= (1 << nbits) - 1;
            }
        }
        if nbits > 7 || bits != (1 << nbits) - 1 {
            bail!("invalid Huffman padding");
        }
    } else {
        for &b in s {
            if !b.is_ascii_digit() {
                bail!("invalid content-length");
            }
            append(b)?;
        }
    }
    if digits == 0 {
        bail!("empty content-length");
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_lengths_validate_digits_padding_and_overflow() {
        for (bytes, n) in [
            (b"0".as_slice(), 0),
            (b"0013", 13),
            (b"18446744073709551615", u64::MAX),
        ] {
            assert_eq!(decimal_value(bytes, false).unwrap(), n);
        }
        for bytes in [
            b"".as_slice(),
            b"-1",
            b"+1",
            b"1 2",
            b"13,13",
            b"18446744073709551616",
        ] {
            assert!(decimal_value(bytes, false).is_err(), "{bytes:?}");
        }
        // Fixed HPACK codes: 0=00000, 1=00001, 3=011001; padding is all ones.
        assert_eq!(decimal_value(b"\x07", true).unwrap(), 0);
        assert_eq!(decimal_value(b"\x0b\x3f", true).unwrap(), 13);
        for bytes in [
            b"".as_slice(),
            b"\x00",
            b"\x0b\x3e",
            b"\x0b\x3f\xff",
            b"\xff\xff\xff\xff",
            b"\x1f",
        ] {
            assert!(decimal_value(bytes, true).is_err(), "{bytes:?}");
        }
        assert!(decimal_value(&[0x08; 40], true).is_err());
    }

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
