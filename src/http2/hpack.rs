//! HPACK, cut down to what a load generator needs
//!
//! Requests are identical apart from the stream id, so the whole header block
//! is encoded once at start-up ([`encode_request`]) and then memcpy'd per
//! request. It uses only static-table indices and literals *without* indexing,
//! so it never mutates a dynamic table and the same bytes stay valid forever.
//! The peer's decoder does not know that, though: when it lowers the table
//! size it expects the encoder to say it has shrunk to fit, and
//! [`size_update_bytes`] is that one statement.
//!
//! Responses go the other way: the client advertises
//! `SETTINGS_HEADER_TABLE_SIZE = 0`, which forbids the peer's encoder from
//! indexing, so decoding needs no dynamic table either. [`decode_response`]
//! walks the whole block and reads `:status` and `content-length`; other
//! values remain encoded, but Huffman literals are still validated.

use anyhow::{Result, bail};

/// Static table entries whose name is `:status`, by index
const STATUS_BY_INDEX: [u16; 7] = [200, 204, 206, 304, 400, 404, 500];
/// First and last static index whose name is `:status`
const STATUS_INDEX_LO: u32 = 8;
const STATUS_INDEX_HI: u32 = 14;

/// Append an integer in HPACK's prefix encoding (RFC 7541 Section 5.1)
///
/// `mask` carries the representation bits above the `prefix_bits`-wide field.
fn encode_int(out: &mut Vec<u8>, prefix_bits: u8, mask: u8, value: u32) {
    let max = (1u32 << prefix_bits) - 1;
    if value < max {
        out.push(mask | value as u8);
        return;
    }
    out.push(mask | max as u8);
    let mut rest = value - max;
    while rest >= 128 {
        out.push((rest % 128 + 128) as u8);
        rest /= 128;
    }
    out.push(rest as u8);
}

/// Append a string literal, uncompressed
///
/// Huffman coding would shrink the request a little at the cost of a table
/// walk; the block is built once, but the bytes are sent per request, so this
/// trades a few bytes on the wire for no per-request work at all.
fn encode_str(out: &mut Vec<u8>, s: &[u8]) {
    encode_int(out, 7, 0x00, s.len() as u32);
    out.extend_from_slice(s);
}

/// A table update fits in six bytes, including the five-bit prefix.
pub fn size_update_bytes(size: u32) -> ([u8; 6], usize) {
    let mut bytes = [0u8; 6];
    if size < 31 {
        bytes[0] = 0x20 | size as u8;
        return (bytes, 1);
    }
    bytes[0] = 0x3f;
    let mut value = size - 31;
    let mut len = 1;
    while value >= 128 {
        bytes[len] = value as u8 | 0x80;
        value >>= 7;
        len += 1;
    }
    bytes[len] = value as u8;
    (bytes, len + 1)
}

/// A literal field whose name is in the static table, without indexing
fn literal_indexed_name(out: &mut Vec<u8>, name_index: u32, value: &[u8]) {
    encode_int(out, 4, 0x00, name_index);
    encode_str(out, value);
}

/// Static index of `:authority`
const IDX_AUTHORITY: u32 = 1;

/// Append a dynamic table size update (RFC 7541 Section 6.3)
///
/// Nothing is ever put in the table, but a peer that lowers
/// `SETTINGS_HEADER_TABLE_SIZE` below what the encoder was entitled to is
/// owed this at the start of the next header block all the same (Section
/// 4.2), and nghttp2 refuses the block if it is missing.
#[cfg(test)]
pub fn size_update(out: &mut Vec<u8>, size: u32) {
    let (bytes, len) = size_update_bytes(size);
    out.extend_from_slice(&bytes[..len]);
}

/// A literal field with both parts spelled out, without indexing
fn literal(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    out.push(0x00);
    encode_str(out, name);
    encode_str(out, value);
}

/// First static-table entry for a name (RFC 7541 Appendix A).
///
/// This lookup runs only while preparing the reusable request block. Refer to
/// the name alone: the caller's value must be preserved even when the table
/// entry has a nonempty value, such as `accept-encoding: gzip, deflate`.
fn static_name_index(name: &str) -> Option<u32> {
    Some(match name {
        ":authority" => 1,
        ":method" => 2,
        ":path" => 4,
        ":scheme" => 6,
        ":status" => 8,
        "accept-charset" => 15,
        "accept-encoding" => 16,
        "accept-language" => 17,
        "accept-ranges" => 18,
        "accept" => 19,
        "access-control-allow-origin" => 20,
        "age" => 21,
        "allow" => 22,
        "authorization" => 23,
        "cache-control" => 24,
        "content-disposition" => 25,
        "content-encoding" => 26,
        "content-language" => 27,
        "content-length" => 28,
        "content-location" => 29,
        "content-range" => 30,
        "content-type" => 31,
        "cookie" => 32,
        "date" => 33,
        "etag" => 34,
        "expect" => 35,
        "expires" => 36,
        "from" => 37,
        "host" => 38,
        "if-match" => 39,
        "if-modified-since" => 40,
        "if-none-match" => 41,
        "if-range" => 42,
        "if-unmodified-since" => 43,
        "last-modified" => 44,
        "link" => 45,
        "location" => 46,
        "max-forwards" => 47,
        "proxy-authenticate" => 48,
        "proxy-authorization" => 49,
        "range" => 50,
        "referer" => 51,
        "refresh" => 52,
        "retry-after" => 53,
        "server" => 54,
        "set-cookie" => 55,
        "strict-transport-security" => 56,
        "transfer-encoding" => 57,
        "user-agent" => 58,
        "vary" => 59,
        "via" => 60,
        "www-authenticate" => 61,
        _ => return None,
    })
}

/// Build the header block sent for every request
///
/// Pseudo-headers come first, as RFC 9113 Section 8.3 requires. Header names
/// must already be lower-cased.
///
/// Nothing here asks the peer to index: every field is either a static-table
/// reference or a literal *without* indexing, so the peer's dynamic table
/// stays empty and this one block is valid for every stream on every
/// connection. Indexing `:authority` and then referring to the entry was
/// tried, and takes a request from 28 bytes to 13, but it measured within
/// noise on loopback and OpenLiteSpeed fails to decode the reference — a bad
/// trade for a benchmarker, whose job is to work against whatever is there.
pub fn encode_request<N: AsRef<str>, V: AsRef<str>>(
    method: &str,
    scheme: &str,
    authority: &str,
    path: &str,
    headers: &[(N, V)],
    body_len: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + headers.len() * 32);

    // :method — GET and POST have a static entry of their own
    match method {
        "GET" => out.push(0x82),
        "POST" => out.push(0x83),
        _ => literal_indexed_name(&mut out, 2, method.as_bytes()),
    }
    // :scheme
    match scheme {
        "http" => out.push(0x86),
        "https" => out.push(0x87),
        _ => literal_indexed_name(&mut out, 6, scheme.as_bytes()),
    }
    // :authority
    literal_indexed_name(&mut out, IDX_AUTHORITY, authority.as_bytes());
    // :path — "/" has a static entry
    if path == "/" {
        out.push(0x84);
    } else {
        literal_indexed_name(&mut out, 4, path.as_bytes());
    }

    for (name, value) in headers {
        let (name, value) = (name.as_ref(), value.as_ref());
        if let Some(index) = static_name_index(name) {
            literal_indexed_name(&mut out, index, value.as_bytes());
        } else {
            literal(&mut out, name.as_bytes(), value.as_bytes());
        }
    }
    if body_len > 0 {
        // content-length is static index 28
        literal_indexed_name(&mut out, 28, body_len.to_string().as_bytes());
    }
    out
}

/// Read an integer in HPACK's prefix encoding, advancing `pos`
#[inline(always)]
fn decode_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<u32> {
    let max = (1u32 << prefix_bits) - 1;
    let first = *buf.get(*pos).ok_or_else(short)? as u32 & max;
    *pos += 1;
    if first < max {
        return Ok(first);
    }
    decode_int_tail(buf, pos, max)
}

/// Extended integers are separate from the common one-byte prefix.
#[cold]
#[inline(never)]
fn decode_int_tail(buf: &[u8], pos: &mut usize, mut value: u32) -> Result<u32> {
    let mut shift = 0;
    loop {
        let byte = *buf.get(*pos).ok_or_else(short)?;
        *pos += 1;
        value = value
            .checked_add(((byte & 0x7f) as u32) << shift)
            .ok_or_else(|| anyhow::anyhow!("HPACK integer overflow"))?;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
        if shift > 21 {
            bail!("HPACK integer too long");
        }
    }
}

fn short() -> anyhow::Error {
    anyhow::anyhow!("truncated HPACK block")
}

/// Skip over a string literal, returning its bytes and whether they are
/// Huffman-coded
fn read_str<'a>(buf: &'a [u8], pos: &mut usize) -> Result<(&'a [u8], bool)> {
    let huffman = *buf.get(*pos).ok_or_else(short)? & 0x80 != 0;
    let len = decode_int(buf, pos, 7)? as usize;
    let end = pos.checked_add(len).ok_or_else(short)?;
    let s = buf.get(*pos..end).ok_or_else(short)?;
    *pos = end;
    Ok((s, huffman))
}

/// Metadata needed to validate response completion. Invalid HTTP values are
/// stream errors; malformed HPACK remains a connection error. Keep walking
/// after a bad value so compression errors cannot hide behind it.
#[derive(Clone, Copy, Debug)]
pub struct ResponseHeaders {
    pub status: Option<u16>,
    pub length: Option<u64>,
    pub malformed: bool,
}

/// Decode completion metadata from the entire field block, including fields
/// after :status. No body or decoded string storage is needed.
pub fn decode_response(block: &[u8]) -> Result<ResponseHeaders> {
    let mut response = ResponseHeaders {
        status: None,
        length: None,
        malformed: false,
    };
    let mut pos = 0;
    while pos < block.len() {
        let first = block[pos];
        if first & 0x80 != 0 {
            // Fully indexed field
            let index = decode_int(block, &mut pos, 7)?;
            if (STATUS_INDEX_LO..=STATUS_INDEX_HI).contains(&index) {
                response.malformed |= response
                    .status
                    .replace(STATUS_BY_INDEX[(index - STATUS_INDEX_LO) as usize])
                    .is_some();
            }
            // The static content-length value is empty, not zero.
            response.malformed |= index == 28;
            if index == 0 {
                bail!("HPACK index 0");
            }
            if index > 61 {
                // The peer was told not to index, so it has no dynamic table
                bail!("HPACK dynamic table reference");
            }
            continue;
        }
        // Literal field: incremental (01), size update (001), never (0001) or
        // without indexing (0000)
        let name_index = if first & 0x40 != 0 {
            decode_int(block, &mut pos, 6)?
        } else if first & 0x20 != 0 {
            // Dynamic table size update, no field follows
            decode_int(block, &mut pos, 5)?;
            continue;
        } else {
            decode_int(block, &mut pos, 4)?
        };

        let (named_status, named_length) = if name_index == 0 {
            let (name, huffman) = read_str(block, &mut pos)?;
            if huffman {
                // RFC 7541 Appendix B gives one encoding of this fixed name;
                // compare it directly without decoding or allocating a string.
                let known = (
                    name == b"\xb8\x84\x8d\x36\xa3",
                    name == b"\x21\xea\x49\x6a\x4a\xd4\x16\xa9\x93\x3f",
                );
                if !known.0 && !known.1 {
                    crate::huffman::validate(name)?;
                }
                known
            } else {
                (name == b":status", name == b"content-length")
            }
        } else {
            if name_index > 61 {
                bail!("HPACK dynamic table reference");
            }
            (
                (STATUS_INDEX_LO..=STATUS_INDEX_HI).contains(&name_index),
                name_index == 28,
            )
        };
        let (value, huffman) = read_str(block, &mut pos)?;
        if named_status {
            match crate::status::status_value(value, huffman) {
                Ok(status) => response.malformed |= response.status.replace(status).is_some(),
                Err(_) => response.malformed = true,
            }
        } else if named_length {
            match crate::status::decimal_value(value, huffman) {
                Ok(length) => response.malformed |= response.length.replace(length).is_some(),
                Err(_) => response.malformed = true,
            }
        } else if huffman {
            // Ignoring a field's value must not hide a compression error.
            crate::huffman::validate(value)?;
        }
    }
    Ok(response)
}

#[cfg(test)]
fn find_status(block: &[u8]) -> Result<Option<u16>> {
    let response = decode_response(block)?;
    if response.malformed {
        bail!("malformed response fields");
    }
    Ok(response.status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignored_huffman_names_and_values_still_require_valid_codes() {
        for mode in [0x00, 0x10, 0x40] {
            for bad in [
                &b"\xff\xff\xff\xff"[..],
                b"\x18",
                b"\x1f\xff",
                b"\xfe",
                b"\xb8\x84\x8d\x36\xa3\xff",
            ] {
                // Both sides of :status, including never/incrementally indexed
                // fields and indexed names, must reject the compression error.
                for prefix in [&b""[..], &b"\x88"[..]] {
                    let mut name = prefix.to_vec();
                    name.extend_from_slice(&[mode, 0x80 | bad.len() as u8]);
                    name.extend_from_slice(bad);
                    name.extend_from_slice(b"\x02ok\x8e");
                    assert!(decode_response(&name).is_err(), "{name:?}");
                    for indexed in [false, true] {
                        let mut value = prefix.to_vec();
                        if indexed {
                            encode_int(&mut value, if mode == 0x40 { 6 } else { 4 }, mode, 54);
                        } else {
                            value.extend_from_slice(&[mode, 1, b'x']);
                        }
                        value.push(0x80 | bad.len() as u8);
                        value.extend_from_slice(bad);
                        value.push(0x8e);
                        assert!(decode_response(&value).is_err(), "{value:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn ignored_huffman_validates_the_last_byte_of_long_fields() {
        for name in [false, true] {
            // 0x1f encodes 'a' plus padding; concatenate the byte-aligned
            // five-bit code for eight 'a's instead, then end on legal padding.
            let mut encoded = [0x18, 0xc6, 0x31, 0x8c, 0x63].repeat(4096);
            encoded.push(0x1f);
            let mut block = vec![0x88, 0];
            if !name {
                encode_str(&mut block, b"x");
            }
            encode_int(&mut block, 7, 0x80, encoded.len() as u32);
            let start = block.len();
            block.append(&mut encoded);
            if name {
                encode_str(&mut block, b"ok");
            }
            assert!(!decode_response(&block).unwrap().malformed);
            let last = start + 5 * 4096;
            block[last] = 0xfe;
            assert!(decode_response(&block).is_err());
        }
    }

    #[test]
    fn ignored_errors_cannot_hide_behind_malformed_numeric_fields() {
        for prefix in [b"\x08\x032x0".as_slice(), b"\x88\x0f\x0d\x82\x0b\x3e"] {
            assert!(decode_response(prefix).unwrap().malformed);
            let mut block = prefix.to_vec();
            block.extend_from_slice(b"\x0f\x27\x81\xfe");
            assert!(decode_response(&block).is_err());
        }
    }

    #[test]
    fn content_length_names_and_values_support_plain_huffman_and_static_names() {
        for mode in [0x00, 0x10, 0x40] {
            for (name, mask) in [
                (b"content-length".as_slice(), 0),
                (b"\x21\xea\x49\x6a\x4a\xd4\x16\xa9\x93\x3f".as_slice(), 0x80),
            ] {
                for (value, value_mask) in [(b"13".as_slice(), 0), (b"\x0b\x3f".as_slice(), 0x80)] {
                    for before in [false, true] {
                        let mut block = vec![0x20];
                        if !before {
                            block.push(0x88);
                        }
                        block.extend([mode, mask | name.len() as u8]);
                        block.extend_from_slice(name);
                        block.push(value_mask | value.len() as u8);
                        block.extend_from_slice(value);
                        if before {
                            block.push(0x88);
                        }
                        let decoded = decode_response(&block).unwrap();
                        assert!(!decoded.malformed, "{block:?}");
                        assert_eq!((decoded.status, decoded.length), (Some(200), Some(13)));
                    }
                }
            }
        }
        for block in [
            b"\x88\x0f\x0d\x0213".as_slice(),
            b"\x88\x5c\x82\x0b\x3f",
            b"\x88\x1f\x0d\x0213",
        ] {
            let decoded = decode_response(block).unwrap();
            assert!(!decoded.malformed);
            assert_eq!((decoded.status, decoded.length), (Some(200), Some(13)));
        }
    }

    #[test]
    fn invalid_values_and_duplicate_fields_are_stream_errors() {
        for value in [
            b"".as_slice(),
            b"-1",
            b"1x",
            b"13,13",
            b"18446744073709551616",
        ] {
            let mut block = vec![0x88];
            literal_indexed_name(&mut block, 28, value);
            assert!(decode_response(&block).unwrap().malformed);
        }
        for block in [
            b"\x88\x88".as_slice(),
            b"\x88\x9c", // indexed empty content-length
            b"\x88\x0f\x0d\x010\x0f\x0d\x011",
            b"\x88\x0f\x0d\x010\x0f\x0d\x010",
            b"\x88\x0f\x0d\x82\x0b\x3e", // bad Huffman padding
            b"\x08\x032x0",
        ] {
            assert!(decode_response(block).unwrap().malformed, "{block:?}");
        }
    }

    #[test]
    fn compression_errors_after_status_or_bad_values_are_not_skipped() {
        for prefix in [b"\x88".as_slice(), b"\x88\x0f\x0d\x01x"] {
            for tail in [
                b"\xff".as_slice(),
                b"\xbe",
                b"\x80",
                b"\x00\x03ab",
                b"\x0f\x0d\x03x",
            ] {
                let mut block = prefix.to_vec();
                block.extend_from_slice(tail);
                assert!(decode_response(&block).is_err(), "{block:?}");
            }
        }
    }

    #[test]
    fn integers_round_trip_across_the_prefix_boundary() {
        for value in [0u32, 1, 14, 15, 16, 127, 128, 255, 1337, 100000] {
            for bits in [4u8, 5, 6, 7] {
                let mut out = Vec::new();
                encode_int(&mut out, bits, 0, value);
                let mut pos = 0;
                assert_eq!(decode_int(&out, &mut pos, bits).unwrap(), value);
                assert_eq!(pos, out.len(), "value {value} bits {bits}");
            }
        }
    }

    /// The worked examples from RFC 7541 Appendix C.1, so the integer codec is
    /// checked against the spec rather than against itself. QPACK reuses this
    /// encoding unchanged.
    #[test]
    fn integers_match_the_spec() {
        // C.1.1: 10 in a 5-bit prefix fits in the prefix
        let mut out = Vec::new();
        encode_int(&mut out, 5, 0, 10);
        assert_eq!(out, [0x0a]);
        // C.1.2: 1337 in a 5-bit prefix spills into continuation octets
        let mut out = Vec::new();
        encode_int(&mut out, 5, 0, 1337);
        assert_eq!(out, [0x1f, 0x9a, 0x0a]);
        // C.1.3: 42 in an 8-bit prefix
        let mut out = Vec::new();
        encode_int(&mut out, 8, 0, 42);
        assert_eq!(out, [0x2a]);

        for (bytes, prefix, value) in [
            (&[0x0a][..], 5u8, 10u32),
            (&[0x1f, 0x9a, 0x0a], 5, 1337),
            (&[0x2a], 8, 42),
        ] {
            let mut pos = 0;
            assert_eq!(decode_int(bytes, &mut pos, prefix).unwrap(), value);
            assert_eq!(pos, bytes.len());
        }
    }

    #[test]
    fn get_request_uses_static_entries() {
        let block = encode_request(
            "GET",
            "http",
            "127.0.0.1:80",
            "/",
            &[] as &[(String, String)],
            0,
        );
        // :method GET, :scheme http, :path / are one byte each
        assert_eq!(block[0], 0x82);
        assert_eq!(block[1], 0x86);
        assert_eq!(*block.last().unwrap(), 0x84);
    }

    /// The whole block, byte for byte. Every representation is either an index
    /// into the static table or a literal *without* indexing (the 0x01 and
    /// 0x04 prefixes), so the peer's dynamic table stays empty and this one
    /// block keeps working for the life of the connection.
    #[test]
    fn nothing_asks_the_peer_to_index() {
        let block = encode_request(
            "GET",
            "http",
            "127.0.0.1:8080",
            "/x",
            &[] as &[(String, String)],
            0,
        );
        let mut want = vec![
            0x82, // :method GET, static index 2
            0x86, // :scheme http, static index 6
            0x01, // literal without indexing, name index 1 (:authority)
            14,   // length of the authority that follows
        ];
        want.extend_from_slice(b"127.0.0.1:8080");
        // literal without indexing, name index 4 (:path), then "/x"
        want.extend_from_slice(&[0x04, 2, b'/', b'x']);
        assert_eq!(block, want);
    }

    #[test]
    fn a_body_adds_content_length() {
        let block = encode_request("POST", "https", "h", "/", &[] as &[(String, String)], 1234);
        assert!(
            block.windows(4).any(|w| w == b"1234"),
            "content-length is spelled out"
        );
    }

    #[test]
    fn indexed_names_preserve_plain_values_and_duplicate_order() {
        let headers: [(String, String); 4] = [
            ("accept-encoding".into(), "br".into()),
            ("x-custom".into(), "one".into()),
            ("accept-encoding".into(), "".into()),
            ("user-agent".into(), "é".into()),
        ];
        let block = encode_request("GET", "http", "h", "/", &headers, 0);
        // Only the name is indexed; in particular, "br" is not replaced by
        // the static entry's "gzip, deflate". Values are plain UTF-8 bytes.
        let mut want = b"\x82\x86\x01\x01h\x84\x0f\x01\x02br".to_vec();
        want.extend_from_slice(b"\x00\x08x-custom\x03one\x0f\x01\x00");
        want.extend_from_slice(b"\x0f\x2b\x02\xc3\xa9");
        assert_eq!(block, want);
    }

    #[test]
    fn indexed_name_at_prefix_boundary_does_not_change_body_length() {
        let headers: [(String, String); 1] = [("accept-charset".into(), "utf-8".into())];
        let block = encode_request("POST", "https", "h", "/", &headers, 1234);
        // Index 15 needs the zero continuation byte after the 4-bit prefix.
        assert_eq!(
            block,
            b"\x83\x87\x01\x01h\x84\x0f\x00\x05utf-8\x0f\x0d\x041234"
        );
    }

    #[test]
    fn indexed_status_is_read() {
        assert_eq!(find_status(&[0x88]).unwrap(), Some(200));
        assert_eq!(find_status(&[0x8b]).unwrap(), Some(304));
        assert_eq!(find_status(&[0x8e]).unwrap(), Some(500));
    }

    #[test]
    fn literal_status_is_read() {
        // Literal without indexing, name index 8 (:status), value "201"
        let mut block = vec![0x08];
        encode_str(&mut block, b"201");
        assert_eq!(find_status(&block).unwrap(), Some(201));
    }

    #[test]
    fn huffman_status_is_read() {
        // "201" Huffman: '2'=00010, '0'=00000, '1'=00001, padded with ones
        // 00010 00000 00001 1 -> 0001_0000 0000_0011
        let block = [0x08u8, 0x82, 0x10, 0x03];
        assert_eq!(find_status(&block).unwrap(), Some(201));
    }

    #[test]
    fn literal_status_names_support_both_string_encodings() {
        // Independently encoded/decoded by python-hpack 4.1.0; Appendix B's
        // fixed code and mandatory EOS-prefix padding give one encoding.
        for mode in [0x00, 0x10, 0x40] {
            for (name, name_mask) in [
                (&b":status"[..], 0),
                (&[0xb8, 0x84, 0x8d, 0x36, 0xa3][..], 0x80),
            ] {
                for (status, encoded) in [
                    (103, &[0x08, 0x19][..]),
                    (201, &[0x10, 0x03][..]),
                    (404, &[0x68, 0x0d, 0x7f][..]),
                    (503, &[0x6c, 0x0c, 0xff][..]),
                ] {
                    let plain = status.to_string();
                    for (value, value_mask) in [(plain.as_bytes(), 0), (encoded, 0x80)] {
                        let mut block = vec![0x20, mode, name_mask | name.len() as u8];
                        block.extend_from_slice(name);
                        block.push(value_mask | value.len() as u8);
                        block.extend_from_slice(value);
                        assert_eq!(find_status(&block).unwrap(), Some(status), "{block:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn similar_or_invalid_literal_names_are_not_a_status() {
        for name in [
            &[0x42, 0x46, 0x9b, 0x51][..],         // status
            &[0xb9, 0xb9, 0x23, 0x4d, 0xa8],       // :Status
            &[0xb8, 0x84, 0x8d, 0x36, 0xff],       // :statu
            &[0xb8, 0x84, 0x8d, 0x36, 0xa3, 0xcf], // :statusx
            b":status",                            // valid Huffman for the unrelated name otKj/.sk6
        ] {
            let mut block = vec![0, 0x80 | name.len() as u8];
            block.extend_from_slice(name);
            block.extend_from_slice(b"\x03200");
            // Valid ignored names are never promoted to :status.
            assert_eq!(find_status(&block).unwrap(), None, "{name:?}");
            block.push(0x8e);
            assert_eq!(find_status(&block).unwrap(), Some(500), "{name:?}");
        }
        // The former excess-padding lookalike must fail compression validation.
        assert!(find_status(b"\x00\x86\xb8\x84\x8d\x36\xa3\xff\x03200").is_err());
        assert_eq!(
            find_status(b"\x00\x05\xb8\x84\x8d\x36\xa3\x03200").unwrap(),
            None
        );
    }

    #[test]
    fn huffman_literal_status_keeps_truncation_and_value_errors() {
        let block = b"\x00\x85\xb8\x84\x8d\x36\xa3\x83\x6c\x0c\xff";
        for end in 1..block.len() {
            assert!(find_status(&block[..end]).is_err(), "truncated at {end}");
        }
        for bad_value in [
            &b"\x0220"[..],
            b"\x032x0",
            b"\x83\x6c\x0c\xfe",
            b"\x84\x6c\x0c\xff\xff",
        ] {
            let mut invalid = block[..7].to_vec();
            invalid.extend_from_slice(bad_value);
            assert!(find_status(&invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn every_huffman_digit_decodes() {
        for status in [200u16, 201, 204, 301, 399, 404, 456, 500, 599, 789] {
            let text = status.to_string();
            let encoded = huffman_encode_digits(&text);
            let mut block = vec![0x08u8];
            encode_int(&mut block, 7, 0x80, encoded.len() as u32);
            block.extend_from_slice(&encoded);
            assert_eq!(
                find_status(&block).unwrap(),
                Some(status),
                "status {status}"
            );
        }
    }

    /// Huffman-encode a run of digits, for the decoder tests
    fn huffman_encode_digits(s: &str) -> Vec<u8> {
        let mut bits = Vec::new();
        for c in s.bytes() {
            let (code, len): (u32, u32) = match c {
                b'0' => (0b00000, 5),
                b'1' => (0b00001, 5),
                b'2' => (0b00010, 5),
                b'3'..=b'9' => (0b011001 + (c - b'3') as u32, 6),
                _ => unreachable!(),
            };
            for i in (0..len).rev() {
                bits.push((code >> i) & 1 == 1);
            }
        }
        // Pad to a byte boundary with ones, as RFC 7541 Section 5.2 requires
        while bits.len() % 8 != 0 {
            bits.push(true);
        }
        bits.chunks(8)
            .map(|c| c.iter().fold(0u8, |acc, &b| (acc << 1) | b as u8))
            .collect()
    }

    /// Byte sequences worked out by hand from RFC 7541 Appendix B, so the
    /// decoder is checked against the spec rather than against this file's own
    /// encoder
    #[test]
    fn huffman_status_matches_the_spec() {
        for (status, huffman) in [
            (301u16, &[0x64u8, 0x01][..]),
            (200, &[0x10, 0x01]),
            (404, &[0x68, 0x0d, 0x7f]),
            (503, &[0x6c, 0x0c, 0xff]),
            (999, &[0x7d, 0xf7, 0xff]),
        ] {
            // Literal without indexing, name index 8 (:status)
            let mut block = vec![0x08u8];
            encode_int(&mut block, 7, 0x80, huffman.len() as u32);
            block.extend_from_slice(huffman);
            assert_eq!(find_status(&block).unwrap(), Some(status), "{status}");
        }
    }

    #[test]
    fn other_fields_are_stepped_over() {
        let mut block = Vec::new();
        literal(&mut block, b"server", b"nginx");
        block.push(0x88); // :status 200
        literal(&mut block, b"content-type", b"text/plain");
        assert_eq!(find_status(&block).unwrap(), Some(200));
    }

    #[test]
    fn dynamic_table_reference_is_rejected() {
        // Index 62 is the first dynamic entry, which the peer must not use
        assert!(find_status(&[0xbe]).is_err());
    }

    #[test]
    fn size_update_is_skipped() {
        assert_eq!(find_status(&[0x20, 0x88]).unwrap(), Some(200));
    }

    /// The representation from RFC 7541 Section 6.3: 001 and then the size
    /// as a 5-bit-prefix integer
    #[test]
    fn size_update_matches_the_spec() {
        for (size, want) in [
            (0u32, &[0x20u8][..]),
            (30, &[0x3e]),
            (31, &[0x3f, 0x00]),
            (2048, &[0x3f, 0xe1, 0x0f]),
            (4096, &[0x3f, 0xe1, 0x1f]),
        ] {
            let mut out = Vec::new();
            size_update(&mut out, size);
            assert_eq!(out, want, "size {size}");
        }
        // And the response decoder steps over the same bytes
        let mut block = Vec::new();
        size_update(&mut block, 2048);
        block.push(0x88);
        assert_eq!(find_status(&block).unwrap(), Some(200));
    }

    #[test]
    fn truncated_block_is_rejected() {
        let mut block = vec![0x08];
        encode_int(&mut block, 7, 0x00, 3);
        block.push(b'2'); // value cut short
        assert!(find_status(&block).is_err());
    }
}
