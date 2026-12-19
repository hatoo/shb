//! HTTP/3 framing over QUIC streams
//!
//! Open control and QPACK streams and send each request on a bidirectional
//! stream. Read GOAWAY on the peer's control stream and
//! extract `:status` from response headers. Skip unknown frames by length.

use anyhow::{Result, bail};

pub use crate::quic::varint::{get_varint, put_varint};

use super::qpack;

// Frame types (RFC 9114 Section 7.2)
const FRAME_DATA: u64 = 0x00;
const FRAME_HEADERS: u64 = 0x01;
const FRAME_SETTINGS: u64 = 0x04;
const FRAME_GOAWAY: u64 = 0x07;

// Unidirectional stream types (RFC 9114 Section 6.2)
pub const STREAM_CONTROL: u64 = 0x00;
pub const STREAM_QPACK_ENCODER: u64 = 0x02;
pub const STREAM_QPACK_DECODER: u64 = 0x03;

// Error codes (RFC 9114 Section 8.1)
/// Nothing went wrong; the connection is simply done with
pub const H3_NO_ERROR: u64 = 0x100;
pub const H3_CLOSED_CRITICAL_STREAM: u64 = 0x104;
/// The server never started on the request, so it can be sent again
/// without anything happening twice
pub const H3_REQUEST_REJECTED: u64 = 0x10b;
/// The request is cancelled: what shb resets a request stream with when
/// the server has answered before the request had all been sent
pub const H3_REQUEST_CANCELLED: u64 = 0x10c;

// Settings identifiers
const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x07;

/// The client's control stream contents: the stream type then SETTINGS
///
/// `QPACK_MAX_TABLE_CAPACITY: 0` is what forbids the peer from inserting into
/// the dynamic table, which in turn lets [`qpack::decode_status`] stay stateless
/// and never block on an unreceived insert.
pub fn control_stream_prelude() -> &'static [u8] {
    // SETTINGS payload is nine bytes; the final integer is 1 MiB.
    &[
        STREAM_CONTROL as u8,
        FRAME_SETTINGS as u8,
        9,
        SETTINGS_QPACK_MAX_TABLE_CAPACITY as u8,
        0,
        SETTINGS_QPACK_BLOCKED_STREAMS as u8,
        0,
        SETTINGS_MAX_FIELD_SECTION_SIZE as u8,
        0x80,
        0x10,
        0,
        0,
    ]
}

/// A request: one HEADERS frame, then a DATA frame when there is a body
pub fn request_bytes(field_section: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field_section.len() + body.len() + 16);
    put_varint(&mut out, FRAME_HEADERS);
    put_varint(&mut out, field_section.len() as u64);
    out.extend_from_slice(field_section);
    if !body.is_empty() {
        put_varint(&mut out, FRAME_DATA);
        put_varint(&mut out, body.len() as u64);
        out.extend_from_slice(body);
    }
    out
}

/// Accept an empty suffix or exactly one complete DATA frame.
#[inline(always)]
fn single_data_len(tail: &[u8]) -> Option<u16> {
    const DATA: u8 = FRAME_DATA as u8;
    match tail {
        [] => Some(0),
        [DATA, len @ 0..=63, body @ ..] => {
            (body.len() == usize::from(*len)).then_some(u16::from(*len))
        }
        [DATA, rest @ ..] => {
            let (len, width) = get_varint(rest)?;
            let len = u16::try_from(len).ok()?;
            (usize::from(len) == rest.len() - width).then_some(len)
        }
        _ => None,
    }
}

/// Direct responses keep only the result needed at FIN. If more frames
/// arrive, resume parsing with the status and body length already seen.
#[derive(Default)]
pub struct ResponseReader {
    streaming: Option<Box<FrameReader>>,
    decoded_status: u16,
    // Only publish the status once earlier events have been processed.
    status: u16,
    body: u16,
    no_body: bool,
    complete: bool,
}

impl ResponseReader {
    pub fn new(is_head: bool) -> Self {
        Self {
            no_body: is_head,
            ..Self::default()
        }
    }

    pub fn complete(&self) -> bool {
        self.complete
    }
    pub fn final_status(&self) -> u16 {
        self.decoded_status
    }
    pub fn status(&self) -> u16 {
        self.status
    }
    pub fn on_readable(&mut self) {
        self.status = self.decoded_status;
    }

    #[inline(always)]
    fn single_frames(data: &[u8]) -> Option<(&[u8], u16)> {
        let [kind, len @ 0..=63, rest @ ..] = data else {
            return None;
        };
        if u64::from(*kind) != FRAME_HEADERS {
            return None;
        }
        let (section, tail) = rest.split_at_checked(*len as usize)?;
        let body = single_data_len(tail)?;
        Some((section, body))
    }

    /// Only a complete, standalone response can bypass the per-stream reader.
    #[inline(always)]
    pub(super) fn single_status(data: &[u8], head: bool) -> Option<u16> {
        let (section, body) = Self::single_frames(data)?;
        if head && body != 0 {
            return None;
        }
        if qpack::is_static_ok(section) {
            return Some(200);
        }
        let status @ 200..=599 = qpack::scan_status(section).ok()?? else {
            return None;
        };
        (body == 0 || !matches!(status, 204 | 304)).then_some(status)
    }

    #[inline(always)]
    pub fn try_direct(&mut self, data: &[u8]) -> bool {
        if self.streaming.is_none()
            && self.decoded_status == 0
            && let Some((section, body)) = Self::single_frames(data)
            && let Ok(Some(status @ 200..=599)) = qpack::decode_status(section)
        {
            self.decoded_status = status;
            self.no_body |= matches!(status, 204 | 304);
            self.body = body;
            self.complete = !self.no_body || body == 0;
            return true;
        }
        self.parse(data, true).unwrap_or(false)
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<()> {
        self.parse(data, false)?;
        self.on_readable();
        Ok(())
    }

    #[inline(never)]
    fn parse(&mut self, data: &[u8], direct: bool) -> Result<bool> {
        let reader = self.streaming.get_or_insert_with(|| {
            Box::new(FrameReader {
                decoded_status: self.decoded_status,
                no_body: self.no_body,
                body: u64::from(self.body),
                ..FrameReader::default()
            })
        });
        if direct {
            if !reader.try_direct(data) {
                return Ok(false);
            }
        } else {
            reader.feed(data)?;
        }
        self.decoded_status = reader.decoded_status;
        self.complete = reader.complete();
        Ok(true)
    }
}

/// Reader for one response stream
///
/// Frames may be split across QUIC reads, so whatever is left of a partial
/// frame is carried over. Response bodies are skipped by length; only the
/// HEADERS field section is looked at.
#[derive(Default)]
struct FrameReader {
    /// A partial frame header or field section carried over
    pending: Vec<u8>,
    /// Bytes still to skip from the frame being read
    skip: u64,
    /// Status from the final response HEADERS (0 = not seen yet)
    decoded_status: u16,
    /// Sum of declared DATA lengths; `skip == 0` proves they all arrived.
    body: u64,
    no_body: bool,
    trailers: bool,
}

impl FrameReader {
    /// Called only after QUIC FIN and after consuming all readable bytes.
    /// Completion follows QUIC FIN and frame boundaries, not Content-Length.
    fn complete(&self) -> bool {
        (200..600).contains(&self.decoded_status)
            && self.skip == 0
            && self.pending.is_empty()
            && (!self.no_body || self.body == 0)
    }

    /// Parse directly from a decrypted STREAM frame. Commit only if the
    /// entire slice was consumed. Partial headers and errors go through
    /// the usual buffered path, in event order.
    fn try_direct(&mut self, data: &[u8]) -> bool {
        if self.skip >= data.len() as u64 {
            self.skip -= data.len() as u64;
            return true;
        }
        if !self.pending.is_empty() {
            return false;
        }
        let mut next = Self {
            pending: Vec::new(),
            ..*self
        };
        if !matches!(next.run(data), Ok(n) if n == data.len()) {
            return false;
        }
        *self = next;
        true
    }

    /// Consume stream data
    fn feed(&mut self, mut data: &[u8]) -> Result<()> {
        if !self.pending.is_empty() {
            let mut buf = std::mem::take(&mut self.pending);
            loop {
                let needed = match get_varint(&buf) {
                    None => 1usize << (buf[0] >> 6),
                    Some((kind, n1)) => match get_varint(&buf[n1..]) {
                        None if buf.len() == n1 => n1 + 1,
                        None => n1 + (1usize << (buf[n1] >> 6)),
                        Some((len, n2)) => {
                            // run checks the HEADERS limit before any allocation.
                            if self.run(&buf)? != 0 {
                                break;
                            }
                            debug_assert_eq!(kind, FRAME_HEADERS);
                            n1 + n2 + len as usize
                        }
                    },
                };
                let n = (needed - buf.len()).min(data.len());
                if n == 0 {
                    self.pending = buf;
                    return Ok(());
                }
                buf.extend_from_slice(&data[..n]);
                data = &data[n..];
            }
            buf.clear();
            self.pending = buf;
        }
        let used = self.run(data)?;
        self.pending.extend_from_slice(&data[used..]);
        Ok(())
    }

    fn run(&mut self, buf: &[u8]) -> Result<usize> {
        let mut pos = 0;
        loop {
            if self.skip > 0 {
                let take = self.skip.min((buf.len() - pos) as u64);
                pos += take as usize;
                self.skip -= take;
                if self.skip > 0 {
                    return Ok(pos);
                }
            }
            let Some((kind, n1)) = get_varint(&buf[pos..]) else {
                return Ok(pos);
            };
            let Some((len, n2)) = get_varint(&buf[pos + n1..]) else {
                return Ok(pos);
            };
            let header_len = n1 + n2;
            if kind == FRAME_HEADERS {
                // Match the advertised field-section limit and bound carry.
                if len > 1 << 20 {
                    bail!("oversized HTTP/3 field section");
                }
                if self.decoded_status != 0 {
                    if self.trailers {
                        bail!("multiple HTTP/3 trailer sections");
                    }
                    // Trailer metadata is unused. Consume by frame length,
                    // including across reads, without buffering the section.
                    self.trailers = true;
                    pos += header_len;
                    self.skip = len;
                    continue;
                }
                let end = pos + header_len + len as usize;
                if buf.len() < end {
                    // Wait for the whole field section: decoding it in pieces
                    // would mean keeping QPACK state across reads
                    return Ok(pos);
                }
                let section = &buf[pos + header_len..end];
                // A section with no `:status` is trailers, and a 1xx is
                // informational and precedes the real response (RFC 9110
                // Section 15.2); neither is the status this request gets
                // answered with
                let status = qpack::decode_status(section)?;
                match (self.decoded_status, status) {
                    (0, Some(code)) if (100..200).contains(&code) && code != 101 => {}
                    (0, Some(code)) if (200..600).contains(&code) => {
                        self.decoded_status = code;
                        self.no_body |= matches!(code, 204 | 304);
                    }
                    _ => bail!("invalid HTTP/3 response headers"),
                }
                pos = end;
                continue;
            }
            if kind == FRAME_DATA {
                if self.decoded_status == 0 || self.trailers {
                    bail!("DATA outside response body");
                }
                self.body = self
                    .body
                    .checked_add(len)
                    .ok_or_else(|| anyhow::anyhow!("HTTP/3 body length overflow"))?;
            } else if [2, 3, 4, 5, 6, 7, 8, 9, 13].contains(&kind) {
                bail!("unexpected HTTP/3 response frame");
            }
            // DATA and anything else the client may ignore: skip by length
            pos += header_len;
            let remaining = (buf.len() - pos) as u64;
            if len >= remaining {
                // The payload fills the rest of this read. Only carry the
                // missing byte count into the next one.
                self.skip = len - remaining;
                return Ok(buf.len());
            }
            pos += len as usize;
        }
    }
}

/// Reader for a peer-opened unidirectional stream
///
/// The only thing worth acting on is a GOAWAY on the control stream; QPACK
/// encoder and decoder streams stay empty because neither side may insert, and
/// unknown stream types must be discarded.
#[derive(Default)]
pub struct UniReader {
    /// RESET can arrive before the bytes identifying the stream type.
    pub(super) closed: bool,
    kind: Option<u64>,
    pending: Vec<u8>,
    skip: u64,
    /// The stream id a GOAWAY carried: requests on that stream and above
    /// were never processed (RFC 9114 Section 5.2)
    pub goaway: Option<u64>,
}

impl UniReader {
    pub fn critical_closed(&self) -> bool {
        self.closed
            && matches!(
                self.kind,
                Some(STREAM_CONTROL | STREAM_QPACK_ENCODER | STREAM_QPACK_DECODER)
            )
    }

    pub fn feed(&mut self, mut data: &[u8]) -> Result<()> {
        if self.kind.is_some_and(|kind| kind != STREAM_CONTROL) {
            return Ok(());
        }
        if self.kind.is_none() {
            if self.pending.is_empty() && !data.is_empty() {
                self.pending.push(data[0]);
                data = &data[1..];
            }
            let Some(&first) = self.pending.first() else {
                return Ok(());
            };
            let width = 1usize << (first >> 6);
            let n = (width - self.pending.len()).min(data.len());
            self.pending.extend_from_slice(&data[..n]);
            data = &data[n..];
            let Some((kind, _)) = get_varint(&self.pending) else {
                return Ok(());
            };
            self.kind = Some(kind);
            self.pending.clear();
            if kind != STREAM_CONTROL {
                return Ok(());
            }
        }
        self.pending.extend_from_slice(data);
        let mut pos = 0;
        loop {
            if self.skip > 0 {
                let take = self.skip.min((self.pending.len() - pos) as u64);
                pos += take as usize;
                self.skip -= take;
                if self.skip > 0 {
                    break;
                }
            }
            let Some((kind, n1)) = get_varint(&self.pending[pos..]) else {
                break;
            };
            let Some((len, n2)) = get_varint(&self.pending[pos + n1..]) else {
                break;
            };
            if kind == FRAME_GOAWAY {
                // The payload is one stream id (RFC 9114 Section 7.2.6), so
                // it is read whole rather than skipped: which requests can
                // be sent again depends on it
                if len > 8 {
                    bail!("GOAWAY longer than a stream id");
                }
                let start = pos + n1 + n2;
                let Some(payload) = self.pending.get(start..start + len as usize) else {
                    break;
                };
                let Some((id, n)) = get_varint(payload) else {
                    bail!("GOAWAY without a stream id");
                };
                if n != payload.len() {
                    bail!("GOAWAY with trailing bytes");
                }
                // A later GOAWAY may only lower the id (RFC 9114 Section 5.2)
                if self.goaway.is_some_and(|prev| id > prev) {
                    bail!("GOAWAY raised its stream id");
                }
                self.goaway = Some(id);
                pos = start + payload.len();
                continue;
            }
            pos += n1 + n2;
            self.skip = len;
        }
        self.pending.drain(..pos);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(value: u64) -> Vec<u8> {
        let mut v = Vec::new();
        put_varint(&mut v, value);
        v
    }

    fn frame(kind: u64, payload: &[u8]) -> Vec<u8> {
        let mut v = varint(kind);
        v.extend_from_slice(&varint(payload.len() as u64));
        v.extend_from_slice(payload);
        v
    }

    fn response(status: u8, length: Option<&[u8]>, body: &[u8]) -> Vec<u8> {
        let mut section = vec![0, 0, 0xc0 | status];
        if let Some(length) = length {
            section.extend_from_slice(&[0x54, length.len() as u8]);
            section.extend_from_slice(length);
        }
        let mut bytes = frame(FRAME_HEADERS, &section);
        bytes.extend(frame(FRAME_DATA, body));
        bytes
    }

    #[test]
    fn direct_and_buffered_delivery_can_alternate_at_every_split() {
        let bytes = response(25, None, b"body");
        for split in 0..=bytes.len() {
            let mut r = ResponseReader::default();
            for data in [&bytes[..split], &bytes[split..]] {
                if !r.try_direct(data) {
                    r.on_readable();
                    r.feed(data).unwrap();
                }
            }
            r.on_readable();
            assert!(r.complete(), "split {split}");
            assert_eq!(
                (
                    r.status(),
                    r.streaming.as_ref().map_or(u64::from(r.body), |p| p.body)
                ),
                (200, 4)
            );
        }
        let mut r = ResponseReader::default();
        let mut invalid = bytes;
        invalid.extend(frame(4, b""));
        assert!(!r.try_direct(&invalid));
        r.on_readable();
        assert_eq!(
            (
                r.status(),
                r.streaming.as_ref().map_or(u64::from(r.body), |p| p.body)
            ),
            (0, 0)
        );
        assert!(r.feed(&invalid).is_err());
    }

    #[test]
    fn direct_data_requires_an_exact_length_at_the_varint_boundary() {
        for len in [0, 1, 63, 64] {
            let mut data = frame(FRAME_DATA, &vec![0; len]);
            assert_eq!(single_data_len(&data), Some(len as u16));
            assert_eq!(single_data_len(&data[..data.len() - 1]), None);
            data.push(0);
            assert_eq!(single_data_len(&data), None);
        }
        // The peer can encode a short length using a wider varint.
        assert_eq!(single_data_len(&[0, 0x40, 1, 42]), Some(1));
    }

    #[test]
    fn standalone_status_requires_valid_boundaries_and_a_final_response() {
        for (section, expected) in [
            (&[0, 0, 0xd8][..], None), // 103
            (&[0, 0, 0xd9], Some(200)),
            (&[0, 0, 0xff, 1], Some(204)),
            (&[0, 0, 0xda], Some(304)),
        ] {
            let mut bytes = frame(FRAME_HEADERS, section);
            assert_eq!(ResponseReader::single_status(&bytes, true), expected);
            bytes.extend(frame(FRAME_DATA, b"x"));
            assert_eq!(ResponseReader::single_status(&bytes, true), None);
            assert_eq!(
                ResponseReader::single_status(&bytes, false),
                expected.filter(|&code| code == 200)
            );
        }
        let mut bytes = response(25, None, b"x");
        bytes.pop();
        assert_eq!(ResponseReader::single_status(&bytes, false), None);
        let large = response(25, None, &vec![0; 65536]);
        assert_eq!(ResponseReader::single_status(&large, false), None);
        let mut reader = ResponseReader::default();
        reader.feed(&large).unwrap();
        assert!(reader.complete());
        assert_eq!(reader.status(), 200);
    }

    #[test]
    fn direct_headers_and_data_match_buffered_delivery() {
        for code in [25, 26, 27, 28] {
            for head in [false, true] {
                for len in [0, 1, 63, 64, 1024] {
                    let bytes = response(code, None, &vec![0; len]);
                    let mut buffered = ResponseReader::new(head);
                    buffered.feed(&bytes).unwrap();
                    assert_eq!(
                        ResponseReader::single_status(&bytes, head),
                        buffered.complete().then_some(buffered.status())
                    );
                    let mut direct = ResponseReader::new(head);
                    assert!(direct.try_direct(&bytes));
                    assert_eq!(direct.status(), 0);
                    assert_eq!(direct.final_status(), buffered.status());
                    assert_eq!(direct.complete(), buffered.complete());
                    direct.on_readable();
                    assert_eq!(direct.status(), buffered.status());
                    assert_eq!(direct.complete(), buffered.complete());
                    assert!(direct.streaming.is_none());
                    assert_eq!(
                        u64::from(direct.body),
                        buffered.streaming.as_ref().unwrap().body
                    );
                }
            }
        }
    }

    #[test]
    fn direct_response_can_continue_with_a_split_frame_before_fin() {
        let mut reader = ResponseReader::default();
        assert!(reader.try_direct(&response(25, None, b"abc")));
        assert!(reader.streaming.is_none());
        assert!(reader.complete());
        assert_eq!(reader.status(), 0);
        let data = frame(FRAME_DATA, b"xyz");
        assert!(reader.try_direct(&data[..3]));
        assert!(!reader.complete());
        assert_eq!(reader.status(), 0);
        reader.on_readable();
        assert_eq!(reader.status(), 200);
        assert!(reader.try_direct(&data[3..]));
        assert!(reader.complete());
        assert_eq!(reader.streaming.as_ref().unwrap().body, 6);
        assert!(!reader.try_direct(&frame(4, b"")));
        assert_eq!(reader.status(), 200);
    }

    #[test]
    fn direct_head_response_still_rejects_a_later_body() {
        let mut reader = ResponseReader::new(true);
        assert!(reader.try_direct(&response(25, None, b"")));
        assert!(reader.complete());
        reader.feed(&frame(FRAME_DATA, b"x")).unwrap();
        assert_eq!(reader.status(), 200);
        assert!(!reader.complete());
    }

    fn check_splits(bytes: &[u8], head: bool, expected: bool) {
        for split in 0..=bytes.len() {
            let mut reader = ResponseReader::new(head);
            let valid = reader.feed(&bytes[..split]).is_ok()
                && reader.feed(&bytes[split..]).is_ok()
                && reader.complete();
            assert_eq!(valid, expected, "split {split}, bytes {bytes:?}");
        }
        let mut reader = ResponseReader::new(head);
        let valid = bytes.iter().all(|b| reader.feed(&[*b]).is_ok()) && reader.complete();
        assert_eq!(valid, expected, "byte-at-a-time, bytes {bytes:?}");
    }

    #[test]
    fn response_frame_headers_work_at_every_varint_width_and_split() {
        fn wide(value: u8, width: usize) -> Vec<u8> {
            let mut out = vec![0; width];
            out[width - 1] = value;
            out[0] |= match width {
                1 => 0,
                2 => 0x40,
                4 => 0x80,
                8 => 0xc0,
                _ => unreachable!(),
            };
            out
        }
        for type_width in [1, 2, 4, 8] {
            for length_width in [1, 2, 4, 8] {
                let mut wire = Vec::new();
                for (kind, payload) in [(1, b"\0\0\xd9\x54\x013".as_slice()), (0, b"abc")] {
                    wire.extend(wide(kind, type_width));
                    wire.extend(wide(payload.len() as u8, length_width));
                    wire.extend_from_slice(payload);
                }
                check_splits(&wire, false, true);
                let header_end = type_width + length_width + 6;
                for end in 0..wire.len() {
                    // A clean FIN between frames is accepted even if the
                    // Content-Length promised a body the server did not send.
                    check_splits(&wire[..end], false, end == header_end);
                }
                // A forbidden frame still fails on both the short and wide paths.
                wire.extend(wide(4, type_width));
                wire.extend(wide(0, length_width));
                check_splits(&wire, false, false);
            }
        }
    }

    #[test]
    fn status_and_trailer_metadata_skip_unused_huffman() {
        let bad = b"\x56\x84\xff\xff\xff\xff"; // server: EOS
        for prefix in [b"\0\0\xd9".as_slice(), b"\0\0\xd8", b"\0\0"] {
            let mut section = prefix.to_vec();
            section.extend_from_slice(bad);
            let mut wire = if prefix.len() == 2 {
                frame(FRAME_HEADERS, b"\0\0\xd9")
            } else {
                Vec::new()
            };
            wire.extend(frame(FRAME_HEADERS, &section));
            for split in 0..=wire.len() {
                let mut reader = ResponseReader::default();
                let result = reader
                    .feed(&wire[..split])
                    .and_then(|()| reader.feed(&wire[split..]));
                assert!(result.is_ok(), "{prefix:?} split {split}");
            }
        }
    }

    #[test]
    fn completion_requires_full_frames_but_does_not_check_content_length() {
        let bytes = response(25, Some(b"13"), b"hello world!!");
        check_splits(&bytes, false, true);
        // FIN inside a frame still fails; a complete HEADERS frame alone
        // is accepted without consulting Content-Length.
        let header_end = 2 + 7;
        for end in 0..bytes.len() {
            check_splits(&bytes[..end], false, end == header_end);
        }
        for length in [b"0".as_slice(), b"5", b"14", b"18446744073709551615"] {
            check_splits(&response(25, Some(length), b"hello world!!"), false, true);
        }
        check_splits(&response(25, None, b"unknown length"), false, true);
        check_splits(&response(25, Some(b"0"), b""), false, true);
    }

    #[test]
    fn unknown_frame_after_complete_body_must_also_finish() {
        let mut bytes = response(25, Some(b"13"), b"hello world!!");
        let boundary = bytes.len();
        // Two-byte type and length varints, including partial varints at FIN.
        bytes.extend(frame(0x1f * 3 + 0x21, &[b'x'; 70]));
        check_splits(&bytes, false, true);
        for end in boundary + 1..bytes.len() {
            check_splits(&bytes[..end], false, false);
        }
        assert!(!ResponseReader::default().complete());
    }

    #[test]
    fn no_body_responses_use_method_and_status_semantics() {
        check_splits(&response(25, Some(b"13"), b""), true, true);
        check_splits(&response(25, None, b""), true, true);
        check_splits(&response(25, Some(b"1"), b"x"), true, false);
        // Static index 26 is 304; index 64 is 204 (extended QPACK integer).
        check_splits(&response(26, Some(b"13"), b""), false, true);
        check_splits(&response(26, Some(b"13"), b"x"), false, false);
        let headers = frame(FRAME_HEADERS, &[0, 0, 0xff, 1]);
        check_splits(&headers, false, true);
        let mut with_data = headers;
        with_data.extend(frame(FRAME_DATA, b"x"));
        check_splits(&with_data, false, false);
        check_splits(&frame(FRAME_HEADERS, b"\0\0\xff\x01\x54\x010"), false, true);
    }

    #[test]
    fn informational_headers_and_trailers_keep_the_final_body_ledger() {
        let early = frame(FRAME_HEADERS, &[0, 0, 0xd8]);
        check_splits(&early, false, false);
        let mut bytes = early;
        bytes.extend(response(25, Some(b"4"), b"body"));
        bytes.extend(frame(FRAME_HEADERS, b"\0\0\x23abc\x011"));
        bytes.extend(frame(0x21, b"ignored after trailers"));
        check_splits(&bytes, false, true);
        for tail in [
            frame(FRAME_DATA, b""),
            frame(FRAME_HEADERS, b"\0\0"),
            frame(FRAME_HEADERS, b"\0\0\xd9"),
        ] {
            let mut invalid = bytes.clone();
            invalid.extend(tail);
            check_splits(&invalid, false, false);
        }
        for first in [frame(FRAME_DATA, b"body"), frame(FRAME_HEADERS, b"\0\0")] {
            let mut invalid = first;
            invalid.extend(response(25, None, b""));
            check_splits(&invalid, false, false);
        }
    }

    #[test]
    fn trailers_are_not_buffered_and_must_reach_their_frame_boundary() {
        let initial = response(25, None, b"body");
        let mut header = varint(FRAME_HEADERS);
        header.extend(varint(65536));
        let mut reader = ResponseReader::default();
        reader.feed(&initial).unwrap();
        for byte in header {
            reader.feed(&[byte]).unwrap();
        }
        assert!(reader.streaming.as_ref().unwrap().pending.is_empty());
        assert!(!reader.complete());
        for _ in 0..63 {
            reader.feed(&[0xff; 1024]).unwrap();
            assert!(reader.streaming.as_ref().unwrap().pending.is_empty());
            assert!(!reader.complete());
        }
        reader.feed(&[0xff; 1024]).unwrap();
        assert!(reader.streaming.as_ref().unwrap().pending.is_empty());
        assert!(reader.complete());
    }

    #[test]
    fn trailer_status_and_length_are_ignored() {
        for section in [b"\0\0\xd9".as_slice(), b"\0\0\xd8", b"\0\0\x54\x010"] {
            let mut bytes = response(25, Some(b"13"), b"short");
            bytes.extend(frame(FRAME_HEADERS, section));
            check_splits(&bytes, false, true);
        }
    }

    #[test]
    fn response_header_carry_is_bounded_and_reserved_frames_rejected() {
        let mut bytes = varint(FRAME_HEADERS);
        bytes.extend(varint((1 << 20) + 1));
        let mut reader = ResponseReader::default();
        assert!(reader.feed(&bytes).is_err());
        assert!(reader.streaming.as_ref().unwrap().pending.is_empty());
        for kind in [2, 3, 4, 5, 6, 7, 8, 9, 13] {
            let mut bytes = response(25, None, b"");
            bytes.extend(frame(kind, b""));
            check_splits(&bytes, false, false);
        }
        let mut reader = FrameReader {
            body: u64::MAX,
            decoded_status: 200,
            ..Default::default()
        };
        assert!(reader.feed(&frame(FRAME_DATA, b"x")).is_err());
    }

    /// The worked examples from RFC 9000 Appendix A.1, so the codec is checked
    /// against the spec rather than against itself

    #[test]
    fn control_prelude_disables_the_dynamic_table() {
        let out = control_stream_prelude();
        assert_eq!(out[0], 0x00, "control stream type");
        assert_eq!(out[1], 0x04, "SETTINGS frame");
        // QPACK_MAX_TABLE_CAPACITY = 0 is the first setting
        assert_eq!(&out[3..5], &[0x01, 0x00]);
    }

    /// The request framing from RFC 9114 Section 7.2, asserted as bytes
    #[test]
    fn request_framing_matches_the_spec() {
        // HEADERS (type 0x01) carrying the field section, and nothing else
        // when there is no body
        assert_eq!(request_bytes(&[0xaa, 0xbb], b""), [0x01, 0x02, 0xaa, 0xbb]);
        // With a body, a DATA frame (type 0x00) follows
        assert_eq!(
            request_bytes(&[0xaa], b"hi"),
            [0x01, 0x01, 0xaa, 0x00, 0x02, b'h', b'i']
        );
        // A field section too long for a one-byte varint length
        let big = vec![0u8; 100];
        let out = request_bytes(&big, b"");
        assert_eq!(&out[..3], &[0x01, 0x40, 100], "two-byte varint length");
        assert_eq!(out.len(), 3 + 100);
    }

    #[test]
    fn headers_then_data_yields_the_status() {
        let mut r = ResponseReader::default();
        let mut stream = frame(FRAME_HEADERS, &[0x00, 0x00, 0xc0 | 25]);
        stream.extend_from_slice(&frame(FRAME_DATA, b"hello world!!"));
        r.feed(&stream).unwrap();
        assert_eq!(r.status(), 200);
    }

    #[test]
    fn partial_headers_do_not_stage_following_body() {
        let stream = response(25, None, &[42; 65536]);
        for split in 1..5 {
            let mut r = ResponseReader::default();
            r.feed(&stream[..split]).unwrap();
            r.feed(&stream[split..]).unwrap();
            assert!(r.complete());
            assert!(r.streaming.as_ref().unwrap().pending.capacity() < 1024);
        }
    }

    #[test]
    fn ignored_uni_stream_does_not_stage_payload() {
        let mut r = UniReader::default();
        // An eight-byte encoding exercises a fragmented stream type.
        r.feed(&[0xc0, 0, 0]).unwrap();
        let mut tail = vec![0, 0, 0, 0, STREAM_QPACK_ENCODER as u8];
        tail.extend_from_slice(&[42; 65536]);
        r.feed(&tail).unwrap();
        r.feed(&tail).unwrap();
        assert_eq!(r.kind, Some(STREAM_QPACK_ENCODER));
        assert!(r.pending.is_empty());
        assert!(r.pending.capacity() <= 8);
    }

    #[test]
    fn split_at_every_offset() {
        let mut stream = frame(FRAME_HEADERS, &[0x00, 0x00, 0xc0 | 27]);
        stream.extend_from_slice(&frame(FRAME_DATA, b"body"));
        for split in 1..stream.len() {
            let mut r = ResponseReader::default();
            r.feed(&stream[..split]).unwrap();
            r.feed(&stream[split..]).unwrap();
            assert_eq!(r.status(), 404, "split at {split}");
        }
    }

    #[test]
    fn unknown_frames_are_skipped() {
        let mut r = ResponseReader::default();
        let mut stream = frame(0x21, b"grease");
        stream.extend_from_slice(&frame(FRAME_HEADERS, &[0x00, 0x00, 0xc0 | 25]));
        stream.extend_from_slice(&frame(0x1f * 3 + 0x21, b"more grease"));
        r.feed(&stream).unwrap();
        assert_eq!(r.status(), 200);
    }

    /// A 103 Early Hints arrives as its own HEADERS frame before the real
    /// response; taking it as the answer is what www.twitch.tv exposed
    #[test]
    fn interim_responses_do_not_become_the_status() {
        let mut r = ResponseReader::default();
        // Static index 24 is ":status 103", 25 is ":status 200"
        let mut stream = frame(FRAME_HEADERS, &[0x00, 0x00, 0xc0 | 24]);
        stream.extend_from_slice(&frame(FRAME_HEADERS, &[0x00, 0x00, 0xc0 | 25]));
        stream.extend_from_slice(&frame(FRAME_DATA, b"body"));
        r.feed(&stream).unwrap();
        assert_eq!(r.status(), 200);
    }

    /// The same exchange, but delivered one byte at a time
    #[test]
    fn interim_response_split_at_every_offset() {
        let mut stream = frame(FRAME_HEADERS, &[0x00, 0x00, 0xc0 | 24]);
        stream.extend_from_slice(&frame(FRAME_HEADERS, &[0x00, 0x00, 0xc0 | 27]));
        for split in 1..stream.len() {
            let mut r = ResponseReader::default();
            r.feed(&stream[..split]).unwrap();
            r.feed(&stream[split..]).unwrap();
            assert_eq!(r.status(), 404, "split at {split}");
        }
    }

    #[test]
    fn trailers_do_not_overwrite_the_status() {
        let mut r = ResponseReader::default();
        let mut stream = frame(FRAME_HEADERS, &[0x00, 0x00, 0xc0 | 25]);
        stream.extend_from_slice(&frame(FRAME_DATA, b"x"));
        // A trailer section with no :status must not be an error
        let mut trailers = vec![0x00u8, 0x00];
        trailers.extend_from_slice(&[0x20 | 3, b'a', b'b', b'c', 0x01, b'1']);
        stream.extend_from_slice(&frame(FRAME_HEADERS, &trailers));
        r.feed(&stream).unwrap();
        assert_eq!(r.status(), 200);
    }

    #[test]
    fn literal_huffman_status_survives_every_fragment_and_trailers() {
        let early = frame(FRAME_HEADERS, b"\0\0\x3d\xb8\x84\x8d\x36\xa3\x82\x08\x19");
        let final_headers = frame(
            FRAME_HEADERS,
            b"\0\0\x2d\xb8\x84\x8d\x36\xa3\x83\x6c\x0c\xff",
        );
        let mut stream = early.clone();
        stream.extend_from_slice(&final_headers);
        stream.extend(frame(FRAME_DATA, b"body"));
        // Huffman "status" without the colon is an ordinary trailer.
        stream.extend(frame(FRAME_HEADERS, b"\0\0\x2c\x42\x46\x9b\x51\x03103"));
        let boundary = early.len() + final_headers.len();
        for split in 0..=stream.len() {
            let mut r = ResponseReader::default();
            r.feed(&stream[..split]).unwrap();
            assert_eq!(
                r.status(),
                if split < boundary { 0 } else { 503 },
                "split {split}"
            );
            r.feed(&stream[split..]).unwrap();
            assert_eq!(r.status(), 503, "split {split}");
            assert!(r.streaming.as_ref().unwrap().pending.is_empty());
        }
        let mut r = ResponseReader::default();
        for (pos, byte) in stream.iter().enumerate() {
            r.feed(std::slice::from_ref(byte)).unwrap();
            assert_eq!(r.status(), if pos + 1 < boundary { 0 } else { 503 });
        }
    }

    #[test]
    fn a_large_body_is_skipped_across_reads() {
        let mut r = ResponseReader::default();
        let body = vec![b'x'; 100_000];
        let mut stream = frame(FRAME_HEADERS, &[0x00, 0x00, 0xc0 | 25]);
        stream.extend_from_slice(&frame(FRAME_DATA, &body));
        for chunk in stream.chunks(1500) {
            r.feed(chunk).unwrap();
        }
        assert_eq!(r.status(), 200);
    }

    #[test]
    fn control_stream_goaway_is_noticed() {
        let mut u = UniReader::default();
        let mut data = varint(STREAM_CONTROL);
        data.extend_from_slice(&frame(FRAME_SETTINGS, &[0x01, 0x00]));
        assert_eq!(u.goaway, None);
        u.feed(&data).unwrap();
        assert_eq!(u.goaway, None);
        u.feed(&frame(FRAME_GOAWAY, &varint(0))).unwrap();
        assert_eq!(u.goaway, Some(0));
    }

    /// The id says which requests the server never started on, so it has
    /// to survive arriving a byte at a time; and it may only go down
    #[test]
    fn goaway_carries_the_first_unprocessed_stream() {
        let mut stream = varint(STREAM_CONTROL);
        stream.extend_from_slice(&frame(FRAME_SETTINGS, &[]));
        stream.extend_from_slice(&frame(FRAME_GOAWAY, &varint(80)));
        for split in 1..stream.len() {
            let mut u = UniReader::default();
            u.feed(&stream[..split]).unwrap();
            u.feed(&stream[split..]).unwrap();
            assert_eq!(u.goaway, Some(80), "split at {split}");
        }
        let mut u = UniReader::default();
        u.feed(&stream).unwrap();
        u.feed(&frame(FRAME_GOAWAY, &varint(40))).unwrap();
        assert_eq!(u.goaway, Some(40), "lowered");
        assert!(u.feed(&frame(FRAME_GOAWAY, &varint(44))).is_err(), "raised");
    }

    #[test]
    fn qpack_streams_are_discarded() {
        let mut u = UniReader::default();
        u.feed(&varint(STREAM_QPACK_ENCODER)).unwrap();
        u.feed(b"whatever the peer sends").unwrap();
        assert_eq!(u.goaway, None);
        assert!(u.pending.is_empty());
    }
}
