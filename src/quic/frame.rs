//! QUIC frames (RFC 9000 Section 19)
//!
//! Decoding borrows from the packet buffer rather than copying: a frame's
//! payload is a slice into the datagram that is about to be processed and
//! then dropped, so there is nothing to own. That is the main difference from
//! quinn-proto, which hands out `Bytes` and pays for a refcount per frame.

use anyhow::{Result, bail};

use super::varint::{get_varint, put_varint};

pub const PADDING: u64 = 0x00;
pub const PING: u64 = 0x01;
pub const ACK: u64 = 0x02;
pub const ACK_ECN: u64 = 0x03;
pub const RESET_STREAM: u64 = 0x04;
pub const STOP_SENDING: u64 = 0x05;
pub const CRYPTO: u64 = 0x06;
pub const NEW_TOKEN: u64 = 0x07;
pub const STREAM_BASE: u64 = 0x08;
pub const STREAM_MAX: u64 = 0x0f;
pub const MAX_DATA: u64 = 0x10;
pub const MAX_STREAM_DATA: u64 = 0x11;
pub const MAX_STREAMS_BIDI: u64 = 0x12;
pub const MAX_STREAMS_UNI: u64 = 0x13;
pub const DATA_BLOCKED: u64 = 0x14;
pub const STREAM_DATA_BLOCKED: u64 = 0x15;
pub const STREAMS_BLOCKED_BIDI: u64 = 0x16;
pub const STREAMS_BLOCKED_UNI: u64 = 0x17;
pub const NEW_CONNECTION_ID: u64 = 0x18;
pub const RETIRE_CONNECTION_ID: u64 = 0x19;
pub const PATH_CHALLENGE: u64 = 0x1a;
pub const PATH_RESPONSE: u64 = 0x1b;
pub const CONNECTION_CLOSE_QUIC: u64 = 0x1c;
pub const CONNECTION_CLOSE_APP: u64 = 0x1d;
pub const HANDSHAKE_DONE: u64 = 0x1e;

/// The transport error code that stands in for an application close while
/// the handshake is still on (RFC 9000 Section 20.1)
pub const APPLICATION_ERROR: u64 = 0x0c;

/// The STREAM type bits (RFC 9000 Section 19.8)
const STREAM_FIN: u64 = 0x01;
const STREAM_LEN: u64 = 0x02;
const STREAM_OFF: u64 = 0x04;

#[derive(Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    Padding,
    Ping,
    Ack {
        largest: u64,
        delay: u64,
        /// First ACK Range, then the gap/range pairs, left as written so the
        /// ranges can be walked without allocating
        first_range: u64,
        ranges: &'a [u8],
        range_count: u64,
    },
    ResetStream {
        id: u64,
        error: u64,
        final_size: u64,
    },
    StopSending {
        id: u64,
        error: u64,
    },
    Crypto {
        offset: u64,
        data: &'a [u8],
    },
    NewToken,
    Stream {
        id: u64,
        offset: u64,
        fin: bool,
        data: &'a [u8],
    },
    MaxData(u64),
    MaxStreamData {
        id: u64,
        limit: u64,
    },
    MaxStreams {
        uni: bool,
        limit: u64,
    },
    DataBlocked(u64),
    StreamDataBlocked {
        id: u64,
        limit: u64,
    },
    StreamsBlocked {
        uni: bool,
        limit: u64,
    },
    NewConnectionId {
        seq: u64,
        retire_prior_to: u64,
        cid: &'a [u8],
        reset_token: &'a [u8],
    },
    RetireConnectionId(u64),
    PathChallenge(&'a [u8]),
    PathResponse(&'a [u8]),
    Close {
        /// An application close carries no frame type and its reason is the
        /// application's, not the transport's
        app: bool,
        error: u64,
        reason: &'a [u8],
    },
    HandshakeDone,
}

impl Frame<'_> {
    /// Does this frame make the peer acknowledge the packet carrying it?
    /// (RFC 9000 Section 2 and Section 13.2.1)
    pub fn ack_eliciting(&self) -> bool {
        !matches!(
            self,
            Frame::Padding | Frame::Ack { .. } | Frame::Close { .. }
        )
    }
}

/// Walks the frames in a decrypted packet payload
pub struct Iter<'a> {
    buf: &'a [u8],
}

impl<'a> Iter<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    #[inline]
    fn varint(&mut self) -> Result<u64> {
        // Frame types and small lengths fit in a byte. Stream IDs commonly
        // take four bytes once a connection has opened 4096 requests.
        if let Some((&first, rest)) = self.buf.split_first()
            && first < 0x40
        {
            self.buf = rest;
            return Ok(u64::from(first));
        }
        if let Some((bytes, rest)) = self.buf.split_first_chunk::<4>()
            && bytes[0] >> 6 == 2
        {
            self.buf = rest;
            return Ok(u64::from(u32::from_be_bytes(*bytes) & 0x3fff_ffff));
        }
        let Some((v, n)) = get_varint(self.buf) else {
            bail!("truncated varint in frame");
        };
        self.buf = &self.buf[n..];
        Ok(v)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        self.buf
            .split_off(..n)
            .ok_or_else(|| anyhow::anyhow!("frame runs past the end of the packet"))
    }

    /// A short response at offset zero, with a four-byte stream ID.
    /// Other encodings and truncated frames stay with the general decoder.
    #[inline]
    pub(super) fn short_fin(&mut self) -> Option<(u64, &'a [u8])> {
        const FIN: u8 = (STREAM_BASE | STREAM_LEN | STREAM_FIN) as u8;
        const FIN_OFF: u8 = FIN | STREAM_OFF as u8;
        let (encoded, len, rest) = match self.buf {
            [FIN_OFF, a, b, c, d, 0, len, rest @ ..] | [FIN, a, b, c, d, len, rest @ ..] => {
                (u32::from_be_bytes([*a, *b, *c, *d]), *len, rest)
            }
            _ => return None,
        };
        if encoded >> 30 != 2 || len >= 64 {
            return None;
        }
        let (data, tail) = rest.split_at_checked(usize::from(len))?;
        self.buf = tail;
        let id = encoded & 0x3fff_ffff;
        Some((u64::from(id), data))
    }

    fn next_frame(&mut self) -> Result<Frame<'a>> {
        let kind = self.varint()?;
        Ok(match kind {
            PADDING => {
                // Padding is a run of zero bytes; swallow it in one go rather
                // than emitting a frame per byte, which is what makes a
                // 1200-byte Initial cheap to parse
                // Most application packets carry little or no padding. Keep
                // the larger scan out of the frame parser's hot path.
                if let Some(rest) = self.buf.strip_prefix(&[0; 32]) {
                    self.buf = skip_long_padding(rest);
                }
                while let Some(rest) = self.buf.strip_prefix(&[0]) {
                    self.buf = rest;
                }
                Frame::Padding
            }
            PING => Frame::Ping,
            ACK | ACK_ECN => {
                let largest = self.varint()?;
                // Most ACKs in an established connection have a short delay
                // and acknowledge one contiguous range. Decode the pair at
                // once, while accepting every legal width for First ACK Range.
                // Do not advance on a failed probe; ACK_ECN and all other
                // encodings retain the complete general parser.
                if kind == ACK
                    && let Some((&[delay, 0], rest)) = self.buf.split_first_chunk::<2>()
                    && delay < 64
                    && let Some((first_range, width)) = get_varint(rest)
                {
                    self.buf = &rest[width..];
                    return Ok(Frame::Ack {
                        largest,
                        delay: u64::from(delay),
                        first_range,
                        ranges: &self.buf[..0],
                        range_count: 0,
                    });
                }
                let delay = self.varint()?;
                let range_count = self.varint()?;
                let first_range = self.varint()?;
                let start = self.buf;
                for _ in 0..range_count {
                    self.varint()?; // gap
                    self.varint()?; // range length
                }
                let ranges = &start[..start.len() - self.buf.len()];
                if kind == ACK_ECN {
                    self.varint()?;
                    self.varint()?;
                    self.varint()?;
                }
                Frame::Ack {
                    largest,
                    delay,
                    first_range,
                    ranges,
                    range_count,
                }
            }
            STREAM_BASE..=STREAM_MAX => {
                let id = self.varint()?;
                let (offset, data) = self.stream_data(kind)?;
                Frame::Stream {
                    id,
                    offset,
                    fin: kind & STREAM_FIN != 0,
                    data,
                }
            }
            MAX_DATA => Frame::MaxData(self.varint()?),
            MAX_STREAMS_BIDI | MAX_STREAMS_UNI => Frame::MaxStreams {
                uni: kind == MAX_STREAMS_UNI,
                limit: self.varint()?,
            },
            _ => self.rare_frame(kind)?,
        })
    }

    fn stream_data(&mut self, kind: u64) -> Result<(u64, &'a [u8])> {
        // Short STREAM frames can carry two single-byte varints. Check
        // both widths together before advancing past the pair.
        const BOTH: u64 = STREAM_OFF | STREAM_LEN;
        if kind & BOTH == BOTH
            && let Some((&[offset, len], rest)) = self.buf.split_first_chunk::<2>()
            && (offset | len) < 64
        {
            self.buf = rest;
            return Ok((u64::from(offset), self.take(usize::from(len))?));
        }
        let offset = if kind & STREAM_OFF != 0 {
            self.varint()?
        } else {
            0
        };
        let data = if kind & STREAM_LEN != 0 {
            let len = self.varint()? as usize;
            self.take(len)?
        } else {
            // No length means the frame runs to the end of the packet
            std::mem::take(&mut self.buf)
        };
        Ok((offset, data))
    }

    /// Parse the frames a steady run does not carry
    ///
    /// The handshake, path validation, connection ids, teardown and the
    /// blocked signals all land here. Kept out of line because the parser is
    /// one of the largest functions on the hot path, and the arms a run never
    /// takes still push the ones it does out of the instruction cache.
    #[cold]
    #[inline(never)]
    fn rare_frame(&mut self, kind: u64) -> Result<Frame<'a>> {
        Ok(match kind {
            RESET_STREAM => Frame::ResetStream {
                id: self.varint()?,
                error: self.varint()?,
                final_size: self.varint()?,
            },
            STOP_SENDING => Frame::StopSending {
                id: self.varint()?,
                error: self.varint()?,
            },
            CRYPTO => {
                let offset = self.varint()?;
                let len = self.varint()? as usize;
                Frame::Crypto {
                    offset,
                    data: self.take(len)?,
                }
            }
            NEW_TOKEN => {
                let len = self.varint()? as usize;
                self.take(len)?;
                Frame::NewToken
            }
            MAX_STREAM_DATA => Frame::MaxStreamData {
                id: self.varint()?,
                limit: self.varint()?,
            },
            DATA_BLOCKED => Frame::DataBlocked(self.varint()?),
            STREAM_DATA_BLOCKED => Frame::StreamDataBlocked {
                id: self.varint()?,
                limit: self.varint()?,
            },
            STREAMS_BLOCKED_BIDI | STREAMS_BLOCKED_UNI => Frame::StreamsBlocked {
                uni: kind == STREAMS_BLOCKED_UNI,
                limit: self.varint()?,
            },
            NEW_CONNECTION_ID => {
                let seq = self.varint()?;
                let retire_prior_to = self.varint()?;
                let len = *self.take(1)?.first().unwrap() as usize;
                if len > super::packet::MAX_CID_LEN {
                    bail!("NEW_CONNECTION_ID with an oversized connection ID");
                }
                Frame::NewConnectionId {
                    seq,
                    retire_prior_to,
                    cid: self.take(len)?,
                    reset_token: self.take(16)?,
                }
            }
            RETIRE_CONNECTION_ID => Frame::RetireConnectionId(self.varint()?),
            PATH_CHALLENGE => Frame::PathChallenge(self.take(8)?),
            PATH_RESPONSE => Frame::PathResponse(self.take(8)?),
            CONNECTION_CLOSE_QUIC | CONNECTION_CLOSE_APP => {
                let error = self.varint()?;
                if kind == CONNECTION_CLOSE_QUIC {
                    self.varint()?; // the frame type that caused it
                }
                let len = self.varint()? as usize;
                Frame::Close {
                    app: kind == CONNECTION_CLOSE_APP,
                    error,
                    reason: self.take(len)?,
                }
            }
            HANDSHAKE_DONE => Frame::HandshakeDone,
            other => bail!("unknown frame type {other:#x}"),
        })
    }
}

/// Consume complete zero chunks before the scalar tail in the caller.
#[inline(never)]
fn skip_long_padding(mut buf: &[u8]) -> &[u8] {
    while let Some(rest) = buf.strip_prefix(&[0; 32]) {
        buf = rest;
    }
    while let Some(rest) = buf.strip_prefix(&[0; 8]) {
        buf = rest;
    }
    buf
}

impl<'a> Iterator for Iter<'a> {
    type Item = Result<Frame<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.is_empty() {
            return None;
        }
        match self.next_frame() {
            Ok(f) => Some(Ok(f)),
            Err(e) => {
                // Stop after an error rather than trying to resynchronise:
                // frames are not self-delimiting, so the rest is meaningless
                self.buf = &[];
                Some(Err(e))
            }
        }
    }
}

/// The packet number ranges an ACK frame acknowledges, largest first
pub struct AckRanges<'a> {
    largest: u64,
    first_range: u64,
    ranges: &'a [u8],
    pos: usize,
    done_first: bool,
    next_largest: u64,
}

impl<'a> AckRanges<'a> {
    pub fn new(largest: u64, first_range: u64, ranges: &'a [u8]) -> Self {
        Self {
            largest,
            first_range,
            ranges,
            pos: 0,
            done_first: false,
            next_largest: largest,
        }
    }
}

impl Iterator for AckRanges<'_> {
    /// An inclusive range of acknowledged packet numbers
    type Item = (u64, u64);

    fn next(&mut self) -> Option<Self::Item> {
        if !self.done_first {
            self.done_first = true;
            let smallest = self.largest.checked_sub(self.first_range)?;
            self.next_largest = smallest;
            return Some((smallest, self.largest));
        }
        if self.pos >= self.ranges.len() {
            return None;
        }
        let (gap, n) = get_varint(&self.ranges[self.pos..])?;
        self.pos += n;
        let (len, n) = get_varint(&self.ranges[self.pos..])?;
        self.pos += n;
        // RFC 9000 Section 19.3.1: the next largest is two below the previous
        // smallest, less the gap
        let largest = self.next_largest.checked_sub(gap + 2)?;
        let smallest = largest.checked_sub(len)?;
        self.next_largest = smallest;
        Some((smallest, largest))
    }
}

// -------------------------------------------------------------------------
// Encoding
// -------------------------------------------------------------------------

pub fn put_ping(out: &mut Vec<u8>) {
    out.push(PING as u8);
}

pub fn put_crypto(out: &mut Vec<u8>, offset: u64, data: &[u8]) {
    put_varint(out, CRYPTO);
    put_varint(out, offset);
    put_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

/// Repeat the fixed parts of a short STREAM frame for one full datagram.
pub(super) fn stream_template(data: &[u8], capacity: usize) -> Box<[u8]> {
    let mut out = vec![0; capacity];
    for chunk in out.chunks_exact_mut(6 + data.len()) {
        chunk[0] = (STREAM_BASE | STREAM_LEN | STREAM_FIN) as u8;
        chunk[5] = data.len() as u8;
        chunk[6..].copy_from_slice(data);
    }
    out.into_boxed_slice()
}

/// A STREAM frame, always with an explicit length so more frames can follow
#[inline(always)]
pub fn put_stream(out: &mut Vec<u8>, id: u64, offset: u64, fin: bool, data: &[u8]) {
    // A small request usually fits in one frame. After the first 4096
    // requests the stream ID takes four bytes, so emit the header at once.
    if offset == 0 && fin && data.len() < 64 && (0x4000..0x4000_0000).contains(&id) {
        let [a, b, c, d] = ((id as u32) | 0x8000_0000).to_be_bytes();
        let kind = (STREAM_BASE | STREAM_LEN | STREAM_FIN) as u8;
        out.extend_from_slice(&[kind, a, b, c, d, data.len() as u8]);
        out.extend_from_slice(data);
        return;
    }
    put_stream_general(out, id, offset, fin, data);
}

// Keep variable-width encoding out of the loop sending consecutive requests.
#[inline(never)]
fn put_stream_general(out: &mut Vec<u8>, id: u64, offset: u64, fin: bool, data: &[u8]) {
    let mut kind = STREAM_BASE | STREAM_LEN;
    if offset != 0 {
        kind |= STREAM_OFF;
    }
    if fin {
        kind |= STREAM_FIN;
    }
    // STREAM types always fit in one byte.
    out.push(kind as u8);
    put_varint(out, id);
    if offset != 0 {
        put_varint(out, offset);
    }
    put_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

pub fn put_max_data(out: &mut Vec<u8>, limit: u64) {
    put_varint(out, MAX_DATA);
    put_varint(out, limit);
}

pub fn put_max_stream_data(out: &mut Vec<u8>, id: u64, limit: u64) {
    put_varint(out, MAX_STREAM_DATA);
    put_varint(out, id);
    put_varint(out, limit);
}

/// Likewise: shb reads MAX_STREAMS and never sends one, because a client
/// accepts no streams the peer opens beyond the three HTTP/3 requires
#[cfg(test)]
pub fn put_max_streams(out: &mut Vec<u8>, uni: bool, limit: u64) {
    put_varint(
        out,
        if uni {
            MAX_STREAMS_UNI
        } else {
            MAX_STREAMS_BIDI
        },
    );
    put_varint(out, limit);
}

pub fn put_reset_stream(out: &mut Vec<u8>, id: u64, error: u64, final_size: u64) {
    put_varint(out, RESET_STREAM);
    put_varint(out, id);
    put_varint(out, error);
    put_varint(out, final_size);
}

pub fn put_retire_connection_id(out: &mut Vec<u8>, seq: u64) {
    put_varint(out, RETIRE_CONNECTION_ID);
    put_varint(out, seq);
}

pub fn put_path_response(out: &mut Vec<u8>, data: &[u8]) {
    put_varint(out, PATH_RESPONSE);
    out.extend_from_slice(data);
}

/// An application close, which only a 0-RTT or 1-RTT packet may carry
/// (RFC 9000 Section 12.4)
pub fn put_close(out: &mut Vec<u8>, error: u64, reason: &[u8]) {
    put_varint(out, CONNECTION_CLOSE_APP);
    put_varint(out, error);
    put_varint(out, reason.len() as u64);
    out.extend_from_slice(reason);
}

/// Encode a transport close with an empty reason. We use zero (PADDING)
/// for the triggering frame type because we do not track it here.
pub fn put_transport_close(out: &mut Vec<u8>, error: u64) {
    put_varint(out, CONNECTION_CLOSE_QUIC);
    put_varint(out, error);
    put_varint(out, PADDING);
    put_varint(out, 0);
}

/// An ACK covering `ranges`, which must be sorted largest first and not touch
#[inline(always)]
pub fn put_ack(out: &mut Vec<u8>, ranges: &[(u64, u64)], delay: u64) {
    let (smallest, largest) = ranges[0];
    // An in-order receive flight usually fits in one range. Emit the
    // entire short ACK header together, keeping the general encoding for
    // larger delays, packet numbers and multiple disjoint ranges.
    if ranges.len() == 1 && delay < 64 && largest < 0x4000_0000 {
        let span = largest - smallest;
        if largest < 64 {
            out.extend_from_slice(&[ACK as u8, largest as u8, delay as u8, 0, span as u8]);
            return;
        }
        if largest < 0x4000 {
            let [a, b] = ((largest as u16) | 0x4000).to_be_bytes();
            if span < 64 {
                out.extend_from_slice(&[ACK as u8, a, b, delay as u8, 0, span as u8]);
            } else {
                let [c, d] = ((span as u16) | 0x4000).to_be_bytes();
                out.extend_from_slice(&[ACK as u8, a, b, delay as u8, 0, c, d]);
            }
            return;
        }
        let [a, b, c, d] = ((largest as u32) | 0x8000_0000).to_be_bytes();
        if span < 64 {
            out.extend_from_slice(&[ACK as u8, a, b, c, d, delay as u8, 0, span as u8]);
        } else if span < 0x4000 {
            let [e, f] = ((span as u16) | 0x4000).to_be_bytes();
            out.extend_from_slice(&[ACK as u8, a, b, c, d, delay as u8, 0, e, f]);
        } else {
            out.extend_from_slice(&[ACK as u8, a, b, c, d, delay as u8, 0]);
            put_varint(out, span);
        }
        return;
    }
    put_varint(out, ACK);
    put_varint(out, largest);
    put_varint(out, delay);
    put_varint(out, ranges.len() as u64 - 1);
    put_varint(out, largest - smallest);
    let mut prev_smallest = smallest;
    for &(smallest, largest) in &ranges[1..] {
        put_varint(out, prev_smallest - largest - 2);
        put_varint(out, largest - smallest);
        prev_smallest = smallest;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frames(buf: &[u8]) -> Vec<Frame<'_>> {
        Iter::new(buf).map(|f| f.unwrap()).collect()
    }

    #[test]
    fn ack_encoding_matches_independent_width_reference() {
        fn reference_varint(out: &mut Vec<u8>, value: u64) {
            let width: usize = match value {
                0..=63 => 1,
                64..=16383 => 2,
                16384..=0x3fff_ffff => 4,
                _ => 8,
            };
            let wire = (value | ((width.trailing_zeros() as u64) << (width * 8 - 2))).to_be_bytes();
            out.extend_from_slice(&wire[8 - width..]);
        }

        fn check(ranges: &[(u64, u64)], delay: u64) {
            let mut expected = vec![PING as u8, ACK as u8];
            let (lo, hi) = ranges[0];
            reference_varint(&mut expected, hi);
            reference_varint(&mut expected, delay);
            reference_varint(&mut expected, ranges.len() as u64 - 1);
            reference_varint(&mut expected, hi - lo);
            let mut previous = lo;
            for &(lo, hi) in &ranges[1..] {
                reference_varint(&mut expected, previous - hi - 2);
                reference_varint(&mut expected, hi - lo);
                previous = lo;
            }
            expected.push(PING as u8);
            for capacity in [0, 1, expected.len() - 1, 1350] {
                let mut out = Vec::with_capacity(capacity);
                out.push(PING as u8);
                put_ack(&mut out, ranges, delay);
                out.push(PING as u8);
                assert_eq!(out, expected, "ranges {ranges:?}, delay {delay}");
                let decoded = frames(&out);
                assert_eq!(decoded.len(), 3);
                assert_eq!(decoded[0], Frame::Ping);
                assert_eq!(decoded[2], Frame::Ping);
                assert!(matches!(
                    decoded[1],
                    Frame::Ack {
                        largest,
                        delay: decoded_delay,
                        first_range,
                        range_count,
                        ..
                    } if largest == hi && decoded_delay == delay
                        && first_range == hi - lo && range_count == ranges.len() as u64 - 1
                ));
            }
        }

        let edges = [
            0,
            1,
            62,
            63,
            64,
            65,
            16382,
            16383,
            16384,
            16385,
            0x3fff_ffff,
            0x4000_0000,
            (1 << 62) - 1,
        ];
        for largest in edges {
            for span in edges.into_iter().filter(|&span| span <= largest) {
                for delay in edges {
                    check(&[(largest - span, largest)], delay);
                }
            }
        }
        for delay in edges {
            check(&[(65536, 131072), (64, 16384), (0, 1)], delay);
            check(&[(0x4000_0000, (1 << 62) - 1), (2, 16384), (0, 0)], delay);
            let ranges: Vec<_> = (0..32).rev().map(|i| (i * 100, i * 100 + 65)).collect();
            check(&ranges, delay);
        }
    }

    #[test]
    fn stream_frames_round_trip_in_every_shape() {
        for &offset in &[0u64, 1, 0x4000] {
            for &fin in &[false, true] {
                let mut out = Vec::new();
                put_stream(&mut out, 4, offset, fin, b"hello");
                assert_eq!(
                    frames(&out),
                    vec![Frame::Stream {
                        id: 4,
                        offset,
                        fin,
                        data: b"hello",
                    }],
                    "offset {offset}, fin {fin}"
                );
            }
        }
    }

    #[test]
    fn stream_offset_and_length_widths_are_independent() {
        for offset in [0, 63, 64] {
            for len in [0, 63, 64] {
                let data = &[42; 64][..len];
                let mut out = vec![(STREAM_BASE | STREAM_OFF | STREAM_LEN) as u8, 4];
                put_varint(&mut out, offset);
                put_varint(&mut out, len as u64);
                out.extend_from_slice(data);
                for end in 1..out.len() {
                    assert!(Iter::new(&out[..end]).next().unwrap().is_err());
                }
                out.push(PING as u8);
                assert_eq!(
                    frames(&out),
                    vec![
                        Frame::Stream {
                            id: 4,
                            offset,
                            fin: false,
                            data
                        },
                        Frame::Ping
                    ]
                );
            }
        }
    }

    #[test]
    fn complete_stream_header_matches_varints_at_width_boundaries() {
        for id in [16383, 16384, 0x1234_5678, (1 << 30) - 1, 1 << 30] {
            for len in [0, 1, 63, 64] {
                let data = &[42; 64][..len];
                let mut expected = vec![PING as u8, (STREAM_BASE | STREAM_LEN | STREAM_FIN) as u8];
                put_varint(&mut expected, id);
                put_varint(&mut expected, len as u64);
                expected.extend_from_slice(data);
                let mut out = vec![PING as u8];
                put_stream(&mut out, id, 0, true, data);
                assert_eq!(out, expected);
            }
        }
    }

    #[test]
    fn short_fin_consumes_only_complete_frames_with_supported_headers() {
        for id in [63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30] {
            for offset in [None, Some(0), Some(1)] {
                for len in [0, 63, 64] {
                    let mut wire = vec![(STREAM_BASE | STREAM_FIN | STREAM_LEN) as u8];
                    put_varint(&mut wire, id);
                    if let Some(offset) = offset {
                        wire[0] |= STREAM_OFF as u8;
                        put_varint(&mut wire, offset);
                    }
                    let data = &[42; 64][..len];
                    put_varint(&mut wire, len as u64);
                    wire.extend_from_slice(data);
                    for end in 0..wire.len() {
                        let mut it = Iter::new(&wire[..end]);
                        assert_eq!(it.short_fin(), None);
                        assert_eq!(it.buf, &wire[..end]);
                    }
                    wire[0] &= !(STREAM_FIN as u8);
                    let mut partial = Iter::new(&wire);
                    assert_eq!(partial.short_fin(), None);
                    assert_eq!(partial.buf, wire);
                    wire[0] |= STREAM_FIN as u8;
                    wire.push(PING as u8);
                    let mut it = Iter::new(&wire);
                    if (16384..(1 << 30)).contains(&id) && offset.unwrap_or(0) == 0 && len < 64 {
                        assert_eq!(it.short_fin(), Some((id, data)));
                        assert_eq!(it.next().unwrap().unwrap(), Frame::Ping);
                    } else {
                        assert_eq!(it.short_fin(), None);
                        assert_eq!(it.buf, wire);
                    }
                }
            }
        }
    }

    #[test]
    fn stream_id_widths_and_truncated_headers() {
        for id in [63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30] {
            let mut out = Vec::new();
            put_stream(&mut out, id, 0, true, b"x");
            for end in 1..out.len() {
                let mut frames = Iter::new(&out[..end]);
                assert!(frames.next().unwrap().is_err());
                assert!(frames.next().is_none());
            }
            out.push(PING as u8);
            assert_eq!(
                frames(&out),
                vec![
                    Frame::Stream {
                        id,
                        offset: 0,
                        fin: true,
                        data: b"x"
                    },
                    Frame::Ping
                ]
            );
        }
    }

    /// A STREAM frame without the LEN bit runs to the end of the packet
    #[test]
    fn a_stream_frame_without_a_length_takes_the_rest() {
        // type 0x08 (no OFF, no LEN, no FIN), stream 0, then the body
        let buf = [0x08, 0x00, b'a', b'b', b'c'];
        assert_eq!(
            frames(&buf),
            vec![Frame::Stream {
                id: 0,
                offset: 0,
                fin: false,
                data: b"abc",
            }]
        );
    }

    #[test]
    fn crypto_frames_round_trip() {
        let mut out = Vec::new();
        put_crypto(&mut out, 0x1234, b"handshake");
        assert_eq!(
            frames(&out),
            vec![Frame::Crypto {
                offset: 0x1234,
                data: b"handshake",
            }]
        );
    }

    /// Padding is a run of zeroes and has to be swallowed in one step: a
    /// 1200-byte Initial is mostly padding, and a frame per byte would make
    /// parsing it cost more than everything else in the packet
    #[test]
    fn a_run_of_padding_is_one_frame() {
        let mut buf = vec![0u8; 1000];
        buf.push(PING as u8);
        let f = frames(&buf);
        assert_eq!(f, vec![Frame::Padding, Frame::Ping]);
    }

    #[test]
    fn padding_preserves_the_next_frame_at_every_word_boundary() {
        for offset in 0..8 {
            for count in 1..=1500 {
                let mut buf = vec![0u8; offset + count];
                buf.extend_from_slice(&[PING as u8, 0x0b, 4, 1, 0x80]);
                assert_eq!(
                    frames(&buf[offset..]),
                    vec![
                        Frame::Padding,
                        Frame::Ping,
                        Frame::Stream {
                            id: 4,
                            offset: 0,
                            fin: true,
                            data: &[0x80]
                        },
                    ],
                    "offset {offset}, count {count}"
                );
                assert_eq!(frames(&buf[offset..offset + count]), vec![Frame::Padding]);
            }
        }
        // Preserve the general decoder's nonminimal padding representation.
        assert_eq!(
            frames(&[0x40, 0, 0, 0, 1]),
            vec![Frame::Padding, Frame::Ping]
        );
    }

    /// RFC 9000 Section 19.3.1, worked by hand: largest 20, first range 2
    /// covers 18..=20, then gap 1 and length 3 covers 12..=15
    #[test]
    fn ack_ranges_walk_backwards_from_the_largest() {
        let mut out = Vec::new();
        put_ack(&mut out, &[(18, 20), (12, 15)], 7);
        let f = frames(&out);
        let Frame::Ack {
            largest,
            delay,
            first_range,
            ranges,
            range_count,
        } = f[0]
        else {
            panic!("expected an ACK, got {:?}", f[0]);
        };
        assert_eq!((largest, delay, first_range, range_count), (20, 7, 2, 1));
        let got: Vec<_> = AckRanges::new(largest, first_range, ranges).collect();
        assert_eq!(got, vec![(18, 20), (12, 15)]);
    }

    #[test]
    fn ack_prefix_preserves_all_widths_ranges_ecn_and_truncation() {
        fn encode(out: &mut Vec<u8>, v: u64, width: usize) {
            let prefix = u64::from(width.trailing_zeros()) << (8 * width - 2);
            assert!(v < (1u64 << (8 * width - 2)));
            out.extend_from_slice(&(v | prefix).to_be_bytes()[8 - width..]);
        }
        let widths = [1, 2, 4, 8];
        for kind in [ACK, ACK_ECN] {
            for type_width in widths {
                for largest_width in widths {
                    for delay_width in widths {
                        for count_width in widths {
                            for first_width in widths {
                                for range_count in [0, 1] {
                                    let largest = 37;
                                    let delay = 12;
                                    let first_range = 3;
                                    let mut bytes = Vec::new();
                                    encode(&mut bytes, kind, type_width);
                                    encode(&mut bytes, largest, largest_width);
                                    encode(&mut bytes, delay, delay_width);
                                    encode(&mut bytes, range_count, count_width);
                                    encode(&mut bytes, first_range, first_width);
                                    let start = bytes.len();
                                    if range_count == 1 {
                                        encode(&mut bytes, 1, 2);
                                        encode(&mut bytes, 7, 4);
                                    }
                                    let end = bytes.len();
                                    if kind == ACK_ECN {
                                        for width in [1, 2, 8] {
                                            encode(&mut bytes, 1, width);
                                        }
                                    }
                                    let len = bytes.len();
                                    for truncated in 1..len {
                                        let mut iter = Iter::new(&bytes[..truncated]);
                                        assert!(iter.next().unwrap().is_err());
                                        assert!(iter.next().is_none());
                                    }
                                    bytes.extend_from_slice(&[PING as u8, 0x0b, 4, 1, 42]);
                                    let mut iter = Iter::new(&bytes);
                                    assert_eq!(
                                        iter.next().unwrap().unwrap(),
                                        Frame::Ack {
                                            largest,
                                            delay,
                                            first_range,
                                            ranges: &bytes[start..end],
                                            range_count,
                                        }
                                    );
                                    assert_eq!(iter.next().unwrap().unwrap(), Frame::Ping);
                                    assert_eq!(
                                        iter.next().unwrap().unwrap(),
                                        Frame::Stream {
                                            id: 4,
                                            offset: 0,
                                            fin: true,
                                            data: &[42]
                                        }
                                    );
                                    assert!(iter.next().is_none());
                                }
                            }
                        }
                    }
                }
            }
        }
        // Exercise both ends of each width (including genuinely wide values).
        for width in widths {
            for first_range in [0, (1u64 << (8 * width - 2)) - 1] {
                let mut bytes = vec![ACK as u8];
                encode(&mut bytes, first_range, width);
                bytes.extend_from_slice(&[63, 0]);
                encode(&mut bytes, first_range, width);
                let mut iter = Iter::new(&bytes);
                assert_eq!(
                    iter.next().unwrap().unwrap(),
                    Frame::Ack {
                        largest: first_range,
                        delay: 63,
                        first_range,
                        ranges: &[],
                        range_count: 0
                    }
                );
                assert!(iter.next().is_none());
            }
        }
    }

    #[test]
    fn a_single_range_ack_round_trips() {
        let mut out = Vec::new();
        put_ack(&mut out, &[(0, 0)], 0);
        let f = frames(&out);
        let Frame::Ack {
            largest,
            first_range,
            ranges,
            ..
        } = f[0]
        else {
            panic!("expected an ACK");
        };
        let got: Vec<_> = AckRanges::new(largest, first_range, ranges).collect();
        assert_eq!(got, vec![(0, 0)]);
    }

    /// An ACK with ECN counts has three more varints the decoder has to step
    /// over, or every frame after it is garbage
    #[test]
    fn ecn_counts_are_stepped_over() {
        let mut buf = vec![ACK_ECN as u8];
        put_varint(&mut buf, 5); // largest
        put_varint(&mut buf, 0); // delay
        put_varint(&mut buf, 0); // range count
        put_varint(&mut buf, 0); // first range
        put_varint(&mut buf, 1); // ect0
        put_varint(&mut buf, 2); // ect1
        put_varint(&mut buf, 3); // ce
        buf.push(PING as u8);
        assert_eq!(frames(&buf).len(), 2, "the PING after the ACK must survive");
        assert_eq!(frames(&buf)[1], Frame::Ping);
    }

    #[test]
    fn connection_close_carries_its_reason() {
        let mut out = Vec::new();
        put_close(&mut out, 0x100, b"done");
        assert_eq!(
            frames(&out),
            vec![Frame::Close {
                app: true,
                error: 0x100,
                reason: b"done",
            }]
        );
    }

    #[test]
    fn a_transport_close_round_trips_with_no_reason() {
        let mut out = Vec::new();
        put_transport_close(&mut out, APPLICATION_ERROR);
        out.push(PING as u8);
        let f = frames(&out);
        assert_eq!(
            f[0],
            Frame::Close {
                app: false,
                error: APPLICATION_ERROR,
                reason: b"",
            }
        );
        assert_eq!(f[1], Frame::Ping, "the frame type field was written");
    }

    /// The transport-level close has an extra field the application one does
    /// not, and mixing them up desynchronises the rest of the packet
    #[test]
    fn a_transport_close_has_one_more_field() {
        let mut buf = vec![CONNECTION_CLOSE_QUIC as u8];
        put_varint(&mut buf, 0x0a); // error
        put_varint(&mut buf, 0x06); // the frame type at fault
        put_varint(&mut buf, 2); // reason length
        buf.extend_from_slice(b"no");
        buf.push(PING as u8);
        let f = frames(&buf);
        assert_eq!(
            f[0],
            Frame::Close {
                app: false,
                error: 0x0a,
                reason: b"no",
            }
        );
        assert_eq!(f[1], Frame::Ping);
    }

    #[test]
    fn new_connection_id_is_parsed_whole() {
        let mut buf = vec![NEW_CONNECTION_ID as u8];
        put_varint(&mut buf, 3); // sequence
        put_varint(&mut buf, 1); // retire prior to
        buf.push(4); // CID length
        buf.extend_from_slice(&[9, 9, 9, 9]);
        buf.extend_from_slice(&[7u8; 16]); // stateless reset token
        buf.push(PING as u8);
        let f = frames(&buf);
        assert_eq!(
            f[0],
            Frame::NewConnectionId {
                seq: 3,
                retire_prior_to: 1,
                cid: &[9, 9, 9, 9],
                reset_token: &[7u8; 16],
            }
        );
        assert_eq!(f[1], Frame::Ping, "the frame after it must still parse");
    }

    #[test]
    fn reset_stream_round_trips() {
        let mut out = Vec::new();
        put_reset_stream(&mut out, 8, 0x10c, 1234);
        assert_eq!(
            frames(&out),
            vec![Frame::ResetStream {
                id: 8,
                error: 0x10c,
                final_size: 1234,
            }]
        );
    }

    #[test]
    fn retire_connection_id_round_trips() {
        let mut out = Vec::new();
        put_retire_connection_id(&mut out, 3);
        assert_eq!(frames(&out), vec![Frame::RetireConnectionId(3)]);
    }

    #[test]
    fn oversized_connection_ids_are_rejected() {
        let mut buf = vec![NEW_CONNECTION_ID as u8];
        put_varint(&mut buf, 0);
        put_varint(&mut buf, 0);
        buf.push(21); // one past what RFC 9000 allows
        buf.extend_from_slice(&[0u8; 21 + 16]);
        assert!(Iter::new(&buf).next().unwrap().is_err());
    }

    #[test]
    fn truncated_frames_are_rejected() {
        // A CRYPTO frame claiming more data than the packet holds
        let mut buf = vec![CRYPTO as u8];
        put_varint(&mut buf, 0);
        put_varint(&mut buf, 100);
        buf.extend_from_slice(b"short");
        assert!(Iter::new(&buf).next().unwrap().is_err());
    }

    #[test]
    fn an_unknown_frame_type_is_an_error() {
        // 0x3f is not assigned; a peer sending one is doing something we
        // cannot safely guess at
        assert!(Iter::new(&[0x3f]).next().unwrap().is_err());
    }

    #[test]
    fn parsing_stops_after_an_error() {
        let mut buf = vec![0x3f];
        buf.push(PING as u8);
        let all: Vec<_> = Iter::new(&buf).collect();
        assert_eq!(all.len(), 1, "frames are not self-delimiting");
    }

    /// RFC 9000 Section 13.2.1: everything but ACK, PADDING and
    /// CONNECTION_CLOSE makes the peer send an acknowledgement
    #[test]
    fn ack_eliciting_is_classified_by_the_spec() {
        assert!(!Frame::Padding.ack_eliciting());
        assert!(
            !Frame::Ack {
                largest: 0,
                delay: 0,
                first_range: 0,
                ranges: &[],
                range_count: 0,
            }
            .ack_eliciting()
        );
        assert!(
            !Frame::Close {
                app: true,
                error: 0,
                reason: &[],
            }
            .ack_eliciting()
        );
        assert!(Frame::Ping.ack_eliciting());
        assert!(Frame::HandshakeDone.ack_eliciting());
        assert!(
            Frame::Stream {
                id: 0,
                offset: 0,
                fin: false,
                data: &[],
            }
            .ack_eliciting()
        );
    }

    #[test]
    fn flow_control_frames_round_trip() {
        let mut out = Vec::new();
        put_max_data(&mut out, 1 << 30);
        put_max_stream_data(&mut out, 4, 1 << 20);
        put_max_streams(&mut out, true, 100);
        put_max_streams(&mut out, false, 200);
        assert_eq!(
            frames(&out),
            vec![
                Frame::MaxData(1 << 30),
                Frame::MaxStreamData {
                    id: 4,
                    limit: 1 << 20
                },
                Frame::MaxStreams {
                    uni: true,
                    limit: 100
                },
                Frame::MaxStreams {
                    uni: false,
                    limit: 200
                },
            ]
        );
    }

    #[test]
    fn path_challenge_is_answered_with_the_same_bytes() {
        let mut buf = vec![PATH_CHALLENGE as u8];
        buf.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let f = frames(&buf);
        assert_eq!(f[0], Frame::PathChallenge(&[1, 2, 3, 4, 5, 6, 7, 8]));
        let mut out = Vec::new();
        put_path_response(&mut out, &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(
            frames(&out),
            vec![Frame::PathResponse(&[1, 2, 3, 4, 5, 6, 7, 8])]
        );
    }

    /// Every frame the peer can send has to at least parse, or one of them
    /// arriving mid-connection takes the whole thing down
    #[test]
    fn the_frames_a_server_may_send_all_parse() {
        let mut buf = Vec::new();
        buf.push(HANDSHAKE_DONE as u8);
        put_varint(&mut buf, NEW_TOKEN);
        put_varint(&mut buf, 3);
        buf.extend_from_slice(b"tok");
        put_varint(&mut buf, RESET_STREAM);
        put_varint(&mut buf, 4);
        put_varint(&mut buf, 1);
        put_varint(&mut buf, 9);
        put_varint(&mut buf, STOP_SENDING);
        put_varint(&mut buf, 4);
        put_varint(&mut buf, 2);
        put_varint(&mut buf, RETIRE_CONNECTION_ID);
        put_varint(&mut buf, 1);
        put_varint(&mut buf, DATA_BLOCKED);
        put_varint(&mut buf, 10);
        put_varint(&mut buf, STREAM_DATA_BLOCKED);
        put_varint(&mut buf, 4);
        put_varint(&mut buf, 10);
        put_varint(&mut buf, STREAMS_BLOCKED_UNI);
        put_varint(&mut buf, 3);
        let f = frames(&buf);
        assert_eq!(f.len(), 8, "got {f:?}");
        assert_eq!(f[0], Frame::HandshakeDone);
        assert_eq!(f[1], Frame::NewToken);
    }
}
