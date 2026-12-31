//! Streams and flow control (RFC 9000 Sections 2, 3 and 4)
//!
//! Shaped around what a benchmark client does: it opens a bidirectional
//! stream per request, writes the whole request at once, and reads a response
//! that almost always arrives in order. So the send side keeps one contiguous
//! buffer rather than a rope, and the receive side has a fast path that
//! appends in-order data straight through and only sorts when a datagram
//! actually arrives out of order.

use anyhow::Result;

#[cfg(test)]
#[path = "send_buffer_tests.rs"]
mod send_buffer_tests;

#[cfg(test)]
#[path = "receive_limit_tests.rs"]
mod receive_limit_tests;

/// How much buffer a pooled stream keeps hold of. Requests are tens of bytes
/// and most responses are small, so this covers the common case; a stream that
/// carried a large body gives the rest back rather than keeping it for a
/// connection's lifetime.
const POOLED_CAPACITY: usize = 4096;

/// Whether a stream carries data in one or both directions
/// (RFC 9000 Section 2.1)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dir {
    Bi,
    Uni,
}

pub const fn stream_dir(id: u64) -> Dir {
    if id & 0x2 == 0 { Dir::Bi } else { Dir::Uni }
}

pub const fn is_client_initiated(id: u64) -> bool {
    id & 0x1 == 0
}

/// The nth stream a client opens in the given direction
pub const fn client_stream_id(dir: Dir, n: u64) -> u64 {
    match dir {
        Dir::Bi => n * 4,
        Dir::Uni => n * 4 + 2,
    }
}

/// One end of a stream we write to
#[derive(Default)]
pub struct SendStream {
    /// Written bytes; the live suffix starts at `buf_start` / `base_offset`.
    buf: Vec<u8>,
    /// End of the accepted prefix in the connection’s immutable request.
    /// Owned and shared bytes are mutually exclusive.
    shared_len: usize,
    /// Acknowledged prefix retained until an append can reclaim it cheaply.
    buf_start: usize,
    /// Stream offset of `buf[buf_start]`
    base_offset: u64,
    /// How much of the live suffix has been put into a packet at least once
    sent: usize,
    // Allocated only after a loss or a gap in acknowledged bytes.
    ranges: Option<Box<SendRanges>>,
    /// The peer's MAX_STREAM_DATA for this stream
    limit: u64,
    fin: bool,
    /// The FIN has been put into a packet
    fin_sent: bool,
    /// And acknowledged, which with the data before it is what ends the
    /// stream (RFC 9000 Section 3.1)
    fin_acked: bool,
    /// The peer asked for no more (STOP_SENDING), and nothing more goes:
    /// not the rest of the data, not a resend, not the FIN
    reset: bool,
    /// The RESET_STREAM has been acknowledged, which is the other way a
    /// stream ends
    reset_acked: bool,
}

#[derive(Default)]
struct SendRanges {
    /// Offsets the peer has not acknowledged and that need sending again,
    /// as (start, end) relative to `base_offset`
    lost: smallvec::SmallVec<[(usize, usize); 1]>,
    /// Acknowledged runs beyond `base_offset`, in absolute stream offsets.
    /// Sorted, disjoint and nonadjacent. In-order ACKs never allocate here.
    acked: smallvec::SmallVec<[(u64, u64); 1]>,
}

impl SendRanges {
    fn acknowledge_lost(&mut self, start: usize, end: usize) {
        let mut i = 0;
        while i < self.lost.len() {
            let (lo, hi) = self.lost[i];
            if hi <= start || lo >= end {
                i += 1;
            } else if lo < start {
                self.lost[i].1 = start;
                if hi > end {
                    self.lost.insert(i + 1, (end, hi));
                    i += 1;
                }
                i += 1;
            } else if hi > end {
                self.lost[i].0 = end;
                i += 1;
            } else {
                self.lost.remove(i);
            }
        }
        self.lost.sort_unstable();
    }
}

impl SendStream {
    fn lost(&self) -> &[(usize, usize)] {
        self.ranges.as_ref().map_or(&[], |r| &r.lost)
    }

    #[cfg(test)]
    fn acked(&self) -> &[(u64, u64)] {
        self.ranges.as_ref().map_or(&[], |r| &r.acked)
    }

    /// Start a new stream in the same allocation, preserving only a bounded
    /// payload buffer. Recovery state belongs to the old stream ID.
    pub(super) fn reinitialize(&mut self, limit: u64) {
        self.buf.clear();
        self.shared_len = 0;
        self.buf.shrink_to(POOLED_CAPACITY);
        self.buf_start = 0;
        self.base_offset = 0;
        self.sent = 0;
        self.ranges = None;
        self.limit = limit;
        self.fin = false;
        self.fin_sent = false;
        self.fin_acked = false;
        self.reset = false;
        self.reset_acked = false;
    }

    pub fn new(limit: u64) -> Self {
        Self {
            limit,
            ..Default::default()
        }
    }

    fn buffered_end(&self) -> usize {
        self.buf.len() + self.shared_len
    }

    /// Accept as much of the next request suffix as flow control permits.
    /// Keep the absolute end across ACKs so a later grant resumes in place.
    pub(super) fn share(&mut self, remaining: usize) -> usize {
        debug_assert!(self.buf.is_empty());
        let n = self.writable().min(remaining as u64) as usize;
        self.shared_len += n;
        n
    }

    pub(super) fn resume(&mut self, request: &[u8], data: &[u8]) -> usize {
        if self.buf.is_empty()
            && self.base_offset == self.buf_start as u64
            && request
                .get(self.shared_len..)
                .is_some_and(|tail| std::ptr::eq(tail, data))
        {
            return self.share(data.len());
        }
        // A caller appending different bytes must retain the unacknowledged
        // prefix for retransmission, even when it switches to owned storage.
        if self.shared_len != 0 {
            self.buf
                .extend_from_slice(&request[self.buf_start..self.shared_len]);
            self.buf_start = 0;
            self.shared_len = 0;
        }
        self.write(data)
    }

    /// How many bytes flow control still allows
    pub fn writable(&self) -> u64 {
        if self.reset {
            return 0;
        }
        self.limit
            .saturating_sub(self.base_offset + (self.buffered_end() - self.buf_start) as u64)
    }

    pub fn write(&mut self, data: &[u8]) -> usize {
        if self.shared_len != 0 {
            return 0;
        }
        let room = self.writable().min(data.len() as u64) as usize;
        // Move at most as many bytes as have been released since the last
        // compaction. Reclaiming on every ACK (or every append to a full Vec)
        // makes packet-sized progress through a large body quadratic.
        let live = self.buffered_end() - self.buf_start;
        if room != 0 && self.buf_start != 0 && self.buf_start >= live {
            self.buf.copy_within(self.buf_start.., 0);
            self.buf.truncate(live);
            self.buf_start = 0;
        }
        self.buf.extend_from_slice(&data[..room]);
        room
    }

    pub fn finish(&mut self) {
        self.fin = true;
    }

    pub fn set_limit(&mut self, limit: u64) {
        self.limit = self.limit.max(limit);
    }

    /// Whether `next_send` would produce anything, without borrowing the data
    pub fn has_pending(&self) -> bool {
        !self.reset
            && (!self.lost().is_empty()
                || self.buffered_end() - self.buf_start > self.sent
                || (self.fin && !self.fin_sent))
    }

    /// Commit the first transmission of a complete shared request. The
    /// caller emits exactly one STREAM frame and charges its full length.
    #[inline]
    pub(super) fn try_send_whole(&mut self, len: usize, room: usize, credit: u64) -> bool {
        if len == 0
            || len > room
            || len as u64 > credit
            || self.shared_len != len
            || !self.fin
            || self.buf_start != 0
            || self.sent != 0
        {
            return false;
        }
        // Reset clears shared_len. Lost bytes are below the send frontier.
        debug_assert!(!self.reset && self.lost().is_empty() && self.base_offset == 0);
        self.sent = len;
        self.fin_sent = true;
        true
    }

    /// Retransmissions use packet room but no new connection credit. Only
    /// previously unsent bytes are limited by `credit` (RFC 9000 Section 4.1).
    pub fn next_send(&self, max: usize, credit: u64) -> Option<(u64, &[u8], bool)> {
        self.next_send_with(max, credit, &[])
    }

    #[inline(always)]
    pub(super) fn next_send_with<'a>(
        &'a self,
        max: usize,
        credit: u64,
        request: &'a [u8],
    ) -> Option<(u64, &'a [u8], bool)> {
        if self.reset {
            return None;
        }
        let buf = if self.shared_len != 0 {
            &request[self.buf_start..self.shared_len]
        } else {
            &self.buf[self.buf_start..]
        };
        if let Some(&(start, end)) = self.lost().first() {
            if max == 0 {
                return None;
            }
            let end = start + (end - start).min(max);
            return Some((self.base_offset + start as u64, &buf[start..end], false));
        }
        let max = (max as u64).min(credit) as usize;
        let end = self.sent + (buf.len() - self.sent).min(max);
        if end > self.sent {
            let fin = self.fin && end == buf.len();
            return Some((
                self.base_offset + self.sent as u64,
                &buf[self.sent..end],
                fin,
            ));
        }
        // Nothing left but the FIN itself. Only once the data is all sent:
        // a FIN sits at the end of the buffer, so sending one while bytes are
        // still unsent would tell the peer the stream ends at an offset this
        // end has not written to it yet
        if self.fin && !self.fin_sent && self.sent >= buf.len() {
            return Some((self.base_offset + buf.len() as u64, &[], true));
        }
        None
    }

    /// Record that `len` bytes from `offset` went into a packet
    ///
    /// Returns how many of them were sent for the first time. That, not
    /// the length of the frame, is what counts against the connection's
    /// flow control window (RFC 9000 Section 4.1): a lost run sent again
    /// covers offsets the peer already accounted for. Counting it a second
    /// time is what made shb believe Caddy's window was spent at a third
    /// of it, on a path that dropped datagrams, and wait for a MAX_DATA
    /// the server had no reason to send.
    pub fn on_sent(&mut self, offset: u64, len: usize, fin: bool) -> usize {
        let start = (offset - self.base_offset) as usize;
        // Lost ranges only cover bytes below the send frontier.
        // A frame starting at the frontier spends exactly len bytes of credit.
        if start == self.sent {
            self.sent += len;
            self.fin_sent |= fin;
            return len;
        }
        let mut new = 0;
        if let Some(ranges) = &mut self.ranges
            && let Some(pos) = ranges
                .lost
                .iter()
                .position(|&(s, e)| s == start && e > start)
        {
            let (s, e) = ranges.lost[pos];
            if s + len >= e {
                ranges.lost.remove(pos);
            } else {
                ranges.lost[pos] = (s + len, e);
            }
        } else if len > 0 {
            // A frame carrying no data must not move the mark: the FIN's
            // offset is the end of the buffer, and treating that as sent
            // would strand every byte before it
            let end = start + len;
            new = end.saturating_sub(self.sent);
            self.sent = self.sent.max(end);
        }
        if fin {
            self.fin_sent = true;
        }
        new
    }

    /// Everything has been put in a packet at least once, the FIN included.
    /// A peer that has answered has seen all of it, so a stream in this
    /// state has nothing left that is worth a RESET_STREAM.
    pub fn fully_sent(&self) -> bool {
        self.fin && self.fin_sent && self.sent >= self.buffered_end() - self.buf_start
    }

    /// The peer has acknowledged everything, the FIN or the RESET_STREAM
    /// included, so there is nothing left to send again and nothing the
    /// peer can still ask about
    pub fn is_settled(&self) -> bool {
        if self.reset {
            self.reset_acked
        } else {
            self.fin && self.fin_acked && self.buf_start == self.buffered_end()
        }
    }

    pub fn on_reset_acked(&mut self) {
        self.reset_acked = true;
    }

    /// Remember the acknowledged run and release any now-contiguous prefix.
    #[inline]
    pub fn on_acked(&mut self, offset: u64, len: usize, fin: bool) {
        if self.reset {
            return;
        }
        if fin {
            self.fin_acked = true;
            self.fin_sent = true;
            // A single STREAM frame covered the entire shared request.
            // Its ACK also supersedes any queued retransmissions.
            if offset == 0 && len == self.shared_len && len != 0 {
                self.buf_start = len;
                self.base_offset = len as u64;
                self.sent = 0;
                self.ranges = None;
                return;
            }
        }
        self.acknowledge_range(offset, len);
    }

    // Keep range merging and retransmission bookkeeping out of the
    // common path where one ACK covers the entire request.
    #[inline(never)]
    fn acknowledge_range(&mut self, offset: u64, len: usize) {
        let mut end = offset + len as u64;
        if len == 0 || end <= self.base_offset {
            return;
        }
        // SentPackets removes an acknowledged packet. A sparse run will not
        // get another callback when the earlier gap closes, so retain it here.
        if offset <= self.base_offset {
            if let Some(ranges) = &mut self.ranges {
                let mut consumed = 0;
                for &(start, stop) in &ranges.acked {
                    if start > end {
                        break;
                    }
                    end = end.max(stop);
                    consumed += 1;
                }
                ranges.acked.drain(..consumed);
            }
            let drop = (end - self.base_offset) as usize;
            let drop = drop.min(self.buffered_end() - self.buf_start);
            self.buf_start += drop;
            if self.shared_len == 0 && self.buf_start == self.buf.len() {
                self.buf.clear();
                self.buf_start = 0;
            }
            self.base_offset += drop as u64;
            self.sent = self.sent.saturating_sub(drop);
            if let Some(ranges) = &mut self.ranges {
                for r in &mut ranges.lost {
                    r.0 = r.0.saturating_sub(drop);
                    r.1 = r.1.saturating_sub(drop);
                }
                ranges.lost.retain(|r| r.1 > r.0);
            }
        } else {
            let ranges = self.ranges.get_or_insert_default();
            let first = ranges.acked.partition_point(|&(_, stop)| stop < offset);
            let mut last = first;
            let mut start = offset;
            while let Some(&(lo, hi)) = ranges.acked.get(last) {
                if lo > end {
                    break;
                }
                start = start.min(lo);
                end = end.max(hi);
                last += 1;
            }
            if first == last {
                ranges.acked.insert(first, (start, end));
            } else {
                ranges.acked[first] = (start, end);
                ranges.acked.drain(first + 1..last);
            }
            // An original packet may arrive after its retransmission was
            // queued. Remove the acknowledged bytes from every queued copy.
            ranges.acknowledge_lost(
                (start - self.base_offset) as usize,
                (end - self.base_offset) as usize,
            );
        }
    }

    /// The packet carrying this run was declared lost
    pub fn on_lost(&mut self, offset: u64, len: usize, fin: bool) {
        if self.reset {
            return;
        }
        // The FIN is not data and is not covered by base_offset, so it has to
        // be reconsidered even when every byte in the packet was already
        // acknowledged - an empty stream whose lost FIN is never sent again
        // leaves the peer waiting for an end that never comes
        if fin && !self.fin_acked {
            self.fin_sent = false;
        }
        if offset + len as u64 <= self.base_offset {
            return;
        }
        let mut start = offset.max(self.base_offset);
        // The prefix might have been acknowledged since this packet was
        // sent. Clip the original absolute end as well as the start, or a
        // late loss can incorrectly classify fresh bytes as retransmissions.
        let end = (offset + len as u64)
            .min(self.base_offset + self.sent.min(self.buffered_end() - self.buf_start) as u64);
        if end <= start {
            return;
        }
        let ranges = self.ranges.get_or_insert_default();
        for &(lo, hi) in &ranges.acked {
            if lo >= end {
                break;
            }
            if hi <= start {
                continue;
            }
            if lo > start {
                ranges.lost.push((
                    (start - self.base_offset) as usize,
                    (lo - self.base_offset) as usize,
                ));
            }
            start = start.max(hi);
        }
        if end > start {
            ranges.lost.push((
                (start - self.base_offset) as usize,
                (end - self.base_offset) as usize,
            ));
        }
        ranges.lost.sort_unstable();
    }

    /// STOP_SENDING: the peer does not want the rest, so drop it and say
    /// where the stream ends - the final size RESET_STREAM has to carry,
    /// which is everything put on the wire so far (RFC 9000 Section 4.5)
    pub fn reset(&mut self) -> u64 {
        self.reset = true;
        self.buf.clear();
        self.shared_len = 0;
        self.buf_start = 0;
        self.ranges = None;
        self.base_offset + self.sent as u64
    }

    pub fn is_reset(&self) -> bool {
        self.reset
    }
}

/// A receive error that must be reported as a QUIC transport close.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecvError {
    FlowControl,
    StreamLimit,
    FinalSize,
    FrameEncoding,
}

impl RecvError {
    pub fn code(self) -> u64 {
        match self {
            Self::FlowControl => 0x03,
            Self::StreamLimit => 0x04,
            Self::FinalSize => 0x06,
            Self::FrameEncoding => 0x07,
        }
    }
}

impl std::fmt::Display for RecvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::FlowControl => "the peer exceeded a receive flow control limit",
            Self::StreamLimit => "the peer exceeded an incoming stream count limit",
            Self::FinalSize => "stream data disagrees with its final size",
            Self::FrameEncoding => "stream offset exceeds the QUIC maximum",
        })
    }
}

impl std::error::Error for RecvError {}

/// One end of a stream we read from
pub struct RecvStream {
    /// Highest accepted end offset, including gaps. Once FIN or RESET
    /// fixes the final size, check_end prevents this offset from advancing.
    received: u64,
    size_known: bool,
    /// The most the peer may send on this stream, as last told
    max_data: u64,
    /// Stream offset of the next byte the application will see
    read_offset: u64,
    // Direct delivery never needs reassembly storage.
    buffers: Option<Box<Reassembly>>,
}

#[derive(Default)]
struct Reassembly {
    /// Contiguous data from `read_offset` that the application has not taken.
    /// Only ever appended to and taken whole, so a Vec beats a VecDeque: both
    /// halves of the operation become a memcpy.
    ready: Vec<u8>,
    /// Data that arrived early, sorted by offset. Pop the contiguous prefix
    /// without shifting every later fragment; only sort an out-of-order append.
    pending: std::collections::VecDeque<(u64, Vec<u8>)>,
}

impl Default for RecvStream {
    /// CRYPTO reassembly has no stream flow control. Application streams use
    /// `new` or `with_buf` with their advertised transport-parameter limit.
    fn default() -> Self {
        Self::new(u64::MAX)
    }
}

impl RecvStream {
    /// Start on an existing buffer. `window` is the per-stream limit
    /// advertised in the transport parameters.
    pub fn with_buf(window: u64, mut ready: Vec<u8>) -> Self {
        ready.clear();
        ready.shrink_to(POOLED_CAPACITY);
        Self {
            buffers: (ready.capacity() != 0).then(|| {
                Box::new(Reassembly {
                    ready,
                    pending: std::collections::VecDeque::new(),
                })
            }),
            read_offset: 0,
            size_known: false,
            received: 0,
            max_data: window,
        }
    }

    /// Reset offsets, final size and flow control before reusing a receive
    /// stream. Drop out-of-order payloads immediately when it is retired.
    pub(super) fn reinitialize(&mut self, window: u64) {
        if let Some(buffers) = &mut self.buffers {
            buffers.ready.clear();
            buffers.ready.shrink_to(POOLED_CAPACITY);
            buffers.pending = std::collections::VecDeque::new();
        }
        self.read_offset = 0;
        self.size_known = false;
        self.received = 0;
        self.max_data = window;
    }

    pub fn new(window: u64) -> Self {
        Self::with_buf(window, Vec::new())
    }

    /// Whether the peer is within half a window of the limit it was given.
    /// A limit raised only once it is reached would stall the stream for a
    /// round trip each time; raised at the halfway mark, the new one is
    /// there before the old one runs out. Nothing is owed once the end is
    /// known (RFC 9000 Section 13.3).
    pub fn wants_credit(&self, window: u64) -> bool {
        !self.size_known() && self.read_offset + window / 2 >= self.max_data
    }

    /// Raise the limit to a window past what has been read, and say what
    /// it is now so that it can be sent
    pub fn grant(&mut self, window: u64) -> u64 {
        self.max_data = self.max_data.max(self.read_offset + window);
        self.max_data
    }

    /// Take a STREAM frame. Returns how many new bytes of stream this covered,
    /// which is what counts against the flow control window.
    pub fn push(&mut self, offset: u64, data: &[u8], fin: bool) -> Result<u64, RecvError> {
        self.push_with_credit(offset, data, fin, u64::MAX)
    }

    /// Validate both advertised limits before copying any payload or changing
    /// the final size. Gaps spend credit, but overlaps and duplicates do not.
    pub fn push_with_credit(
        &mut self,
        offset: u64,
        data: &[u8],
        fin: bool,
        connection_credit: u64,
    ) -> Result<u64, RecvError> {
        self.push_direct(offset, data, fin, connection_credit, |_| false)
    }

    /// Reconstruct a previously validated direct delivery for a late
    /// duplicate, RESET_STREAM or read. Its bytes were already charged.
    pub(super) fn restore_delivered(&mut self, len: u16) {
        self.received = u64::from(len);
        self.read_offset = self.received;
        self.size_known = true;
    }

    /// Only offer new, contiguous bytes after checking both credit limits.
    /// Overlaps and gaps always use the reassembly path.
    pub fn push_direct(
        &mut self,
        offset: u64,
        data: &[u8],
        fin: bool,
        connection_credit: u64,
        deliver: impl FnOnce(&[u8]) -> bool,
    ) -> Result<u64, RecvError> {
        let end = offset
            .checked_add(data.len() as u64)
            .filter(|end| *end < (1 << 62))
            .ok_or(RecvError::FrameEncoding)?;
        let new = self.check_end(end, fin, connection_credit)?;
        if fin {
            self.size_known = true;
        }
        self.received = self.received.max(end);
        if offset == self.read_offset
            && self
                .buffers
                .as_ref()
                .is_none_or(|b| b.ready.is_empty() && b.pending.is_empty())
            && !data.is_empty()
            && deliver(data)
        {
            self.read_offset = end;
            return Ok(new);
        }

        if !data.is_empty() {
            self.buffers
                .get_or_insert_default()
                .insert(self.read_offset, offset, data);
        }
        Ok(new)
    }

    /// Show the application everything contiguous that is ready, in place
    ///
    /// Consumed only if `f` succeeds. Handing over a slice rather than filling
    /// a buffer saves a copy of every response body.
    pub fn consume(&mut self, f: impl FnOnce(&[u8]) -> Result<()>) -> Result<usize> {
        let Some(buffers) = self.buffers.as_mut() else {
            return Ok(0);
        };
        if buffers.ready.is_empty() {
            return Ok(0);
        }
        f(&buffers.ready)?;
        let n = buffers.ready.len();
        buffers.ready.clear();
        self.read_offset += n as u64;
        Ok(n)
    }

    /// The peer has said where the stream ends, so no more credit is owed
    /// on it (RFC 9000 Section 13.3)
    pub fn size_known(&self) -> bool {
        self.size_known
    }

    pub fn is_finished(&self) -> bool {
        self.size_known
            && self.read_offset + self.buffers.as_ref().map_or(0, |b| b.ready.len()) as u64
                >= self.received
    }

    pub fn has_data(&self) -> bool {
        self.buffers.as_ref().is_some_and(|b| !b.ready.is_empty())
    }

    fn check_end(
        &self,
        end: u64,
        final_size: bool,
        connection_credit: u64,
    ) -> Result<u64, RecvError> {
        if (self.size_known && end > self.received) || (final_size && end < self.received) {
            return Err(RecvError::FinalSize);
        }
        let new = end.saturating_sub(self.received);
        if end > self.max_data || new > connection_credit {
            return Err(RecvError::FlowControl);
        }
        Ok(new)
    }

    /// RESET consumes the declared final size even when its data never arrived.
    /// Return only the increase so retransmitted resets cannot spend it twice.
    pub fn reset(&mut self, final_size: u64, connection_credit: u64) -> Result<u64, RecvError> {
        let new = self.check_end(final_size, true, connection_credit)?;
        self.size_known = true;
        self.received = final_size;
        Ok(new)
    }
}

impl Reassembly {
    #[inline(never)]
    fn insert(&mut self, read_offset: u64, offset: u64, data: &[u8]) {
        if offset <= read_offset + self.ready.len() as u64 {
            // In order, or overlapping what we already have: the common case,
            // and it costs one extend
            let skip = (read_offset + self.ready.len() as u64 - offset) as usize;
            if skip < data.len() {
                self.ready.extend_from_slice(&data[skip..]);
            }
            self.drain_pending(read_offset);
        } else {
            let sorted = self.pending.back().is_none_or(|(last, _)| *last <= offset);
            self.pending.push_back((offset, data.to_vec()));
            if !sorted {
                self.pending
                    .make_contiguous()
                    .sort_unstable_by_key(|(o, _)| *o);
            }
        }
    }

    /// Move anything that has become contiguous out of `pending`
    fn drain_pending(&mut self, read_offset: u64) {
        while let Some((offset, _)) = self.pending.front() {
            let head = read_offset + self.ready.len() as u64;
            if *offset > head {
                break;
            }
            let (offset, data) = self.pending.pop_front().unwrap();
            let skip = (head - offset) as usize;
            if skip < data.len() {
                self.ready.extend_from_slice(&data[skip..]);
            }
        }
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_fin_does_not_go_out_ahead_of_the_data_it_ends() {
        // A packet with only enough room for a frame header leaves no budget
        // for data. The FIN sits at the end of the buffer, so sending it here
        // would tell the peer the stream ends at an offset nothing has been
        // written to - and marking that offset as sent strands every byte
        // before it, leaving the peer waiting for a body that never comes.
        let mut s = SendStream::new(1 << 20);
        assert_eq!(s.write(b"GET / HTTP/3 request.."), 22);
        s.finish();

        assert_eq!(s.next_send(0, u64::MAX), None);
        assert!(s.has_pending());

        let (offset, data, fin) = s.next_send(1200, u64::MAX).expect("the data is still owed");
        assert_eq!((offset, data.len(), fin), (0, 22, true));
    }

    #[test]
    fn an_empty_frame_never_marks_unsent_bytes_as_sent() {
        let mut s = SendStream::new(1 << 20);
        s.write(b"twenty-two bytes here!");
        s.finish();
        // As if a zero-length frame had gone out at the end of the buffer
        s.on_sent(22, 0, true);
        let (offset, data, _) = s.next_send(1200, u64::MAX).expect("the body is still owed");
        assert_eq!((offset, data.len()), (0, 22));
    }
    use super::*;

    fn read_all(r: &mut RecvStream) -> Vec<u8> {
        let mut out = Vec::new();
        r.consume(|data| {
            out.extend_from_slice(data);
            Ok(())
        })
        .unwrap();
        out
    }

    #[test]
    fn stream_ids_follow_the_spec() {
        // RFC 9000 Table 1: the two low bits are initiator and direction
        assert_eq!(client_stream_id(Dir::Bi, 0), 0);
        assert_eq!(client_stream_id(Dir::Bi, 1), 4);
        assert_eq!(client_stream_id(Dir::Uni, 0), 2);
        assert_eq!(client_stream_id(Dir::Uni, 1), 6);
        assert_eq!(stream_dir(0), Dir::Bi);
        assert_eq!(stream_dir(2), Dir::Uni);
        assert_eq!(stream_dir(3), Dir::Uni);
        assert!(is_client_initiated(4));
        assert!(!is_client_initiated(3), "a server-initiated uni stream");
    }

    #[test]
    fn direct_delivery_checks_credit_and_never_replays_consumed_bytes() {
        let mut r = RecvStream::default();
        assert!(r.push_direct(0, b"abc", true, 2, |_| panic!()).is_err());
        assert_eq!(
            r.push_direct(0, b"abc", false, 3, |data| data == b"abc")
                .unwrap(),
            3
        );
        assert!(!r.has_data());
        assert_eq!(r.push_direct(0, b"abc", false, 0, |_| panic!()).unwrap(), 0);
        r.push_direct(5, b"f", true, 3, |_| panic!()).unwrap();
        r.push_direct(2, b"cde", false, 0, |_| panic!()).unwrap();
        assert_eq!(read_all(&mut r), b"def");
        assert!(r.is_finished());
    }

    #[test]
    fn in_order_data_goes_straight_through() {
        let mut r = RecvStream::default();
        assert_eq!(r.push(0, b"hello ", false).unwrap(), 6);
        assert_eq!(r.push(6, b"world", true).unwrap(), 5);
        assert_eq!(read_all(&mut r), b"hello world");
        assert!(r.is_finished());
    }

    #[test]
    fn pending_queue_preserves_vec_reassembly_across_drains_and_insertions() {
        fn reference(
            ready: &mut Vec<u8>,
            pending: &mut Vec<(u64, Vec<u8>)>,
            read_offset: u64,
            offset: u64,
            data: &[u8],
        ) {
            if offset <= read_offset + ready.len() as u64 {
                let skip = (read_offset + ready.len() as u64 - offset) as usize;
                if skip < data.len() {
                    ready.extend_from_slice(&data[skip..]);
                }
                while let Some((offset, _)) = pending.first() {
                    let head = read_offset + ready.len() as u64;
                    if *offset > head {
                        break;
                    }
                    let (offset, data) = pending.remove(0);
                    let skip = (head - offset) as usize;
                    if skip < data.len() {
                        ready.extend_from_slice(&data[skip..]);
                    }
                }
            } else {
                pending.push((offset, data.to_vec()));
                pending.sort_unstable_by_key(|(o, _)| *o);
            }
        }
        for seed in [1_u64, 0x1234, 0x5eed] {
            let mut r = Reassembly::default();
            let mut ready = Vec::new();
            let mut pending = Vec::new();
            let mut read_offset = 0;
            let mut rng = seed;
            for step in 0..4096 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let head = read_offset + ready.len() as u64;
                let offset = match step % 8 {
                    0 => head,
                    1 => head.saturating_sub(3),
                    2 => head + 512,
                    3 => head + 512, // duplicate or overlapping span
                    _ => head + rng % 1024,
                };
                let len = (rng >> 16) as usize % 128 + 1;
                let data = (offset..offset + len as u64)
                    .map(|i| (i * 31 + i / 7) as u8)
                    .collect::<Vec<_>>();
                reference(&mut ready, &mut pending, read_offset, offset, &data);
                r.insert(read_offset, offset, &data);
                assert_eq!(r.ready, ready, "seed {seed}, step {step}");
                assert!(
                    r.pending.iter().eq(pending.iter()),
                    "seed {seed}, step {step}"
                );
                if step % 5 == 0 {
                    read_offset += ready.len() as u64;
                    r.ready.clear();
                    ready.clear();
                }
            }
        }
    }

    #[test]
    fn out_of_order_data_is_reassembled() {
        let mut r = RecvStream::default();
        r.push(6, b"world", true).unwrap();
        assert!(!r.has_data(), "nothing is contiguous yet");
        r.push(0, b"hello ", false).unwrap();
        assert_eq!(read_all(&mut r), b"hello world");
        assert!(r.is_finished());
    }

    /// Three chunks arriving backwards, which is the case the fast path has
    /// to fall out of and still get right
    #[test]
    fn reassembly_handles_a_full_reversal() {
        let mut r = RecvStream::default();
        r.push(8, b"cccc", true).unwrap();
        r.push(4, b"bbbb", false).unwrap();
        r.push(0, b"aaaa", false).unwrap();
        assert_eq!(read_all(&mut r), b"aaaabbbbcccc");
        assert!(r.is_finished());
    }

    /// A peer may resend data we already have; it must not appear twice
    #[test]
    fn duplicate_and_overlapping_data_is_absorbed() {
        let mut r = RecvStream::default();
        r.push(0, b"abcdef", false).unwrap();
        assert_eq!(r.push(0, b"abcdef", false).unwrap(), 0, "nothing new");
        assert_eq!(r.push(3, b"defghi", false).unwrap(), 3, "three new bytes");
        assert_eq!(read_all(&mut r), b"abcdefghi");
    }

    #[test]
    fn reading_twice_continues_where_it_left_off() {
        let mut r = RecvStream::default();
        r.push(0, b"aaa", false).unwrap();
        assert_eq!(read_all(&mut r), b"aaa");
        r.push(3, b"bbb", true).unwrap();
        assert_eq!(read_all(&mut r), b"bbb");
        assert!(r.is_finished());
    }

    #[test]
    fn a_changed_final_size_is_rejected() {
        let mut r = RecvStream::default();
        r.push(0, b"abc", true).unwrap();
        assert!(r.push(0, b"abcdef", true).is_err());
    }

    #[test]
    fn data_past_the_final_size_is_rejected() {
        let mut r = RecvStream::default();
        r.push(0, b"abc", true).unwrap();
        assert!(r.push(3, b"more", false).is_err());
    }

    #[test]
    fn a_reset_disagreeing_with_the_data_is_rejected() {
        let mut r = RecvStream::default();
        r.push(0, b"abcde", true).unwrap();
        assert!(r.reset(99, u64::MAX).is_err());
        assert!(r.reset(5, u64::MAX).is_ok());
    }

    #[test]
    fn writing_is_capped_by_the_peers_limit() {
        let mut s = SendStream::new(4);
        assert_eq!(s.write(b"abcdefgh"), 4, "only four bytes are allowed");
        assert_eq!(s.writable(), 0);
        s.set_limit(8);
        assert_eq!(s.write(b"efgh"), 4);
    }

    /// MAX_STREAM_DATA can arrive out of order, and a smaller one must not
    /// claw back credit already granted
    #[test]
    fn the_limit_only_ever_grows() {
        let mut s = SendStream::new(10);
        s.set_limit(4);
        assert_eq!(s.writable(), 10);
    }

    #[test]
    fn sending_walks_the_buffer_then_the_fin() {
        let mut s = SendStream::new(100);
        s.write(b"abcdef");
        s.finish();
        let (off, data, fin) = s.next_send(4, u64::MAX).unwrap();
        assert_eq!((off, data, fin), (0, &b"abcd"[..], false));
        s.on_sent(off, data.len(), fin);
        let (off, data, fin) = s.next_send(4, u64::MAX).unwrap();
        assert_eq!((off, data, fin), (4, &b"ef"[..], true));
        s.on_sent(off, data.len(), fin);
        assert!(s.next_send(4, u64::MAX).is_none(), "nothing left to send");
        s.on_acked(0, 6, true);
        assert!(
            s.next_send(4, u64::MAX).is_none(),
            "and nothing comes back after the ack"
        );
    }

    /// An empty stream still has to send its FIN
    #[test]
    fn an_empty_stream_sends_its_fin() {
        let mut s = SendStream::new(100);
        s.finish();
        let (off, data, fin) = s.next_send(1200, u64::MAX).unwrap();
        assert_eq!((off, data.len(), fin), (0, 0, true));
        s.on_sent(off, 0, true);
        assert!(s.next_send(1200, u64::MAX).is_none());
    }

    /// Lost data goes out again before anything new, because the peer is
    /// already blocked on it
    #[test]
    fn retransmissions_come_first() {
        let mut s = SendStream::new(100);
        s.write(b"aaaabbbb");
        let (off, data, fin) = s.next_send(4, u64::MAX).unwrap();
        s.on_sent(off, data.len(), fin);
        let (off2, data2, fin2) = s.next_send(4, u64::MAX).unwrap();
        s.on_sent(off2, data2.len(), fin2);
        assert!(s.next_send(4, u64::MAX).is_none());

        s.on_lost(0, 4, false);
        let (off, data, _) = s.next_send(4, u64::MAX).unwrap();
        assert_eq!((off, data), (0, &b"aaaa"[..]), "the lost run, not new data");
        assert_eq!(
            s.on_sent(off, data.len(), false),
            0,
            "offsets the peer has accounted for already"
        );
    }

    #[test]
    fn late_loss_clips_both_ends_to_previously_sent_bytes() {
        let mut s = SendStream::new(100);
        s.write(b"abcdefNEW");
        assert_eq!(s.on_sent(0, 6, false), 6);
        s.on_acked(0, 3, false);
        // A copy of the original packet is declared lost after a shorter
        // retransmission has already acknowledged its prefix.
        s.on_lost(0, 6, false);
        let (off, data, fin) = s.next_send(100, u64::MAX).unwrap();
        assert_eq!((off, data, fin), (3, &b"def"[..], false));
        assert_eq!(s.on_sent(off, data.len(), fin), 0);
        assert_eq!(s.next_send(100, 0), None, "NEW needs fresh credit");
        assert_eq!(s.next_send(100, 1), Some((6, &b"N"[..], false)));
    }

    #[test]
    fn retransmission_room_and_fresh_credit_are_independent() {
        for credit in [0, 1, 3, 100, u64::MAX] {
            let mut s = SendStream::new(100);
            s.write(b"abcdefNEW");
            s.finish();
            assert_eq!(s.on_sent(0, 6, false), 6);
            s.on_lost(0, 6, false);
            assert!(s.next_send(0, credit).is_none(), "no empty retries");
            for (off, want) in [(0, &b"abc"[..]), (3, &b"def"[..])] {
                let (offset, data, fin) = s.next_send(3, credit).unwrap();
                assert_eq!((offset, data, fin), (off, want, false));
                assert_eq!(s.on_sent(offset, data.len(), fin), 0);
            }
            let fresh = s.next_send(usize::MAX, credit);
            let len = credit.min(3) as usize;
            assert_eq!(fresh, (len > 0).then_some((6, &b"NEW"[..len], len == 3)));
        }
    }

    #[test]
    fn duplicate_loss_and_late_acks_never_spend_new_credit() {
        let mut s = SendStream::new(100);
        s.write(b"abcdefNEW");
        s.on_sent(0, 6, false);
        s.on_lost(0, 6, false);
        s.on_lost(0, 6, false);
        let (offset, data, fin) = s.next_send(3, 0).unwrap();
        assert_eq!(s.on_sent(offset, data.len(), fin), 0);
        s.on_acked(0, 3, false);
        s.on_acked(0, 3, false);
        s.on_acked(3, 3, false);
        // Loss of either old copy after both ACKs cannot resurrect the data.
        s.on_lost(0, 6, false);
        assert_eq!(s.next_send(1200, 0), None);
        assert_eq!(s.next_send(1200, 1), Some((6, &b"N"[..], false)));
    }

    #[test]
    fn fin_only_needs_no_connection_credit() {
        let mut s = SendStream::new(100);
        s.write(b"abc");
        s.finish();
        s.on_sent(0, 3, true);
        s.on_lost(0, 3, true);
        let (off, data, fin) = s.next_send(3, 0).unwrap();
        assert_eq!((off, data, fin), (0, &b"abc"[..], false));
        assert_eq!(s.on_sent(off, data.len(), fin), 0);
        assert_eq!(s.next_send(0, 0), Some((3, &b""[..], true)));
        assert_eq!(s.on_sent(3, 0, true), 0);
        s.on_acked(0, 3, true);
        assert!(s.is_settled());
    }

    /// Only bytes at offsets never sent before count against the
    /// connection's window
    #[test]
    fn only_new_offsets_count_as_sent() {
        let mut s = SendStream::new(100);
        s.write(b"aaaabbbbcc");
        s.finish();
        let (off, data, fin) = s.next_send(4, u64::MAX).unwrap();
        assert_eq!(s.on_sent(off, data.len(), fin), 4);
        let (off, data, fin) = s.next_send(100, u64::MAX).unwrap();
        assert_eq!((off, data.len(), fin), (4, 6, true));
        assert_eq!(s.on_sent(off, data.len(), fin), 6);
        assert_eq!(s.on_sent(10, 0, true), 0, "a bare FIN carries nothing");
    }

    /// A lost FIN has to be sent again too, or the peer waits forever
    #[test]
    fn a_lost_fin_is_sent_again() {
        let mut s = SendStream::new(100);
        s.finish();
        let (off, _, _) = s.next_send(10, u64::MAX).unwrap();
        s.on_sent(off, 0, true);
        assert!(s.next_send(10, u64::MAX).is_none());
        s.on_lost(0, 0, true);
        let (_, _, fin) = s.next_send(10, u64::MAX).unwrap();
        assert!(fin);
    }

    /// After STOP_SENDING nothing more may go on the stream: not the rest
    /// of the data, not a lost run sent again, and not a FIN - which, with
    /// the buffer cleared, would have gone out at an offset below data the
    /// peer already had
    #[test]
    fn a_reset_stream_sends_nothing_more() {
        let mut s = SendStream::new(1000);
        s.write(&[b'x'; 40]);
        s.finish();
        let (off, data, fin) = s.next_send(10, u64::MAX).unwrap();
        s.on_sent(off, data.len(), fin);
        assert_eq!(s.reset(), 10, "the final size is what went out");
        assert!(!s.has_pending());
        assert!(s.next_send(1000, u64::MAX).is_none());
        assert_eq!(s.write(b"more"), 0, "nothing more is taken");
        s.on_lost(0, 10, false);
        assert!(
            s.next_send(1000, u64::MAX).is_none(),
            "and nothing is sent again"
        );
        assert!(s.is_reset());
    }

    #[test]
    fn acknowledged_data_is_released() {
        let mut s = SendStream::new(1000);
        s.write(&[b'x'; 500]);
        let (off, data, fin) = s.next_send(500, u64::MAX).unwrap();
        s.on_sent(off, data.len(), fin);
        s.on_acked(0, 200, false);
        // The released prefix must not be resent, and the rest still can be
        s.on_lost(200, 300, false);
        let (off, data, _) = s.next_send(1000, u64::MAX).unwrap();
        assert_eq!(off, 200);
        assert_eq!(data.len(), 300);
    }

    /// Acknowledging a run that was already dropped must not shift anything
    #[test]
    fn a_late_acknowledgement_of_released_data_is_ignored() {
        let mut s = SendStream::new(1000);
        s.write(b"abcdef");
        s.on_acked(0, 3, false);
        s.on_acked(0, 3, false);
        let (off, data, _) = s.next_send(100, u64::MAX).unwrap();
        assert_eq!((off, data), (3, &b"def"[..]));
    }
}
