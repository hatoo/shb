//! HTTP/2 client connection for a load generator
//!
//! Open streams with pre-encoded headers, track response status and
//! END_STREAM, and update flow-control windows as DATA arrives.
//! The client disables server push in SETTINGS and ignores priorities.
//! The request encoder avoids dynamic indexing but still signals table
//! size reductions requested by the peer.

use crate::clock::Instant;
use crate::inflight::H2Ring;
use anyhow::{Result, bail};

use super::hpack;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// The largest stream id there is: the field is 31 bits with the top one
/// reserved (RFC 9113 Section 5.1.1). Ours are the odd ones, so a connection
/// runs out after a billion requests - eleven hours at thirty thousand a
/// second, which a long run reaches.
const MAX_STREAM_ID: u32 = 0x7fff_ffff;
const FRAME_HEADER_LEN: usize = 9;
/// Bound CONTINUATION carry even when the peer never finishes a field block.
const MAX_HEADER_BLOCK: usize = 1 << 20;

// Frame types
const DATA: u8 = 0x0;
const HEADERS: u8 = 0x1;
const RST_STREAM: u8 = 0x3;
const SETTINGS: u8 = 0x4;
const PING: u8 = 0x6;
const GOAWAY: u8 = 0x7;
const WINDOW_UPDATE: u8 = 0x8;
const CONTINUATION: u8 = 0x9;

// Frame flags
const FLAG_ACK: u8 = 0x1;
const FLAG_END_STREAM: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;
const FLAG_PADDED: u8 = 0x8;
const FLAG_PRIORITY: u8 = 0x20;

/// The RST_STREAM code for a stream the peer would not take on at all
/// (RFC 9113 Section 7); every other code is a stream that went wrong
const REFUSED_STREAM: u32 = 0x7;

// Settings identifiers
const SETTINGS_HEADER_TABLE_SIZE: u16 = 0x1;
const SETTINGS_ENABLE_PUSH: u16 = 0x2;
const SETTINGS_MAX_CONCURRENT_STREAMS: u16 = 0x3;
const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x4;
const SETTINGS_MAX_FRAME_SIZE: u16 = 0x5;
/// The frame size every peer must accept, and what to assume until it says
/// otherwise (RFC 9113 Section 6.5.2)
const DEFAULT_MAX_FRAME: u32 = 16384;
/// The largest a peer may ask for
const MAX_FRAME_CEILING: u32 = (1 << 24) - 1;

/// Largest window HTTP/2 allows
const MAX_WINDOW: u32 = (1 << 31) - 1;
/// The dynamic table size a peer starts out allowing (RFC 9113 Section 6.5.2)
const DEFAULT_HEADER_TABLE_SIZE: u32 = 4096;
/// How many streams to assume the peer allows until its SETTINGS says
///
/// RFC 9113 Section 6.5.2 makes the initial value unlimited, and taking that
/// literally means opening every stream the run asks for before the peer has
/// said what it will take: the first flight goes out with the client preface,
/// a round trip before its SETTINGS arrives. Servers refuse the excess, and a
/// run of 800 requests at 400 streams came back with 600 of them reset by
/// httpd, h2o and nghttpx alike. Their limit is 100, which is the usual one,
/// and assuming it costs nothing - the real figure arrives a round trip later
/// and the next fill uses it. It stands in for the peer's first SETTINGS and
/// no longer: one that arrives without naming a limit has set none, and the
/// assumption gives way to the unlimited the specification starts from.
const ASSUMED_MAX_CONCURRENT: u32 = 100;
/// Receive-window credit to hand back in one go, once this much has been used
const WINDOW_REFRESH: u32 = 1 << 30;

/// What the worker needs to hear about
#[cfg_attr(test, derive(PartialEq, Eq))]
#[derive(Debug, Clone, Copy)]
pub enum Event {
    /// The response headers arrived; the stream may still be carrying a body
    Status { stream_id: u32, status: u16 },
    /// The response reached END_STREAM at a complete frame boundary
    End {
        stream_id: u32,
        status: u16,
        start: Instant,
    },
    /// The peer gave up, or its response was malformed
    Reset { stream_id: u32 },
    /// The peer never acted on this stream, so the request is not lost: it
    /// can be sent again as if for the first time (RFC 9113 Section 8.7)
    Unprocessed { stream_id: u32 },
    /// No more streams may be opened on this connection
    Goaway,
}

/// Report successful responses separately so workers that only need
/// aggregate statistics can skip constructing and queuing Event::End.
pub trait EventSink {
    fn push(&mut self, event: Event);
    fn end(&mut self, stream_id: u32, status: u16, start: Instant);
}

impl EventSink for Vec<Event> {
    fn push(&mut self, event: Event) {
        Vec::push(self, event);
    }

    fn end(&mut self, stream_id: u32, status: u16, start: Instant) {
        self.push(Event::End {
            stream_id,
            status,
            start,
        });
    }
}

fn frame_header_bytes(len: usize, kind: u8, flags: u8, stream: u32) -> [u8; FRAME_HEADER_LEN] {
    // The 24-bit length and 8-bit type form the first word on the wire.
    let prefix = ((len as u32) << 8) | u32::from(kind);
    let mut header = [0; FRAME_HEADER_LEN];
    header[..4].copy_from_slice(&prefix.to_be_bytes());
    header[4] = flags;
    header[5..].copy_from_slice(&stream.to_be_bytes());
    header
}

/// One worker's HPACK block and a bounded template of complete requests.
/// Each request is one HEADERS frame and optionally one final DATA frame.
pub(super) struct RequestHeaders {
    block: Vec<u8>,
    frames: Vec<u8>,
    body_len: usize,
}

impl RequestHeaders {
    pub(super) fn block(&self) -> &[u8] {
        &self.block
    }

    #[cfg(test)]
    fn new(block: Vec<u8>, parallel: usize) -> Self {
        Self::for_request(block, &[], parallel)
    }

    pub(super) fn for_request(block: Vec<u8>, body: &[u8], parallel: usize) -> Self {
        // Bound the copy source per worker, independent of the stream limit.
        const TEMPLATE_BYTES: usize = 4096;
        let body_len = body.len();
        let mut frames = Vec::new();
        let len = FRAME_HEADER_LEN
            + block.len()
            + if body.is_empty() {
                0
            } else {
                FRAME_HEADER_LEN + body_len
            };
        if parallel > 1 && len <= TEMPLATE_BYTES {
            let flags = if body.is_empty() {
                FLAG_END_HEADERS | FLAG_END_STREAM
            } else {
                FLAG_END_HEADERS
            };
            let prefix = frame_header_bytes(block.len(), HEADERS, flags, 0);
            let count = parallel.min(TEMPLATE_BYTES / len);
            frames.reserve_exact(count * len);
            for _ in 0..count {
                frames.extend_from_slice(&prefix);
                frames.extend_from_slice(&block);
                if !body.is_empty() {
                    frames.extend_from_slice(&frame_header_bytes(
                        body_len,
                        DATA,
                        FLAG_END_STREAM,
                        0,
                    ));
                    frames.extend_from_slice(body);
                }
            }
        }
        Self {
            block,
            frames,
            body_len,
        }
    }
}

/// A stream we have opened and not yet finished
#[derive(Clone, Copy)]
pub(super) struct OpenStream {
    pub(super) start: Instant,
    id: u32,
    /// Request body bytes queued in DATA frames
    sent: usize,
    /// What this stream's flow-control window still allows
    window: i64,
    /// Zero until final response headers arrive.
    status: u16,
    no_body: bool,
}

impl OpenStream {
    fn new(id: u32, start: Instant, window: u32, no_body: bool) -> Self {
        Self {
            start,
            id,
            sent: 0,
            window: window as i64,
            status: 0,
            no_body,
        }
    }

    // Body eligibility is fixed once the final status arrives. Reject the
    // first nonempty DATA on a bodyless response, even before END_STREAM.
    fn accepts_data(&self, content_len: usize) -> bool {
        self.status != 0 && (!self.no_body || content_len == 0)
    }
}

/// Ordered requests with all body bytes queued share one initial state per send. The first
/// operation needing individual state expands the outstanding batches into
/// the ring. Keep using the ring until all those requests have finished.
pub(super) struct OpenStreams {
    ring: H2Ring<OpenStream>,
    batches: std::collections::VecDeque<Batch>,
    batched: usize,
}

struct Batch {
    first: OpenStream,
    count: usize,
}

impl Batch {
    fn stream(&self, index: usize) -> OpenStream {
        OpenStream {
            id: self.first.id + 2 * index as u32,
            ..self.first
        }
    }

    fn expand(self, ring: &mut H2Ring<OpenStream>) {
        ring.extend_streams(
            u64::from(self.first.id),
            (0..self.count).map(|i| self.stream(i)),
        );
    }
}

/// Progress through the consecutive response pairs in one receive.
enum ResponseCursor {
    Batch {
        next: u32,
        end: u32,
        start: Instant,
        no_body: bool,
    },
    Ring(usize),
}

impl OpenStreams {
    pub(super) fn len(&self) -> usize {
        self.batched + self.ring.len()
    }

    pub(super) fn clear(&mut self) {
        self.batched = 0;
        self.batches.clear();
        self.ring.clear();
    }

    fn append(&mut self, first: OpenStream, count: usize) {
        let batch = Batch { first, count };
        if self.ring.is_empty() {
            self.batches.push_back(batch);
            self.batched += count;
        } else {
            batch.expand(&mut self.ring);
        }
    }

    // A final HEADERS can consume the first request in a shared batch
    // without materializing the rest of its streams. A batch has no response
    // state yet; non-final or out-of-order headers still expand the ring.
    fn complete_first_batch(&mut self, stream: u32) -> Option<Instant> {
        let batch = self.batches.front_mut()?;
        if batch.first.id != stream {
            return None;
        }
        let start = batch.first.start;
        self.batched -= 1;
        batch.count -= 1;
        if batch.count == 0 {
            self.batches.pop_front();
        } else {
            batch.first.id += 2;
        }
        Some(start)
    }

    fn individual(&mut self) -> &mut H2Ring<OpenStream> {
        if self.batched != 0 {
            for batch in self.batches.drain(..) {
                batch.expand(&mut self.ring);
            }
            self.batched = 0;
        }
        &mut self.ring
    }

    pub(super) fn slot(&self, mut index: usize) -> Option<OpenStream> {
        for batch in &self.batches {
            if index < batch.count {
                return Some(batch.stream(index));
            }
            index -= batch.count;
        }
        self.ring.slot(index).copied()
    }

    fn cursor(&self) -> ResponseCursor {
        match self.batches.front() {
            Some(batch) => ResponseCursor::Batch {
                next: batch.first.id,
                end: batch.first.id + 2 * batch.count as u32,
                start: batch.first.start,
                no_body: batch.first.no_body,
            },
            None => ResponseCursor::Ring(0),
        }
    }

    #[inline(always)]
    fn ordered(
        &mut self,
        stream: u32,
        cursor: &mut ResponseCursor,
    ) -> Option<(u16, bool, Instant)> {
        match cursor {
            ResponseCursor::Batch {
                next,
                end,
                start,
                no_body,
            } => {
                if *next != stream {
                    return None;
                }
                let result = (0, *no_body, *start);
                *next += 2;
                if *next == *end {
                    self.batched -= self.batches.pop_front().unwrap().count;
                    *cursor = self.cursor();
                }
                Some(result)
            }
            ResponseCursor::Ring(retired) => {
                let s = self.ring.slot(*retired).filter(|s| s.id == stream)?;
                *retired += 1;
                Some((s.status, s.no_body, s.start))
            }
        }
    }

    // A partial batch remains at the front until the paired run ends.
    // Both fallback paths switch to individual stream state.
    fn commit(&mut self, cursor: &mut ResponseCursor) {
        match std::mem::replace(cursor, ResponseCursor::Ring(0)) {
            ResponseCursor::Batch { next, .. } => {
                let batch = self.batches.front_mut().unwrap();
                let completed = ((next - batch.first.id) / 2) as usize;
                batch.first.id = next;
                batch.count -= completed;
                self.batched -= completed;
            }
            ResponseCursor::Ring(n) => self.ring.retire_prefix(n),
        }
    }

    fn iter_mut(&mut self) -> impl Iterator<Item = &mut OpenStream> {
        self.individual().iter_mut()
    }

    pub(super) fn get_mut(&mut self, id: u64) -> Option<&mut OpenStream> {
        self.individual().get_mut(id)
    }

    pub(super) fn take(&mut self, id: u64) -> Option<OpenStream> {
        self.individual().take(id)
    }

    pub(super) fn slot_count(&self) -> usize {
        self.batched + self.ring.slot_count()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[cfg(test)]
    pub(super) fn iter(&self) -> impl Iterator<Item = OpenStream> + '_ {
        (0..self.slot_count()).filter_map(|i| self.slot(i))
    }
}

struct DataTail {
    stream: u32,
    flags: u8,
    len: u16,
    remaining: u16,
}

pub struct Connection<D = ()> {
    /// Bytes waiting to be written to the socket
    out: Vec<u8>,
    /// The last send buffer. Only its reusable HEADERS prefix remains in the vector.
    spare: Vec<u8>,
    /// Bytes of repeated HEADERS at the start of out and the one outstanding send.
    batch_prefix: usize,
    sending_prefix: usize,
    /// A partial frame carried over from an earlier receive
    pending: Vec<u8>,
    // Unpadded DATA needs only its length. Keep the header until the
    // last byte arrives so neither credit nor END_STREAM is issued early.
    data_tail: Option<DataTail>,
    /// Header block fragments of a HEADERS still awaiting END_HEADERS
    header_block: Vec<u8>,
    decoder: hpack::ResponseDecoder<D>,
    /// Stream awaiting CONTINUATION, or zero when no field block is pending.
    /// The first fragment may be empty, so the buffer length is not its state.
    header_stream: u32,
    /// Whether the HEADERS starting that block had END_STREAM set
    header_end_stream: bool,
    /// Next client stream id (odd, ascending)
    next_id: u32,
    /// The streams opened and not yet finished. Identity matters: a server
    /// that answers without reading the request body follows the response with
    /// RST_STREAM, and that arrives after the stream has already ended.
    /// Retiring by count would take the slot of whichever stream happens to be
    /// open instead, and that stream's own end would then be dropped.
    pub(super) open: OpenStreams,
    /// The peer's SETTINGS_MAX_CONCURRENT_STREAMS
    max_concurrent: u32,
    /// Whether `max_concurrent` is still the assumption rather than the
    /// peer's word, which its first SETTINGS gives - by naming a figure, or
    /// by naming none
    max_concurrent_assumed: bool,
    /// A body stalled on flow control during the last write or scan.
    pending_bodies: bool,
    /// Our remaining connection-level send credit
    send_window: i64,
    /// The peer's SETTINGS_INITIAL_WINDOW_SIZE, the credit each new stream gets
    peer_initial_window: u32,
    /// The peer's SETTINGS_MAX_FRAME_SIZE. A header block or body larger than
    /// this has to be split, or the peer answers with FRAME_SIZE_ERROR
    peer_max_frame: u32,
    /// Bytes received against the connection window since the last update
    recv_consumed: u32,
    /// The dynamic table our encoder is entitled to, as far as the peer
    /// knows. Nothing is ever put in it, but the peer's decoder cannot know
    /// that: when its SETTINGS_HEADER_TABLE_SIZE drops below this it expects
    /// the next header block to open by shrinking the table to fit (RFC 7541
    /// Section 4.2), and nghttp2 rejects the block if it does not
    table_size: u32,
    /// A shrink the peer is owed, to go at the start of the next header block
    table_size_update: Option<u32>,
    /// A GOAWAY has been received
    goaway: bool,
    /// The peer's preface - its first SETTINGS - has arrived. Until it has,
    /// nothing else may (RFC 9113 Section 3.4).
    peer_preface_seen: bool,
    /// Every request on this connection has the same method.
    is_head: bool,
    /// Header status events are useful only when the caller records tracing.
    emit_status: bool,
}

#[cfg(test)]
impl Connection {
    pub fn new() -> Self {
        Self::with_table()
    }
}

impl<D: hpack::Table> Connection<D> {
    #[cfg(test)]
    pub(super) fn mock_open(&mut self, id: u64, start: Instant) {
        self.open.individual().push(
            id,
            OpenStream {
                id: id as u32,
                start,
                sent: 0,
                window: 0,
                status: 0,
                no_body: false,
            },
        );
    }

    pub(super) fn with_table() -> Self {
        Connection {
            out: Vec::with_capacity(4096),
            spare: Vec::new(),
            batch_prefix: 0,
            sending_prefix: 0,
            pending: Vec::new(),
            data_tail: None,
            header_block: Vec::new(),
            decoder: hpack::ResponseDecoder::new(),
            header_stream: 0,
            header_end_stream: false,
            next_id: 1,
            open: OpenStreams {
                ring: H2Ring::new(),
                batches: Default::default(),
                batched: 0,
            },
            max_concurrent: ASSUMED_MAX_CONCURRENT,
            max_concurrent_assumed: true,
            pending_bodies: false,
            send_window: 65535,
            peer_initial_window: 65535,
            peer_max_frame: DEFAULT_MAX_FRAME,
            recv_consumed: 0,
            table_size: DEFAULT_HEADER_TABLE_SIZE,
            table_size_update: None,
            goaway: false,
            peer_preface_seen: false,
            is_head: false,
            emit_status: true,
        }
    }

    /// Status events are only consumed by request tracing. Keep them enabled
    /// by default for callers that inspect the complete protocol event stream.
    pub fn set_status_events(&mut self, enabled: bool) {
        self.emit_status = enabled;
    }

    /// Configure HEAD response semantics before opening any streams.
    pub fn set_head_request(&mut self) {
        self.is_head = true;
    }

    /// Queue the client preface, our settings and the connection window bump
    ///
    /// In front of anything already queued. The peer may have spoken first:
    /// TLS 1.3 lets a server send its SETTINGS along with its Finished,
    /// before the client's Finished has reached it, so over TLS the frames
    /// that complete the handshake can carry the server preface too, and its
    /// acknowledgement is queued before this is called. Jetty and AWS's load
    /// balancer both do this, and both closed the connection when the ACK
    /// arrived where the preface should be.
    pub fn initiate(&mut self) {
        self.batch_prefix = 0;
        let peer_drew = std::mem::take(&mut self.out);
        self.out.extend_from_slice(PREFACE);
        let settings: [(u16, u32); 3] = [
            (SETTINGS_HEADER_TABLE_SIZE, D::SIZE),
            (SETTINGS_ENABLE_PUSH, 0),
            (SETTINGS_INITIAL_WINDOW_SIZE, MAX_WINDOW),
        ];
        self.frame_header(6 * settings.len(), SETTINGS, 0, 0);
        for (id, value) in settings {
            self.out.extend_from_slice(&id.to_be_bytes());
            self.out.extend_from_slice(&value.to_be_bytes());
        }
        // The connection window starts at 65535 whatever SETTINGS say, so
        // raise it once rather than trickling updates back
        self.window_update(0, MAX_WINDOW - 65535);
        self.out.extend_from_slice(&peer_drew);
    }

    pub(super) fn stream_limit(&self, parallel: usize) -> usize {
        parallel.min(self.max_concurrent as usize)
    }

    /// Whether another stream may be opened right now
    pub fn can_open(&self) -> bool {
        !self.goaway
            && !self.stream_ids_exhausted()
            && (self.open.len() as u32) < self.max_concurrent
    }

    /// No id is left to hand out, so this connection cannot carry another
    /// request. RFC 9113 Section 5.1.1: open a new one.
    pub fn stream_ids_exhausted(&self) -> bool {
        self.next_id > MAX_STREAM_ID
    }

    #[cfg(test)]
    pub fn start_stream(&mut self, block: &[u8], body: &[u8]) -> Option<u32> {
        self.start_stream_with(block, body, |_| Instant::ZERO)
    }

    /// Emit complete requests in one reservation. None asks
    /// the caller to use the general path, including HPACK size updates.
    pub(super) fn start_batch(
        &mut self,
        headers: &RequestHeaders,
        parallel: usize,
        remaining: u64,
    ) -> Option<usize> {
        if headers.frames.is_empty()
            || self.table_size_update.is_some()
            || headers.block.len() > self.peer_max_frame as usize
        {
            return None;
        }
        let head_len = FRAME_HEADER_LEN + headers.block.len();
        if !self.can_open() {
            return Some(0);
        }
        let ids = (MAX_STREAM_ID - self.next_id) / 2 + 1;
        let slots = self.stream_limit(parallel).saturating_sub(self.open.len());
        let count = slots.min(remaining.min(u64::from(ids)) as usize);
        if count < 2 {
            return None;
        }
        // A template fits in 4 KiB, below the minimum peer frame size.
        // Fall back before changing any state if even one body would split.
        let body = headers.body_len;
        let len = if body == 0 {
            head_len
        } else {
            let total = body.checked_mul(count)?;
            if self.pending_bodies
                || body > self.peer_initial_window as usize
                || total > self.send_window.max(0) as usize
            {
                return None;
            }
            head_len + FRAME_HEADER_LEN + body
        };
        let bytes = len.checked_mul(count)?;
        let offset = self.out.len();
        if body == 0 && offset == 0 {
            self.batch_prefix = bytes;
            // A recycled batch contains copies of a single frame. Check the
            // first one except for its ID before reusing any of its bytes.
            if self.spare.len() >= len
                && self.spare[..5] == headers.frames[..5]
                && self.spare[FRAME_HEADER_LEN..len] == headers.block
            {
                std::mem::swap(&mut self.out, &mut self.spare);
                self.out.truncate(bytes);
            }
        }
        let reused = self.out.len() - offset;
        let mut left = bytes - reused;
        self.out.reserve(left);
        let start = Instant::now();
        // Both sizes are multiples of len, so the last copy ends on a
        // frame boundary even when only part of the template is needed.
        while left > headers.frames.len() {
            self.out.extend_from_slice(&headers.frames);
            left -= headers.frames.len();
        }
        self.out.extend_from_slice(&headers.frames[..left]);
        let mut id = self.next_id;
        let window = self.peer_initial_window;
        let no_body = self.is_head;
        if body != 0 {
            let mut first = OpenStream::new(id, start, window, no_body);
            first.sent = body;
            first.window -= body as i64;
            self.send_window -= (body * count) as i64;
            self.open.append(first, count);
            for request in self.out[offset..].chunks_exact_mut(len) {
                request[5..9].copy_from_slice(&id.to_be_bytes());
                request[head_len + 5..head_len + 9].copy_from_slice(&id.to_be_bytes());
                id += 2;
            }
            self.next_id = id;
            return Some(count);
        }
        // Unroll the strided ID writes so several frames share one loop branch.
        const GROUP: usize = 8;
        let mut groups = self.out[offset..].chunks_exact_mut(len * GROUP);
        self.open
            .append(OpenStream::new(id, start, window, no_body), count);
        for group in &mut groups {
            for i in 0..GROUP {
                let pos = i * len + 5;
                group[pos..pos + 4].copy_from_slice(&id.to_be_bytes());
                id += 2;
            }
        }
        for dst in groups.into_remainder().chunks_exact_mut(len) {
            dst[5..9].copy_from_slice(&id.to_be_bytes());
            id += 2;
        }
        self.next_id = id;
        Some(count)
    }

    /// Claim the stream only once we know it can open, and store the
    /// returned timestamp as part of the initial stream state.
    #[inline(always)]
    pub(super) fn start_stream_with(
        &mut self,
        block: &[u8],
        body: &[u8],
        claim: impl FnOnce(u32) -> Instant,
    ) -> Option<u32> {
        if !self.can_open() {
            return None;
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(2);
        let end_stream = if body.is_empty() { FLAG_END_STREAM } else { 0 };
        let max = self.peer_max_frame as usize;

        // Most requests fit one HEADERS frame and owe no HPACK size update.
        // Avoid the prefix/splitting loop for that common case.
        if self.table_size_update.is_none() && block.len() <= max {
            self.out.reserve(FRAME_HEADER_LEN + block.len());
            self.frame_header(block.len(), HEADERS, FLAG_END_HEADERS | end_stream, id);
            // Two fixed-size copies cover a short block. Overlapping bytes
            // are written twice with the same value.
            if (16..=32).contains(&block.len()) {
                use std::mem::MaybeUninit;
                let head = block.first_chunk::<16>().unwrap();
                let tail = block.last_chunk::<16>().unwrap();
                let dst = &mut self.out.spare_capacity_mut()[..block.len()];
                dst[..16].copy_from_slice(&head.map(MaybeUninit::new));
                dst[block.len() - 16..].copy_from_slice(&tail.map(MaybeUninit::new));
                // SAFETY: for lengths 16..=32 the writes cover every byte of
                // dst, which was sliced from the vector's spare capacity.
                unsafe { self.out.set_len(self.out.len() + block.len()) };
            } else {
                self.out.extend_from_slice(block);
            }
        } else {
            self.write_split_headers(block, id, end_stream, max);
        }

        self.open.individual().push(
            id as u64,
            OpenStream::new(id, claim(id), self.peer_initial_window, self.is_head),
        );
        if !body.is_empty() {
            self.write_body(self.open.slot_count() - 1, body);
        }
        Some(id)
    }

    // A table size update precedes the block and counts toward the frame limit.
    #[inline(never)]
    fn write_split_headers(&mut self, block: &[u8], id: u32, end_stream: u8, max: usize) {
        let (prefix, prefix_len) = self
            .table_size_update
            .take()
            .map(hpack::size_update_bytes)
            .unwrap_or(([0; 6], 0));
        let total = prefix_len + block.len();
        let mut pos = 0;
        loop {
            let end = (pos + max).min(total);
            let first = pos == 0;
            let flags = if end == total { FLAG_END_HEADERS } else { 0 }
                | if first { end_stream } else { 0 };
            self.out.reserve(FRAME_HEADER_LEN + end - pos);
            self.frame_header(
                end - pos,
                if first { HEADERS } else { CONTINUATION },
                flags,
                id,
            );
            if pos < prefix_len {
                self.out
                    .extend_from_slice(&prefix[pos..end.min(prefix_len)]);
            }
            if end > prefix_len {
                self.out
                    .extend_from_slice(&block[pos.saturating_sub(prefix_len)..end - prefix_len]);
            }
            if end == total {
                break;
            }
            pos = end;
        }
    }

    /// Send more of `body` on every stream a window has unblocked
    ///
    /// Called after reading from the socket, since that is where WINDOW_UPDATE
    /// arrives. A body larger than a window used to mean the request was never
    /// started at all, and nothing ever started it later: the run stopped with
    /// no error and no end.
    pub fn pump_bodies(&mut self, body: &[u8]) {
        if body.is_empty() || !self.pending_bodies || self.send_window <= 0 {
            return;
        }
        // A reset can leave the hint set. One scan clears it unless a live
        // stream still needs more credit.
        self.pending_bodies = false;
        for pos in 0..self.open.slot_count() {
            self.write_body(pos, body);
        }
    }

    /// Write what the connection window, the stream's window and the frame
    /// size between them allow. END_STREAM rides on the frame that finishes
    /// the body, so a body that leaves in pieces still ends exactly once.
    fn write_body(&mut self, pos: usize, body: &[u8]) {
        let max = self.peer_max_frame as usize;
        loop {
            // A hole: the stream in this slot has already finished
            let Some(s) = self.open.slot(pos) else {
                return;
            };
            let (id, sent, stream_window) = (s.id, s.sent, s.window);
            if sent >= body.len() {
                return;
            }
            let allowed = self.send_window.min(stream_window).max(0) as usize;
            let n = (body.len() - sent).min(max).min(allowed);
            if n == 0 {
                self.pending_bodies = true;
                return;
            }
            let flags = if sent + n == body.len() {
                FLAG_END_STREAM
            } else {
                0
            };
            self.frame_header(n, DATA, flags, id);
            self.out.extend_from_slice(&body[sent..sent + n]);
            let Some(s) = self.open.individual().slot_mut(pos) else {
                return;
            };
            s.sent += n;
            s.window -= n as i64;
            self.send_window -= n as i64;
        }
    }

    /// Take everything queued for the socket
    pub fn take_output(&mut self) -> Option<Vec<u8>> {
        if self.out.is_empty() {
            None
        } else {
            // Leave whatever came back from the last send in its place, so the
            // requests written between now and the next flush go into a buffer
            // that is already the size they need
            self.sending_prefix = std::mem::take(&mut self.batch_prefix);
            self.spare.clear();
            Some(std::mem::replace(
                &mut self.out,
                std::mem::take(&mut self.spare),
            ))
        }
    }

    /// Take back a buffer that has finished sending. Handing it to the sender
    /// left `out` empty, and allocating that back per flush was the largest
    /// single allocation the run made.
    pub fn recycle(&mut self, mut buf: Vec<u8>) {
        let prefix = std::mem::take(&mut self.sending_prefix);
        if buf.capacity() > self.spare.capacity() {
            buf.truncate(prefix);
            self.spare = buf;
        }
    }

    /// Queue a GOAWAY, so a clean teardown is not logged as an error by the peer
    ///
    /// The last stream id is the highest one the *peer* opened that we will
    /// still act on (RFC 9113 Section 6.8), not the highest of ours. Push is
    /// off, so the peer never opened one and the field is 0 - what curl and
    /// h2load send. Naming our own last stream put an odd id there, and
    /// nghttp2 logged a protocol error for every session shb closed.
    pub fn send_goaway(&mut self) {
        self.frame_header(8, GOAWAY, 0, 0);
        self.out.extend_from_slice(&0u32.to_be_bytes());
        self.out.extend_from_slice(&0u32.to_be_bytes());
    }

    fn frame_header(&mut self, len: usize, kind: u8, flags: u8, stream: u32) {
        let header = frame_header_bytes(len, kind, flags, stream);
        self.out.extend_from_slice(&header);
    }

    fn window_update(&mut self, stream: u32, increment: u32) {
        self.frame_header(4, WINDOW_UPDATE, 0, stream);
        self.out.extend_from_slice(&increment.to_be_bytes());
    }

    /// Parse received bytes and report each event to the sink.
    pub fn feed(&mut self, mut data: &[u8], events: &mut impl EventSink) -> Result<()> {
        if !self.pending.is_empty() {
            if self.pending.len() >= FRAME_HEADER_LEN {
                // A retained complete header was already validated by run().
                // Incomplete unpadded DATA took data_tail instead, so this
                // pending frame needs the whole payload before dispatch.
                let len = ((self.pending[0] as usize) << 16)
                    | ((self.pending[1] as usize) << 8)
                    | self.pending[2] as usize;
                let missing = FRAME_HEADER_LEN + len - self.pending.len();
                let n = missing.min(data.len());
                self.pending.extend_from_slice(&data[..n]);
                if n < missing {
                    return Ok(());
                }
                data = &data[n..];
                let mut buf = std::mem::take(&mut self.pending);
                let used = self.run(&buf, events)?;
                debug_assert_eq!(used, buf.len());
                buf.clear();
                self.pending = buf;
            } else {
                let mut buf = std::mem::take(&mut self.pending);
                let n = (FRAME_HEADER_LEN - buf.len()).min(data.len());
                buf.extend_from_slice(&data[..n]);
                data = &data[n..];
                // Validate a newly completed header immediately, including
                // the preface and frame size, before trusting its length.
                let used = self.run(&buf, events)?;
                if used == 0 && buf.len() >= FRAME_HEADER_LEN {
                    let len =
                        ((buf[0] as usize) << 16) | ((buf[1] as usize) << 8) | buf[2] as usize;
                    let missing = FRAME_HEADER_LEN + len - buf.len();
                    let n = missing.min(data.len());
                    buf.extend_from_slice(&data[..n]);
                    data = &data[n..];
                    if n < missing || self.run(&buf, events)? == 0 {
                        self.pending = buf;
                        return Ok(());
                    }
                } else if used == 0 {
                    self.pending = buf;
                    return Ok(());
                }
                buf.clear();
                self.pending = buf;
            }
        }
        if let Some(tail) = &mut self.data_tail {
            if data.len() < tail.remaining as usize {
                tail.remaining -= data.len() as u16;
                return Ok(());
            }
            let tail = self.data_tail.take().unwrap();
            data = &data[tail.remaining as usize..];
            self.finish_data(
                tail.stream,
                tail.flags,
                tail.len as usize,
                tail.len as usize,
                events,
            );
        }
        let used = self.run(data, events)?;
        self.pending.extend_from_slice(&data[used..]);
        Ok(())
    }

    /// Read as many whole frames from `buf` as possible, returning how many
    /// bytes were consumed
    fn run(&mut self, buf: &[u8], events: &mut impl EventSink) -> Result<usize> {
        // What a server that does not speak HTTP/2 sends back to the preface
        // is an HTTP/1.1 status line, and read as a frame that is 4.7 MB of
        // type 0x54 that never finishes arriving: python -m http.server
        // answered with a 501 and the run ended with every request an error
        // and nothing said. It is recognisable from its first five bytes.
        if !self.peer_preface_seen && buf.starts_with(b"HTTP/") {
            bail!("server answered the HTTP/2 preface with HTTP/1.1; is h2c enabled?");
        }
        let mut remaining = buf;
        loop {
            // A run of complete HEADERS + DATA responses cannot change the
            // preface or CONTINUATION state. Leave the first unmatched frame
            // for the general path, including partial and oversized frames.
            if self.peer_preface_seen && self.header_stream == 0 {
                let mut cursor = self.open.cursor();
                while let Some((h, rest)) = remaining.split_first_chunk::<FRAME_HEADER_LEN>() {
                    if [h[3], h[4]] != [HEADERS, FLAG_END_HEADERS] {
                        break;
                    }
                    let len = (u32::from_be_bytes(*h.first_chunk::<4>().unwrap()) >> 8) as usize;
                    let stream = u32::from_be_bytes(*h.last_chunk::<4>().unwrap()) & MAX_STREAM_ID;
                    if len > DEFAULT_MAX_FRAME as usize || stream == 0 {
                        break;
                    }
                    let Some((block, next)) = rest.split_at_checked(len) else {
                        break;
                    };
                    let Some(n) = self.paired_response(stream, block, next, events, &mut cursor)?
                    else {
                        break;
                    };
                    remaining = &next[n..];
                }
                self.open.commit(&mut cursor);
            }
            let Some((h, rest)) = remaining.split_first_chunk::<FRAME_HEADER_LEN>() else {
                break;
            };
            // The length is the top three bytes of the frame header and the
            // type is the fourth, so one 32-bit load carries both
            let head = u32::from_be_bytes([h[0], h[1], h[2], h[3]]);
            let len = (head >> 8) as usize;
            let kind = head as u8;
            let flags = h[4];
            // Mask the reserved bit after loading the entire stream id.
            let stream = u32::from_be_bytes(*h.last_chunk::<4>().unwrap()) & MAX_STREAM_ID;

            // The server's preface is a SETTINGS frame, and it MUST be the
            // first frame it sends; anything else is a connection error of
            // type PROTOCOL_ERROR (RFC 9113 Section 3.4). Its ACK of ours
            // does not count, which is how nghttp2 reads it too. Judged from
            // the header rather than the whole frame, since what is not a
            // frame at all tends to claim megabytes that never arrive: this
            // python's http.server answers the preface with an HTML page and
            // no status line.
            if !self.peer_preface_seen {
                if kind != SETTINGS || flags & FLAG_ACK != 0 {
                    bail!(
                        "server's first frame is not SETTINGS (type {kind:#x}); is it speaking HTTP/2?"
                    );
                }
                self.peer_preface_seen = true;
            }

            // We do not advertise MAX_FRAME_SIZE, so our receive limit stays
            // at the default. The peer's setting only controls our sends.
            // Check the header before retaining/waiting for an oversized body
            // (RFC 9113 Section 4.2), including for unknown frame types.
            if len > DEFAULT_MAX_FRAME as usize {
                bail!("HTTP/2 frame size {len} exceeds local limit {DEFAULT_MAX_FRAME}");
            }

            let Some((payload, next)) = rest.split_at_checked(len) else {
                if kind == DATA
                    && flags & FLAG_PADDED == 0
                    && stream != 0
                    && self.header_stream == 0
                {
                    // MAX_FRAME_SIZE was checked above and fits in u16.
                    self.data_tail = Some(DataTail {
                        stream,
                        flags,
                        len: len as u16,
                        remaining: (len - rest.len()) as u16,
                    });
                    return Ok(buf.len());
                }
                break;
            };
            remaining = next;

            // A HEADERS awaiting END_HEADERS may only be followed by
            // CONTINUATION on the same stream (RFC 9113 Section 6.10)
            if self.header_stream != 0 && kind != CONTINUATION {
                bail!("frame interleaved with a header block");
            }

            match kind {
                DATA => self.on_data(stream, flags, payload, events)?,
                HEADERS => self.on_headers(stream, flags, payload, events)?,
                CONTINUATION => self.on_continuation(stream, flags, payload, events)?,
                SETTINGS => self.on_settings(flags, payload)?,
                WINDOW_UPDATE => self.on_window_update(stream, payload)?,
                PING => self.on_ping(stream, flags, payload)?,
                RST_STREAM => self.on_rst_stream(stream, payload, events)?,
                GOAWAY => self.on_goaway(payload, events)?,
                // PRIORITY and anything unknown are ignored, as the spec allows
                _ => {}
            }
        }
        Ok(buf.len() - remaining.len())
    }

    fn consume_data(&mut self, len: usize) {
        // The whole frame counts against the connection window, padding included
        self.recv_consumed += len as u32;
        if self.recv_consumed >= WINDOW_REFRESH {
            let credit = self.recv_consumed;
            self.recv_consumed = 0;
            self.window_update(0, credit);
        }
    }

    // A complete final DATA right after HEADERS can retire the stream directly.
    fn paired_response(
        &mut self,
        stream: u32,
        block: &[u8],
        next: &[u8],
        events: &mut impl EventSink,
        cursor: &mut ResponseCursor,
    ) -> Result<Option<usize>> {
        let Some(h) = next.first_chunk::<FRAME_HEADER_LEN>() else {
            return Ok(None);
        };
        let head = u32::from_be_bytes(*h.first_chunk::<4>().unwrap());
        if head as u8 != DATA || h[4] != FLAG_END_STREAM || h[5..] != stream.to_be_bytes() {
            return Ok(None);
        }
        let len = (head >> 8) as usize;
        let end = FRAME_HEADER_LEN + len;
        if len > DEFAULT_MAX_FRAME as usize || end > next.len() {
            return Ok(None);
        }
        // All seven indexed HPACK statuses are valid final responses.
        let status = if let Some(status) = self.decoder.leading_status(block) {
            status
        } else {
            let headers = self.decoder.decode_cached(block);
            let Ok(hpack::ResponseHeaders {
                status: Some(status @ 200..=599),
                malformed: false,
            }) = headers
            else {
                // Commit earlier responses before returning a decode error or
                // applying these headers. Never replay HPACK inserts.
                self.open.commit(cursor);
                self.apply_headers(stream, false, headers?, events);
                return Ok(Some(0));
            };
            status
        };
        // A hole, duplicate or out-of-order ID requires a normal lookup.
        let response = self
            .open
            .ordered(stream, cursor)
            .or_else(|| self.remove_unordered(stream, cursor));
        if let Some((old, no_body, start)) = response {
            if old != 0 {
                // A second final status fails at HEADERS, before DATA credit.
                self.response_error(stream, events);
                self.consume_data(len);
                return Ok(Some(end));
            }
            if self.emit_status {
                events.push(Event::Status {
                    stream_id: stream,
                    status,
                });
            }
            self.consume_data(len);
            if len != 0 && (no_body || matches!(status, 204 | 304)) {
                self.response_error(stream, events);
            } else {
                events.end(stream, status, start);
            }
        } else {
            self.consume_data(len);
        }
        Ok(Some(end))
    }

    #[inline(never)]
    fn remove_unordered(
        &mut self,
        stream: u32,
        cursor: &mut ResponseCursor,
    ) -> Option<(u16, bool, Instant)> {
        self.open.commit(cursor);
        self.open
            .individual()
            .remove_response(stream, |s| (s.status, s.no_body, s.start))
    }

    fn on_data(
        &mut self,
        stream: u32,
        flags: u8,
        payload: &[u8],
        events: &mut impl EventSink,
    ) -> Result<()> {
        if stream == 0 {
            bail!("DATA on stream zero");
        }
        let content_len = if flags & FLAG_PADDED != 0 {
            let pad = *payload.first().ok_or_else(|| bad("padded DATA"))? as usize;
            payload
                .len()
                .checked_sub(pad + 1)
                .ok_or_else(|| bad("DATA padding"))?
        } else {
            payload.len()
        };
        self.finish_data(stream, flags, content_len, payload.len(), events);
        Ok(())
    }

    fn finish_data(
        &mut self,
        stream: u32,
        flags: u8,
        content_len: usize,
        wire_len: usize,
        events: &mut impl EventSink,
    ) {
        self.consume_data(wire_len);
        if flags & FLAG_END_STREAM != 0 {
            self.complete_response(stream, content_len, events);
        } else if let Some(s) = self.open.get_mut(stream as u64)
            && !s.accepts_data(content_len)
        {
            self.reject_response(stream, events);
        }
    }

    fn on_headers(
        &mut self,
        stream: u32,
        flags: u8,
        payload: &[u8],
        events: &mut impl EventSink,
    ) -> Result<()> {
        // Zero is reserved for connection controls (RFC 9113 Section 6.2),
        // and represents no pending field block in header_stream.
        if stream == 0 {
            bail!("HEADERS on stream zero");
        }
        let mut block = payload;
        if flags & FLAG_PADDED != 0 {
            let pad = *block.first().ok_or_else(|| bad("padded HEADERS"))? as usize;
            block = block.get(1..).ok_or_else(|| bad("padded HEADERS"))?;
            block = block
                .get(..block.len().checked_sub(pad).ok_or_else(|| bad("padding"))?)
                .ok_or_else(|| bad("padding"))?;
        }
        if flags & FLAG_PRIORITY != 0 {
            block = block.get(5..).ok_or_else(|| bad("priority in HEADERS"))?;
        }
        if flags & FLAG_END_HEADERS != 0 {
            if flags & FLAG_END_STREAM != 0 && self.open.batched != 0 {
                return self.complete_terminal_batch(stream, block, events);
            }
            return self.complete_headers(stream, flags & FLAG_END_STREAM != 0, block, events);
        }
        self.carry_headers(block)?;
        self.header_stream = stream;
        self.header_end_stream = flags & FLAG_END_STREAM != 0;
        Ok(())
    }

    fn on_continuation(
        &mut self,
        stream: u32,
        flags: u8,
        payload: &[u8],
        events: &mut impl EventSink,
    ) -> Result<()> {
        if self.header_stream == 0 || stream != self.header_stream {
            bail!("unexpected CONTINUATION");
        }
        self.carry_headers(payload)?;
        if flags & FLAG_END_HEADERS == 0 {
            return Ok(());
        }
        let block = std::mem::take(&mut self.header_block);
        self.header_stream = 0;
        let end_stream = std::mem::take(&mut self.header_end_stream);
        let result = self.complete_headers(stream, end_stream, &block, events);
        self.header_block = block;
        self.header_block.clear();
        result
    }

    fn complete_headers(
        &mut self,
        stream: u32,
        end_stream: bool,
        block: &[u8],
        events: &mut impl EventSink,
    ) -> Result<()> {
        if block.len() > MAX_HEADER_BLOCK {
            bail!("oversized HTTP/2 field block");
        }
        let headers = self.decoder.decode(block)?;
        self.apply_headers(stream, end_stream, headers, events);
        Ok(())
    }

    // Only complete HEADERS reach this path directly from on_headers: the
    // frame size and padding/priority bytes have already been checked. A
    // CONTINUATION still goes through complete_headers and its block limit.
    #[inline(never)]
    fn complete_terminal_batch(
        &mut self,
        stream: u32,
        block: &[u8],
        events: &mut impl EventSink,
    ) -> Result<()> {
        let headers = self.decoder.decode(block)?;
        if !headers.malformed
            && let Some(status @ 200..=599) = headers.status
            && let Some(start) = self.open.complete_first_batch(stream)
        {
            if self.emit_status {
                events.push(Event::Status {
                    stream_id: stream,
                    status,
                });
            }
            events.end(stream, status, start);
            return Ok(());
        }
        self.apply_headers(stream, true, headers, events);
        Ok(())
    }

    fn apply_headers(
        &mut self,
        stream: u32,
        end_stream: bool,
        headers: hpack::ResponseHeaders,
        events: &mut impl EventSink,
    ) {
        let Some(s) = self.open.get_mut(stream as u64) else {
            return;
        };
        let valid = !headers.malformed
            && match (s.status, headers.status) {
                (0, Some(code)) if (100..200).contains(&code) && code != 101 => !end_stream,
                (0, Some(code)) if (200..600).contains(&code) => {
                    s.status = code;
                    s.no_body |= matches!(code, 204 | 304);
                    if self.emit_status {
                        events.push(Event::Status {
                            stream_id: stream,
                            status: code,
                        });
                    }
                    true
                }
                // Trailers must finish the response.
                (200..=599, None) => end_stream,
                _ => false,
            };
        if !valid {
            self.reject_response(stream, events);
        } else if end_stream {
            self.complete_response(stream, 0, events);
        }
    }

    fn carry_headers(&mut self, fragment: &[u8]) -> Result<()> {
        if fragment.len() > MAX_HEADER_BLOCK - self.header_block.len() {
            bail!("oversized HTTP/2 field block");
        }
        self.header_block.extend_from_slice(fragment);
        Ok(())
    }

    fn reject_response(&mut self, stream: u32, events: &mut impl EventSink) {
        if self.finish_stream(stream) {
            self.response_error(stream, events);
        }
    }

    fn response_error(&mut self, stream: u32, events: &mut impl EventSink) {
        // RFC 9113 Section 8.1.1: malformed messages are stream errors, so
        // valid parallel responses can still finish on this connection.
        self.frame_header(4, RST_STREAM, 0, stream);
        self.out.extend_from_slice(&1u32.to_be_bytes()); // PROTOCOL_ERROR
        events.push(Event::Reset { stream_id: stream });
    }

    // Validate the final DATA while retiring the slot. HEADERS carry no body bytes.
    fn complete_response(&mut self, stream: u32, last: usize, events: &mut impl EventSink) {
        let Some((status, start)) = self.open.individual().remove_response(stream, |s| {
            (if s.accepts_data(last) { s.status } else { 0 }, s.start)
        }) else {
            return;
        };
        if status != 0 {
            events.end(stream, status, start);
        } else {
            self.response_error(stream, events);
        }
    }

    fn on_settings(&mut self, flags: u8, payload: &[u8]) -> Result<()> {
        if flags & FLAG_ACK != 0 {
            return Ok(());
        }
        let (entries, rest) = payload.as_chunks::<6>();
        if !rest.is_empty() {
            bail!("malformed SETTINGS");
        }
        let initial_window = self.peer_initial_window;
        let mut max_changed_window = None;
        let mut setting_error = None;
        for entry in entries {
            let id = u16::from_be_bytes([entry[0], entry[1]]);
            let value = u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]);
            match id {
                // The encoder never grows into a raised limit, so only a cut
                // below what it has is anything to act on; and once it has
                // been cut, a later cut to the same figure owes nothing
                SETTINGS_HEADER_TABLE_SIZE if value < self.table_size => {
                    self.table_size = value;
                    self.table_size_update = Some(value);
                }
                SETTINGS_MAX_CONCURRENT_STREAMS => {
                    self.max_concurrent = value;
                    self.max_concurrent_assumed = false;
                }
                // Our only use for this is deciding whether a request body
                // fits; responses ride on the huge window we advertise
                SETTINGS_INITIAL_WINDOW_SIZE if value <= MAX_WINDOW => {
                    // An unchanged setting leaves even negative stream windows
                    // alone. Continue through later entries and still ACK below.
                    if value == self.peer_initial_window {
                        continue;
                    }
                    // No DATA is sent between entries in this frame. Their
                    // deltas telescope, but a later decrease cannot undo an
                    // intermediate overflow. Remember the largest applied
                    // value, including excursions that return to the start.
                    max_changed_window = max_changed_window.max(Some(value));
                    self.peer_initial_window = value;
                }
                SETTINGS_INITIAL_WINDOW_SIZE => {
                    setting_error = Some("SETTINGS_INITIAL_WINDOW_SIZE out of range");
                    break;
                }
                SETTINGS_MAX_FRAME_SIZE
                    if (DEFAULT_MAX_FRAME..=MAX_FRAME_CEILING).contains(&value) =>
                {
                    self.peer_max_frame = value
                }
                SETTINGS_MAX_FRAME_SIZE => {
                    setting_error = Some("SETTINGS_MAX_FRAME_SIZE out of range");
                    break;
                }
                _ => {}
            }
        }
        if let Some(max_window) = max_changed_window {
            // Check every intermediate ceiling with one stream traversal
            // (RFC 9113 Section 6.9.2), then apply the final signed delta.
            // Private WINDOW_UPDATE grants and negative credit are retained.
            let upper = i64::from(MAX_WINDOW) - (i64::from(max_window) - i64::from(initial_window));
            let delta = i64::from(self.peer_initial_window) - i64::from(initial_window);
            for s in self.open.iter_mut() {
                if s.window > upper {
                    bail!("SETTINGS stream window overflow (FLOW_CONTROL_ERROR)");
                }
                s.window += delta;
            }
        }
        // Only the valid prefix was summarized: an earlier window overflow
        // must win over this later invalid entry, never the reverse.
        if let Some(error) = setting_error {
            bail!(error);
        }
        // The peer has now said what it will take, and if that said nothing
        // about streams it takes any number: the limit is unlimited until a
        // SETTINGS sets it (RFC 9113 Section 6.5.2), and this one has not.
        // nghttp2 lifts its own guess of 100 the same way. Node's default
        // server sends an empty SETTINGS, and a run at 200 streams a
        // connection was held to 100 of them for its whole length.
        if self.max_concurrent_assumed {
            self.max_concurrent = u32::MAX;
            self.max_concurrent_assumed = false;
        }
        self.frame_header(0, SETTINGS, FLAG_ACK, 0);
        Ok(())
    }

    /// REFUSED_STREAM means the peer never acted on the stream (RFC 9113
    /// Section 8.7), so the request goes back rather than into the error
    /// count. Any other code is a stream that went wrong, and stays an
    /// error.
    ///
    /// A refusal used to lower the stream limit assumed before the peer's
    /// SETTINGS arrived. Nothing can arrive before that SETTINGS now - it
    /// has to be the peer's first frame - so by the time a refusal is read
    /// the peer has said what it takes, or said nothing and takes any
    /// number, and a refusal is then its own to explain.
    fn on_rst_stream(
        &mut self,
        stream: u32,
        payload: &[u8],
        events: &mut impl EventSink,
    ) -> Result<()> {
        if payload.len() != 4 {
            bail!("malformed RST_STREAM");
        }
        let code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        if self.finish_stream(stream) {
            events.push(if code == REFUSED_STREAM {
                Event::Unprocessed { stream_id: stream }
            } else {
                Event::Reset { stream_id: stream }
            });
        }
        Ok(())
    }

    /// The last stream id says which of our streams the peer will still
    /// answer: everything above it was never looked at (RFC 9113 Section
    /// 6.8), and nginx sends one for every keepalive_requests-th connection
    /// with a window's worth of streams above the line. Those are retired
    /// here as unprocessed rather than left to be failed when the peer
    /// closes; the ones at or below the line are answered in the ordinary
    /// way, and the connection is replaced once they have been.
    fn on_goaway(&mut self, payload: &[u8], events: &mut impl EventSink) -> Result<()> {
        if payload.len() < 8 {
            bail!("malformed GOAWAY");
        }
        let last = u32::from_be_bytes([payload[0] & 0x7f, payload[1], payload[2], payload[3]]);
        // The error code follows; a load generator has no different answer
        // to a GOAWAY that blames it than to one that does not
        self.goaway = true;
        self.open.individual().retire_after(last, |stream| {
            events.push(Event::Unprocessed {
                stream_id: stream.id,
            });
        });
        events.push(Event::Goaway);
        Ok(())
    }

    fn on_window_update(&mut self, stream: u32, payload: &[u8]) -> Result<()> {
        if payload.len() != 4 {
            bail!("malformed WINDOW_UPDATE");
        }
        let increment =
            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & !0x8000_0000;
        if stream == 0 {
            self.send_window += increment as i64;
        } else if let Some(s) = self.open.get_mut(stream as u64) {
            s.window += increment as i64;
        }
        Ok(())
    }

    /// RFC 9113 Section 6.7: a PING belongs to the connection and carries
    /// eight bytes. One on a stream is a connection error of type
    /// PROTOCOL_ERROR and one of another length FRAME_SIZE_ERROR; both were
    /// being let through, the short one without an answer and the misplaced
    /// one with an answer on stream 0.
    fn on_ping(&mut self, stream: u32, flags: u8, payload: &[u8]) -> Result<()> {
        if stream != 0 {
            bail!("PING on stream {stream}");
        }
        if payload.len() != 8 {
            bail!("malformed PING");
        }
        if flags & FLAG_ACK == 0 {
            self.frame_header(8, PING, FLAG_ACK, 0);
            self.out.extend_from_slice(payload);
        }
        Ok(())
    }

    /// Account for a stream ending, returning false if none was open
    /// Retire `stream` if it is still open. False means it had already
    /// finished, which is ordinary: RST_STREAM routinely follows a response
    /// the peer has already ended.
    fn finish_stream(&mut self, stream: u32) -> bool {
        self.open.take(stream as u64).is_some()
    }
}

fn bad(what: &str) -> anyhow::Error {
    anyhow::anyhow!("malformed frame: {what}")
}

#[cfg(test)]
mod tests {
    use super::*;

    mod body_burst;
    mod continuation;
    mod finalization;
    mod frame_size;
    mod huffman;
    mod settings_bounds;
    mod settings_fold;
    mod terminal_batch;
    mod windows;

    #[test]
    fn status_events_can_be_disabled_without_losing_completion_status() {
        for enabled in [false, true] {
            let mut c = connected();
            c.set_status_events(enabled);
            let id = c.start_stream(&[0x82, 0x84], &[]).unwrap();
            let mut events = Vec::new();
            c.feed(&frame(HEADERS, FLAG_END_HEADERS, id, &[0x88]), &mut events)
                .unwrap();
            assert_eq!(events.len(), usize::from(enabled));
            if enabled {
                assert!(
                    matches!(events[0], Event::Status { stream_id, status: 200 } if stream_id == id)
                );
            }
            events.clear();
            c.feed(&frame(DATA, FLAG_END_STREAM, id, b"ok"), &mut events)
                .unwrap();
            assert!(
                matches!(events.as_slice(), [Event::End { stream_id, status: 200, .. }] if *stream_id == id)
            );
        }
    }

    fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let len = payload.len() as u32;
        let mut v = vec![(len >> 16) as u8, (len >> 8) as u8, len as u8, kind, flags];
        v.extend_from_slice(&stream.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    /// Our preface sent, and nothing heard from the peer yet
    fn preface_sent() -> Connection {
        let mut c = Connection::new();
        c.initiate();
        c.take_output();
        c
    }

    /// Both prefaces exchanged: ours out, the peer's empty SETTINGS in
    fn connected() -> Connection {
        let mut c = preface_sent();
        c.feed(&frame(SETTINGS, 0, 0, &[]), &mut Vec::new())
            .unwrap();
        c.take_output();
        c
    }

    /// python -m http.server answers the preface with "HTTP/1.1 501", which
    /// read as a frame header is 4.7 MB of type 0x54 that never finishes
    /// arriving; the run ended with every request an error and nothing said
    #[test]
    fn an_http1_answer_to_the_preface_is_named() {
        let mut c = preface_sent();
        let mut events = Vec::new();
        let err = c
            .feed(b"HTTP/1.1 501 Unsupported method ('PRI')\r\n", &mut events)
            .unwrap_err();
        assert!(err.to_string().contains("h2c"), "{err}");

        // However it arrives
        let mut c = preface_sent();
        c.feed(b"HT", &mut events).unwrap();
        c.feed(b"TP/1.1 400 Bad Request\r\n", &mut events)
            .unwrap_err();
    }

    /// RFC 9113 Section 3.4: the server's preface is a SETTINGS frame, and
    /// it MUST be the first frame the server sends
    #[test]
    fn the_servers_first_frame_must_be_its_settings() {
        let mut events = Vec::new();
        let mut c = preface_sent();
        assert!(
            c.feed(&frame(PING, 0, 0, b"12345678"), &mut events)
                .is_err()
        );
        // Its ACK of our SETTINGS is not its preface
        let mut c = preface_sent();
        assert!(
            c.feed(&frame(SETTINGS, FLAG_ACK, 0, &[]), &mut events)
                .is_err()
        );
        // After its SETTINGS anything goes
        let mut c = preface_sent();
        let mut data = frame(SETTINGS, 0, 0, &[]);
        data.extend_from_slice(&frame(PING, 0, 0, b"12345678"));
        c.feed(&data, &mut events).unwrap();

        // Judged from the header: an HTML page read as a frame claims 3.9 MB
        // of type 'O', and waiting for the rest of it is waiting for ever
        let mut c = preface_sent();
        assert!(c.feed(b"<!DOCTYPE HTML>\n<html>", &mut events).is_err());
    }

    #[test]
    fn preface_and_settings_are_queued_first() {
        let mut c = Connection::new();
        c.initiate();
        let out = c.take_output().unwrap();
        assert!(out.starts_with(PREFACE));
        // The default mode disables the peer’s dynamic table.
        let settings = &out[PREFACE.len()..];
        assert_eq!(settings[3], SETTINGS);
        assert_eq!(&settings[9..15], &[0, 1, 0, 0, 0, 0]);
    }

    /// Over TLS 1.3 the server's SETTINGS can arrive with the frames that
    /// finish the handshake, before the preface has been queued; the ACK it
    /// draws has to follow the preface, not lead it. Jetty and AWS's load
    /// balancer both send it that early, and both closed the connection.
    #[test]
    fn a_peer_that_speaks_first_is_answered_after_the_preface() {
        let mut c = Connection::new();
        let mut events = Vec::new();
        c.feed(&frame(SETTINGS, 0, 0, &[]), &mut events).unwrap();
        c.initiate();
        let out = c.take_output().unwrap();
        assert!(out.starts_with(PREFACE));
        let ack = &out[out.len() - FRAME_HEADER_LEN..];
        assert_eq!(ack[3], SETTINGS);
        assert_eq!(ack[4], FLAG_ACK);
    }

    fn exact_client_preface() -> Vec<u8> {
        // Independent wire bytes: the connection preface, three SETTINGS,
        // and a connection WINDOW_UPDATE raising 65535 to 2^31 - 1.
        let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        bytes.extend_from_slice(&[
            0, 0, 18, 4, 0, 0, 0, 0, 0, // SETTINGS header
            0, 1, 0, 0, 0, 0, // HEADER_TABLE_SIZE = 0
            0, 2, 0, 0, 0, 0, // ENABLE_PUSH = 0
            0, 4, 127, 255, 255, 255, // INITIAL_WINDOW_SIZE = 2^31 - 1
            0, 0, 4, 8, 0, 0, 0, 0, 0, // WINDOW_UPDATE header
            127, 255, 0, 0, // increment = 2^31 - 1 - 65535
        ]);
        bytes
    }

    #[test]
    fn client_first_preface_has_exact_settings_and_connection_credit() {
        let mut c = Connection::new();
        c.initiate();
        assert_eq!(c.take_output().unwrap(), exact_client_preface());
        assert!(c.take_output().is_none());
    }

    #[test]
    fn preface_preserves_all_early_replies_and_peer_settings() {
        // Exercise queued output shorter and longer than the preface, including
        // a burst larger than 4 KiB.
        for pings in [0u64, 1, 3, 4, 63, 256] {
            for chunk in [1, 7, usize::MAX] {
                let mut c = Connection::new();
                let mut events = Vec::new();
                let mut input = frame(SETTINGS, 0, 0, &[0, 1, 0, 0, 0, 0]);
                let mut expected = exact_client_preface();
                expected.extend_from_slice(&frame(SETTINGS, FLAG_ACK, 0, &[]));
                for i in 0..pings {
                    input.extend_from_slice(&frame(PING, 0, 0, &i.to_be_bytes()));
                    expected.extend_from_slice(&frame(PING, FLAG_ACK, 0, &i.to_be_bytes()));
                }
                for part in input.chunks(chunk) {
                    c.feed(part, &mut events).unwrap();
                }
                assert!(events.is_empty());
                c.initiate();
                assert_eq!(c.take_output().unwrap(), expected, "{pings}/{chunk}");
                assert!(c.take_output().is_none(), "no duplicated replies");

                // The early SETTINGS still affects the first request, and its
                // response must retire exactly that stream after draining the preface.
                assert_eq!(c.start_stream(&[0x82], b""), Some(1));
                assert_eq!(
                    c.take_output().unwrap(),
                    frame(
                        HEADERS,
                        FLAG_END_HEADERS | FLAG_END_STREAM,
                        1,
                        &[0x20, 0x82]
                    ),
                );
                c.feed(&frame(HEADERS, 5, 1, &[0x88]), &mut events).unwrap();
                assert!(matches!(
                    events.as_slice(),
                    [
                        Event::Status {
                            stream_id: 1,
                            status: 200
                        },
                        Event::End { stream_id: 1, .. },
                    ]
                ));
                assert!(c.open.is_empty());
            }
        }
    }

    #[test]
    fn short_request_blocks_are_copied_exactly() {
        let block: Vec<u8> = (0..=64).collect();
        let mut c = connected();
        let mut expected = Vec::new();
        for len in 0..=block.len() {
            let block = &block[..len];
            let id = 2 * len as u32 + 1;
            assert_eq!(c.start_stream(block, b""), Some(id));
            expected.extend(frame(
                HEADERS,
                FLAG_END_HEADERS | FLAG_END_STREAM,
                id,
                block,
            ));
        }
        assert_eq!(c.take_output().unwrap(), expected);
    }

    /// The frame header from RFC 9113 Section 4.1, asserted as bytes: a
    /// 24-bit length, the type, the flags, then a 31-bit stream id
    #[test]
    fn frame_headers_match_the_spec() {
        let mut c = connected();
        c.take_output();
        c.frame_header(0x010203, 0x7f, 0x2a, 0x0102_0304);
        assert_eq!(
            c.take_output().unwrap(),
            [0x01, 0x02, 0x03, 0x7f, 0x2a, 0x01, 0x02, 0x03, 0x04]
        );

        // A request is one HEADERS frame carrying the block, ending the stream
        let mut c = connected();
        assert_eq!(c.start_stream(&[0x82, 0x86], b""), Some(1));
        assert_eq!(
            c.take_output().unwrap(),
            [
                0,
                0,
                2,
                HEADERS,
                FLAG_END_HEADERS | FLAG_END_STREAM,
                0,
                0,
                0,
                1,
                0x82,
                0x86
            ]
        );
    }

    #[test]
    fn batched_headers_match_individual_frames_and_streams() {
        for len in [10, 15, 16, 29, 32, 33, 127, 512, 4096] {
            let block: Vec<u8> = (0..len - FRAME_HEADER_LEN).map(|i| i as u8).collect();
            let headers = RequestHeaders::new(block.clone(), 512);
            let mut c = connected();
            c.set_head_request();
            c.peer_initial_window = 12345;
            c.next_id = 0x01ff_fffd;
            c.window_update(0, 42);
            let mut expected = c.out.clone();
            let first = c.next_id;
            assert_eq!(c.start_batch(&headers, 512, u64::MAX), Some(512));
            let start = c.open.slot(0).unwrap().start;
            assert_ne!(start, Instant::ZERO);
            for i in 0..512 {
                let id = first + 2 * i;
                expected.extend(frame(
                    HEADERS,
                    FLAG_END_HEADERS | FLAG_END_STREAM,
                    id,
                    &block,
                ));
                let stream = c.open.get_mut(id as u64).unwrap();
                assert_eq!(
                    (stream.id, stream.window, stream.status, stream.sent),
                    (id, 12345, 0, 0)
                );
                assert!(stream.no_body && stream.start == start);
            }
            assert_eq!(c.out, expected);
            assert_eq!(c.next_id, first + 1024);
        }
    }

    #[test]
    fn recycled_batches_only_reuse_matching_headers_and_refresh_every_id() {
        let mut c = connected();
        for (count, size, byte) in [
            (11, 20, 0x82),
            (9, 20, 0x82),
            (8, 20, 0x82),
            (4, 20, 0x82),
            (12, 20, 0x82),
            (12, 20, 0x83),
            (6, 10, 0x83),
            (4, 10, 0x83),
        ] {
            let headers = RequestHeaders::new(vec![byte; size], 12);
            let first = c.next_id;
            assert_eq!(c.start_batch(&headers, 100, count), Some(count as usize));
            let mut expected = Vec::new();
            for i in 0..count as u32 {
                expected.extend(frame(
                    HEADERS,
                    FLAG_END_HEADERS | FLAG_END_STREAM,
                    first + 2 * i,
                    &headers.block,
                ));
            }
            c.window_update(0, 42);
            expected.extend(frame(WINDOW_UPDATE, 0, 0, &42u32.to_be_bytes()));
            let buf = c.take_output().unwrap();
            assert_eq!(buf, expected);
            c.recycle(buf);
            assert_eq!(c.spare.len(), count as usize * (FRAME_HEADER_LEN + size));
            assert!(c.take_output().is_none());
        }
    }

    #[test]
    fn recycling_an_outstanding_batch_preserves_queued_control_frames() {
        let mut c = connected();
        let headers = RequestHeaders::new(vec![0x82; 20], 4);
        assert_eq!(c.start_batch(&headers, 10, 2), Some(2));
        let sent = c.take_output().unwrap();
        c.window_update(0, 42);
        assert_eq!(c.start_batch(&headers, 10, 2), Some(2));
        c.recycle(sent);
        let mut expected = frame(WINDOW_UPDATE, 0, 0, &42u32.to_be_bytes());
        for id in [5, 7] {
            expected.extend(frame(
                HEADERS,
                FLAG_END_HEADERS | FLAG_END_STREAM,
                id,
                &headers.block,
            ));
        }
        let buf = c.take_output().unwrap();
        assert_eq!(buf, expected);
        c.recycle(buf);
        assert!(c.spare.is_empty());
    }

    #[test]
    fn ordered_responses_cross_send_batches_and_preserve_start_times() {
        let mut c = connected();
        let headers = RequestHeaders::new(vec![0x82; 20], 8);
        assert_eq!(c.start_batch(&headers, 8, 3), Some(3));
        let first = c.open.slot(0).unwrap().start;
        assert_eq!(c.start_batch(&headers, 8, 5), Some(5));
        let second = c.open.slot(3).unwrap().start;
        let mut events = Vec::new();
        for (ids, left) in [
            (&[1, 3][..], 6),
            (&[5, 7, 9][..], 3),
            (&[11, 13, 15][..], 0),
        ] {
            let mut wire = Vec::new();
            for &id in ids {
                wire.extend(frame(HEADERS, FLAG_END_HEADERS, id, &[0x88]));
                wire.extend(frame(DATA, FLAG_END_STREAM, id, b"ok"));
            }
            c.feed(&wire, &mut events).unwrap();
            assert_eq!(c.open.len(), left);
            assert_eq!(c.open.batched, left);
        }
        let ends: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                Event::End {
                    stream_id, start, ..
                } => Some((*stream_id, *start)),
                _ => None,
            })
            .collect();
        assert_eq!(ends.len(), 8);
        for (i, (id, start)) in ends.into_iter().enumerate() {
            assert_eq!(id, 2 * i as u32 + 1);
            assert!(start == if i < 3 { first } else { second });
        }
    }

    #[test]
    fn out_of_order_pair_expands_only_surviving_streams() {
        let mut c = connected();
        let headers = RequestHeaders::new(vec![0x82; 20], 8);
        for _ in 0..2 {
            assert_eq!(c.start_batch(&headers, 8, 4), Some(4));
        }
        let mut wire = Vec::new();
        for id in [1, 3, 11, 5] {
            wire.extend(frame(HEADERS, FLAG_END_HEADERS, id, &[0x88]));
            wire.extend(frame(DATA, FLAG_END_STREAM, id, b"ok"));
        }
        c.feed(&wire, &mut Vec::new()).unwrap();
        assert_eq!(c.open.batched, 0);
        assert_eq!(
            c.open.iter().map(|s| s.id).collect::<Vec<_>>(),
            [7, 9, 13, 15]
        );
        assert_eq!(c.start_batch(&headers, 8, 4), Some(4));
        assert_eq!(
            c.open.iter().map(|s| s.id).collect::<Vec<_>>(),
            [7, 9, 13, 15, 17, 19, 21, 23]
        );
    }

    #[test]
    fn goaway_after_partial_batch_retries_only_unprocessed_ids() {
        let mut c = connected();
        let headers = RequestHeaders::new(vec![0x82; 20], 6);
        for _ in 0..2 {
            assert_eq!(c.start_batch(&headers, 6, 3), Some(3));
        }
        let mut wire = frame(HEADERS, FLAG_END_HEADERS, 1, &[0x88]);
        wire.extend(frame(DATA, FLAG_END_STREAM, 1, b"ok"));
        wire.extend(frame(GOAWAY, 0, 0, &[0, 0, 0, 7, 0, 0, 0, 0]));
        let mut events = Vec::new();
        c.feed(&wire, &mut events).unwrap();
        assert!(matches!(
            events.as_slice(),
            [
                Event::Status { stream_id: 1, .. },
                Event::End { stream_id: 1, .. },
                Event::Unprocessed { stream_id: 9 },
                Event::Unprocessed { stream_id: 11 },
                Event::Goaway
            ]
        ));
        assert_eq!(c.open.iter().map(|s| s.id).collect::<Vec<_>>(), [3, 5, 7]);
    }

    #[test]
    fn ordered_pairs_can_cross_holes_and_ignore_duplicate_completions() {
        let mut c = connected();
        for id in [1, 3, 5, 7, 9, 11] {
            assert_eq!(c.start_stream(&[0x82], b""), Some(id));
        }
        let mut wire = Vec::new();
        for id in [1, 3, 7, 5, 5, 9] {
            wire.extend(frame(HEADERS, FLAG_END_HEADERS, id, &[0x88]));
            wire.extend(frame(DATA, FLAG_END_STREAM, id, b"ok"));
        }
        let mut events = Vec::new();
        c.feed(&wire, &mut events).unwrap();
        let ended: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                Event::End { stream_id, .. } => Some(*stream_id),
                _ => None,
            })
            .collect();
        assert_eq!(ended, [1, 3, 7, 5, 9]);
        assert_eq!(c.recv_consumed, 12);
        assert_eq!(c.open.len(), 1);
        assert_eq!(c.open.slot(0).unwrap().id, 11);
        assert_eq!(c.start_stream(&[0x82], b""), Some(13));
        assert_eq!(c.open.slot(1).unwrap().id, 13);
    }

    #[test]
    fn partial_batch_commits_before_decode_error_at_stream_id_limit() {
        let mut c = connected();
        c.next_id = MAX_STREAM_ID - 4;
        let headers = RequestHeaders::new(vec![0x82; 20], 3);
        assert_eq!(c.start_batch(&headers, 3, 3), Some(3));
        let mut wire = Vec::new();
        for id in [MAX_STREAM_ID - 4, MAX_STREAM_ID - 2, MAX_STREAM_ID] {
            let status = if id == MAX_STREAM_ID { 0xff } else { 0x88 };
            wire.extend(frame(HEADERS, FLAG_END_HEADERS, id, &[status]));
            wire.extend(frame(DATA, FLAG_END_STREAM, id, b"ok"));
        }
        let mut events = Vec::new();
        assert!(c.feed(&wire, &mut events).is_err());
        assert_eq!(events.len(), 4);
        assert_eq!(c.open.batched, 1);
        assert_eq!(c.open.slot(0).unwrap().id, MAX_STREAM_ID);
    }

    #[test]
    fn completed_pairs_are_retired_before_a_later_decode_error() {
        let mut c = connected();
        let mut wire = Vec::new();
        for id in [1, 3, 5] {
            assert_eq!(c.start_stream(&[0x82], b""), Some(id));
            let status = if id == 5 { 0xff } else { 0x88 };
            wire.extend(frame(HEADERS, FLAG_END_HEADERS, id, &[status]));
            wire.extend(frame(DATA, FLAG_END_STREAM, id, b"ok"));
        }
        let mut events = Vec::new();
        assert!(c.feed(&wire, &mut events).is_err());
        assert_eq!(events.len(), 4);
        assert_eq!(c.open.len(), 1);
        assert_eq!(c.open.slot(0).unwrap().id, 5);
        assert_eq!(c.recv_consumed, 4);
    }

    #[test]
    fn consecutive_pairs_resume_after_control_frames_at_every_split() {
        let mut wire = Vec::new();
        for id in [1, 3, 5, 7] {
            if id == 5 {
                wire.extend(frame(PING, 0, 0, b"abcdefgh"));
            }
            wire.extend(frame(HEADERS, FLAG_END_HEADERS, id, &[0x88]));
            wire.extend(frame(DATA, FLAG_END_STREAM, id, b"ok"));
        }
        for cut in 0..=wire.len() {
            let mut c = connected();
            for id in [1, 3, 5, 7] {
                assert_eq!(c.start_stream(&[0x82], b""), Some(id));
            }
            c.take_output();
            let mut events = Vec::new();
            c.feed(&wire[..cut], &mut events).unwrap();
            c.feed(&wire[cut..], &mut events).unwrap();
            assert_eq!(events.len(), 8);
            for (pair, id) in events.as_chunks::<2>().0.iter().zip([1, 3, 5, 7]) {
                assert!(
                    matches!(pair, [Event::Status { stream_id: s, status: 200 }, Event::End { stream_id: e, status: 200, .. }] if *s == id && *e == id)
                );
            }
            assert_eq!(
                c.take_output().unwrap(),
                frame(PING, FLAG_ACK, 0, b"abcdefgh")
            );
            assert_eq!(c.recv_consumed, 8);
            assert!(c.pending.is_empty());
            assert!(c.open.is_empty());
        }
    }

    #[test]
    fn batch_admission_preserves_holes_limits_and_stream_id_exhaustion() {
        let headers = RequestHeaders::new(vec![0x82; 20], 100);
        let mut c = connected();
        c.max_concurrent = 5;
        assert_eq!(c.start_batch(&headers, 100, 4), Some(4));
        c.open.individual().remove_response(1, |_| ()).unwrap();
        c.open.individual().remove_response(5, |_| ()).unwrap();
        assert_eq!(c.start_batch(&headers, 100, u64::MAX), Some(3));
        assert_eq!(c.open.len(), 5);
        for id in [3, 7, 9, 11, 13] {
            assert_eq!(c.open.get_mut(id).unwrap().id as u64, id);
        }
        assert!(c.open.get_mut(5).is_none());
        assert_eq!(c.start_batch(&headers, 100, 50), Some(0));
        let mut c = connected();
        c.next_id = MAX_STREAM_ID - 2;
        assert_eq!(c.start_batch(&headers, usize::MAX, u64::MAX), Some(2));
        assert!(c.stream_ids_exhausted());
        assert!(c.open.get_mut(u64::from(MAX_STREAM_ID)).is_some());
        assert_eq!(c.start_batch(&headers, 10, 10), Some(0));
    }

    #[test]
    fn large_headers_and_single_streams_skip_the_template() {
        let mut c = connected();
        for (size, parallel) in [(20, 1), (4096, 20), (16385, 2)] {
            let headers = RequestHeaders::new(vec![0x82; size], parallel);
            assert!(headers.frames.is_empty());
            assert_eq!(c.start_batch(&headers, parallel, 10), None);
        }
        assert!(c.out.is_empty());
        assert_eq!(c.next_id, 1);
    }

    #[test]
    fn pending_table_update_falls_back_without_modifying_output() {
        let headers = RequestHeaders::new(vec![0x82; 20], 100);
        let mut c = connected();
        c.table_size_update = Some(0);
        assert_eq!(c.start_batch(&headers, 100, 100), None);
        assert!(c.out.is_empty());
        assert_eq!(c.next_id, 1);
        assert_eq!(c.start_stream(&headers.block, b""), Some(1));
        assert_eq!(c.out[FRAME_HEADER_LEN], 0x20);
        assert_eq!(c.start_batch(&headers, 100, 2), Some(2));
    }

    #[test]
    fn stream_ids_are_odd_and_ascending() {
        let mut c = connected();
        assert_eq!(c.start_stream(&[0x82], b""), Some(1));
        assert_eq!(c.start_stream(&[0x82], b""), Some(3));
        assert_eq!(c.start_stream(&[0x82], b""), Some(5));
    }

    #[test]
    fn response_in_one_headers_frame() {
        let mut c = connected();
        let id = c.start_stream(&[0x82], b"").unwrap();
        c.take_output();
        let mut events = Vec::new();
        let data = frame(HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, id, &[0x88]);
        c.feed(&data, &mut events).unwrap();
        assert_eq!(events.len(), 2);
        match events[0] {
            Event::Status { stream_id, status } => {
                assert_eq!(stream_id, id);
                assert_eq!(status, 200);
            }
            _ => panic!("expected a status"),
        }
        assert!(matches!(events[1], Event::End { stream_id, .. } if stream_id == id));
    }

    #[test]
    fn dynamic_status_survives_continuations_and_paired_data_fallback() {
        let mut wire = frame(HEADERS, FLAG_END_STREAM, 1, b"\x48\x03");
        wire.extend(frame(CONTINUATION, FLAG_END_HEADERS, 1, b"201"));
        // A non-final status followed by DATA fails this stream. Its
        // insertion shifts the earlier 201 by exactly one position.
        wire.extend(frame(HEADERS, FLAG_END_HEADERS, 3, b"\x48\x03103"));
        wire.extend(frame(DATA, FLAG_END_STREAM, 3, b""));
        wire.extend(frame(HEADERS, FLAG_END_HEADERS, 5, b"\xbf"));
        wire.extend(frame(DATA, FLAG_END_STREAM, 5, b"ok"));
        for cut in 0..=wire.len() {
            let mut c = Connection::<Box<hpack::DynamicTable>>::with_table();
            c.initiate();
            let preface = c.take_output().unwrap();
            assert_eq!(
                &preface[PREFACE.len() + 9..PREFACE.len() + 15],
                &[0, 1, 0, 0, 16, 0]
            );
            c.feed(&frame(SETTINGS, 0, 0, &[]), &mut Vec::new())
                .unwrap();
            for id in [1, 3, 5] {
                assert_eq!(c.start_stream(&[0x82], b""), Some(id));
            }
            let mut events = Vec::new();
            c.feed(&wire[..cut], &mut events).unwrap();
            c.feed(&wire[cut..], &mut events).unwrap();
            assert!(
                matches!(
                    events.as_slice(),
                    [
                        Event::Status {
                            stream_id: 1,
                            status: 201
                        },
                        Event::End {
                            stream_id: 1,
                            status: 201,
                            ..
                        },
                        Event::Reset { stream_id: 3 },
                        Event::Status {
                            stream_id: 5,
                            status: 201
                        },
                        Event::End {
                            stream_id: 5,
                            status: 201,
                            ..
                        },
                    ]
                ),
                "cut {cut}: {events:?}"
            );
        }
    }

    #[test]
    fn paired_response_masks_reserved_stream_bit_and_counts_data_bytes() {
        let mut c = connected();
        c.next_id = 0x0123_4567;
        let id = c.start_stream(&[0x82], b"").unwrap();
        let mut data = frame(HEADERS, FLAG_END_HEADERS, id | 0x8000_0000, &[0x88]);
        data.extend(frame(DATA, FLAG_END_STREAM, id, &[0; 0x102]));
        let mut events = Vec::new();
        c.feed(&data, &mut events).unwrap();
        assert!(matches!(
            events.as_slice(),
            [Event::Status { status: 200, .. }, Event::End { stream_id, .. }] if *stream_id == id
        ));
        assert_eq!(c.recv_consumed, 0x102);
        assert!(c.pending.is_empty());
    }

    #[test]
    fn headers_then_data_completes_on_end_stream() {
        let mut c = connected();
        let id = c.start_stream(&[0x82], b"").unwrap();
        c.take_output();
        let mut events = Vec::new();
        let mut data = frame(HEADERS, FLAG_END_HEADERS, id, &[0x88]);
        data.extend_from_slice(&frame(DATA, 0, id, b"hello"));
        data.extend_from_slice(&frame(DATA, FLAG_END_STREAM, id, b" world"));
        c.feed(&data, &mut events).unwrap();
        assert_eq!(events.len(), 2);
        assert!(matches!(events[0], Event::Status { status: 200, .. }));
        assert!(matches!(events[1], Event::End { .. }));
    }

    /// HPACK has no static entry for a 1xx, so a 103 arrives as a literal
    /// ":status" (static name index 8) with the value "103"
    #[test]
    fn interim_responses_do_not_become_the_status() {
        let mut c = connected();
        let id = c.start_stream(&[0x82], b"").unwrap();
        c.take_output();
        let mut events = Vec::new();
        let early = [0x08, 0x03, b'1', b'0', b'3'];
        let mut data = frame(HEADERS, FLAG_END_HEADERS, id, &early);
        data.extend_from_slice(&frame(
            HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            id,
            &[0x88],
        ));
        c.feed(&data, &mut events).unwrap();
        // The 103 produces no status event at all, so the only one is the 200
        assert_eq!(events.len(), 2, "{events:?}");
        assert!(matches!(events[0], Event::Status { status: 200, .. }));
        assert!(matches!(events[1], Event::End { .. }));
    }

    /// Trailers are a second HEADERS frame with no ":status"; treating that as
    /// a malformed response would tear down the whole connection
    #[test]
    fn trailers_do_not_overwrite_the_status() {
        let mut c = connected();
        let id = c.start_stream(&[0x82], b"").unwrap();
        c.take_output();
        let mut events = Vec::new();
        let mut data = frame(HEADERS, FLAG_END_HEADERS, id, &[0x88]);
        data.extend_from_slice(&frame(DATA, 0, id, b"hi"));
        // A literal field "abc: 1", with no :status anywhere
        let trailers = [0x00, 0x03, b'a', b'b', b'c', 0x01, b'1'];
        data.extend_from_slice(&frame(
            HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            id,
            &trailers,
        ));
        c.feed(&data, &mut events).unwrap();
        assert_eq!(events.len(), 2, "{events:?}");
        assert!(matches!(events[0], Event::Status { status: 200, .. }));
        assert!(matches!(events[1], Event::End { .. }));
    }

    #[test]
    fn partial_frame_does_not_stage_following_frames() {
        let mut c = connected();
        let id = c.start_stream(&[0x82], b"").unwrap();
        let mut bytes = frame(HEADERS, FLAG_END_HEADERS, id, &[0x88]);
        for _ in 0..4 {
            bytes.extend_from_slice(&frame(DATA, 0, id, &[0; 4096]));
        }
        bytes.extend_from_slice(&frame(DATA, FLAG_END_STREAM, id, &[]));
        let mut events = Vec::new();
        c.feed(&bytes[..1], &mut events).unwrap();
        c.feed(&bytes[1..], &mut events).unwrap();
        assert!(events.iter().any(|e| matches!(e, Event::End { .. })));
        assert!(c.pending.is_empty());
        assert!(c.pending.capacity() < 1024);
    }

    #[test]
    fn repeatedly_fragmented_payloads_preserve_frame_boundaries_and_early_errors() {
        // Exercise the initial SETTINGS, HEADERS and CONTINUATION, padded
        // DATA and a following control frame in a single receive sequence.
        let mut wire = frame(SETTINGS, 0, 0, &[0, 3, 0, 0, 0, 100]);
        wire.extend(frame(HEADERS, 0, 1, b"\x48\x03"));
        wire.extend(frame(CONTINUATION, FLAG_END_HEADERS, 1, b"201"));
        let mut padded = vec![0; 129];
        padded[0] = 7;
        wire.extend(frame(DATA, FLAG_PADDED | FLAG_END_STREAM, 1, &padded));
        wire.extend(frame(
            HEADERS,
            FLAG_END_STREAM | FLAG_END_HEADERS,
            3,
            b"\xbe",
        ));
        wire.extend(frame(PING, 0, 0, b"12345678"));
        let now = Instant::now();
        for fragment in 1..=wire.len() {
            let mut c = Connection::<Box<hpack::DynamicTable>>::with_table();
            c.mock_open(1, now);
            c.mock_open(3, now);
            let mut events = Vec::new();
            for part in wire.chunks(fragment) {
                c.feed(part, &mut events).unwrap();
                // Empty receives may occur while a payload is still pending.
                c.feed(&[], &mut events).unwrap();
            }
            assert_eq!(
                events,
                [
                    Event::Status {
                        stream_id: 1,
                        status: 201
                    },
                    Event::End {
                        stream_id: 1,
                        status: 201,
                        start: now
                    },
                    Event::Status {
                        stream_id: 3,
                        status: 201
                    },
                    Event::End {
                        stream_id: 3,
                        status: 201,
                        start: now
                    },
                ],
                "fragment {fragment}"
            );
            let mut expected = frame(SETTINGS, FLAG_ACK, 0, &[]);
            expected.extend(frame(PING, FLAG_ACK, 0, b"12345678"));
            assert_eq!(c.take_output().unwrap(), expected);
            assert_eq!(c.recv_consumed, 129);
            assert!(c.pending.is_empty() && c.data_tail.is_none() && c.open.is_empty());
        }

        // An oversized frame must fail at its header, not after waiting for
        // its payload; likewise an invalid server preface in pieces.
        let oversized = [0, 0x40, 1, DATA, 0, 0, 0, 0, 1];
        let bad_first = [0, 0, 8, PING, 0, 0, 0, 0, 0];
        for cut in 1..FRAME_HEADER_LEN {
            let mut c = connected();
            c.feed(&oversized[..cut], &mut Vec::new()).unwrap();
            assert!(
                c.feed(&oversized[cut..], &mut Vec::new())
                    .unwrap_err()
                    .to_string()
                    .contains("exceeds local limit")
            );
            let mut c = preface_sent();
            c.feed(&bad_first[..cut], &mut Vec::new()).unwrap();
            assert!(
                c.feed(&bad_first[cut..], &mut Vec::new())
                    .unwrap_err()
                    .to_string()
                    .contains("first frame")
            );
        }
    }

    #[test]
    fn frames_split_at_every_offset() {
        let mut whole = frame(SETTINGS, 0, 0, &[]);
        whole.extend_from_slice(&frame(
            HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            1,
            &[0x88],
        ));
        for split in 1..whole.len() {
            let mut c = connected();
            c.start_stream(&[0x82], b"").unwrap();
            c.take_output();
            let mut events = Vec::new();
            c.feed(&whole[..split], &mut events).unwrap();
            c.feed(&whole[split..], &mut events).unwrap();
            assert_eq!(events.len(), 2, "split at {split}");
        }
    }

    #[test]
    fn continuation_is_reassembled() {
        let mut c = connected();
        let id = c.start_stream(&[0x82], b"").unwrap();
        c.take_output();
        let mut events = Vec::new();
        // ":status 200" is one byte, so split it around a preceding field
        let block = [0x00u8, 1, b'a', 1, b'b'];
        let mut data = frame(HEADERS, FLAG_END_STREAM, id, &block[..2]);
        data.extend_from_slice(&frame(CONTINUATION, 0, id, &block[2..]));
        data.extend_from_slice(&frame(CONTINUATION, FLAG_END_HEADERS, id, &[0x88]));
        c.feed(&data, &mut events).unwrap();
        assert!(matches!(events[0], Event::Status { status: 200, .. }));
    }

    #[test]
    fn huffman_literal_status_survives_every_header_and_transport_split() {
        // python-hpack 4.1.0 verifies this literal name/value as :status 503.
        let block = b"\x00\x85\xb8\x84\x8d\x36\xa3\x83\x6c\x0c\xff";
        for header_split in 0..=block.len() {
            let mut data = frame(HEADERS, FLAG_END_STREAM, 1, &block[..header_split]);
            data.extend(frame(CONTINUATION, 0, 1, &[]));
            data.extend(frame(
                CONTINUATION,
                FLAG_END_HEADERS,
                1,
                &block[header_split..],
            ));
            for transport_split in 0..=data.len() {
                let mut c = connected();
                assert_eq!(c.start_stream(&[0x82], b""), Some(1));
                c.take_output();
                let mut events = Vec::new();
                c.feed(&data[..transport_split], &mut events).unwrap();
                c.feed(&data[transport_split..], &mut events).unwrap();
                assert_eq!(
                    events.len(),
                    2,
                    "{header_split}/{transport_split}: {events:?}"
                );
                assert!(matches!(
                    events[0],
                    Event::Status {
                        stream_id: 1,
                        status: 503
                    }
                ));
                assert!(matches!(
                    events[1],
                    Event::End {
                        stream_id: 1,
                        status: 503,
                        ..
                    }
                ));
            }
        }
    }

    #[test]
    fn ping_is_acknowledged() {
        let mut c = connected();
        let mut events = Vec::new();
        c.feed(&frame(PING, 0, 0, b"12345678"), &mut events)
            .unwrap();
        let out = c.take_output().unwrap();
        assert_eq!(out[3], PING);
        assert_eq!(out[4], FLAG_ACK);
        assert_eq!(&out[9..17], b"12345678");
        // An ACK is the end of it
        c.feed(&frame(PING, FLAG_ACK, 0, b"12345678"), &mut events)
            .unwrap();
        assert!(c.take_output().is_none());
    }

    /// RFC 9113 Section 6.7: a PING on a stream is a PROTOCOL_ERROR, and
    /// one of any length but eight a FRAME_SIZE_ERROR
    #[test]
    fn a_ping_on_a_stream_or_of_the_wrong_length_is_a_connection_error() {
        let mut events = Vec::new();
        let mut c = connected();
        assert!(
            c.feed(&frame(PING, 0, 1, b"12345678"), &mut events)
                .is_err()
        );
        let mut c = connected();
        assert!(c.feed(&frame(PING, 0, 0, b"1234567"), &mut events).is_err());
    }

    #[test]
    fn settings_are_acknowledged_and_applied() {
        let mut c = connected();
        let mut events = Vec::new();
        let payload = [0, 3, 0, 0, 0, 2]; // MAX_CONCURRENT_STREAMS = 2
        c.feed(&frame(SETTINGS, 0, 0, &payload), &mut events)
            .unwrap();
        let out = c.take_output().unwrap();
        assert_eq!(out[3], SETTINGS);
        assert_eq!(out[4], FLAG_ACK);
        assert!(c.start_stream(&[0x82], b"").is_some());
        assert!(c.start_stream(&[0x82], b"").is_some());
        assert!(c.start_stream(&[0x82], b"").is_none(), "limit applies");
    }

    /// Node with `headerTableSize: 0` answered the first flight and nothing
    /// after it: its SETTINGS cut the table below the 4096 an encoder starts
    /// with, and nghttp2 then demands that the next header block open with a
    /// size update (RFC 7541 Section 4.2), timing out every request whose
    /// block does not.
    #[test]
    fn a_lower_header_table_size_opens_the_next_block_with_a_size_update() {
        let mut c = connected();
        let mut events = Vec::new();
        let mut settings = |c: &mut Connection, size: u32| {
            let mut payload = SETTINGS_HEADER_TABLE_SIZE.to_be_bytes().to_vec();
            payload.extend_from_slice(&size.to_be_bytes());
            c.feed(&frame(SETTINGS, 0, 0, &payload), &mut events)
                .unwrap();
            c.take_output();
        };
        let headers_payload = |c: &mut Connection| {
            let out = c.take_output().unwrap();
            assert_eq!(out[3], HEADERS);
            out[FRAME_HEADER_LEN..].to_vec()
        };

        settings(&mut c, 0);
        c.start_stream(&[0x82, 0x86], b"").unwrap();
        assert_eq!(
            headers_payload(&mut c),
            [0x20, 0x82, 0x86],
            "the block opens with a size update to 0"
        );
        c.start_stream(&[0x82, 0x86], b"").unwrap();
        assert_eq!(
            headers_payload(&mut c),
            [0x82, 0x86],
            "said once, it is not said again"
        );

        // Raising the limit obliges the encoder to nothing, and neither does
        // lowering it back to where the encoder already is
        settings(&mut c, 4096);
        settings(&mut c, 0);
        c.start_stream(&[0x82], b"").unwrap();
        assert_eq!(headers_payload(&mut c), [0x82]);

        // A peer that cuts to something above zero is told that figure
        let mut c = connected();
        settings(&mut c, 2048);
        c.start_stream(&[0x82], b"").unwrap();
        assert_eq!(headers_payload(&mut c), [0x3f, 0xe1, 0x0f, 0x82]);
        // A cut below that is owed again, since the encoder sat at 2048
        settings(&mut c, 1024);
        c.start_stream(&[0x82], b"").unwrap();
        assert_eq!(headers_payload(&mut c), [0x3f, 0xe1, 0x07, 0x82]);
    }

    /// The size update counts towards the frame the block is split over
    #[test]
    fn a_size_update_is_split_with_the_block_it_opens() {
        let mut c = connected();
        let mut events = Vec::new();
        c.feed(&frame(SETTINGS, 0, 0, &[0, 1, 0, 0, 0, 0]), &mut events)
            .unwrap();
        c.take_output();
        c.peer_max_frame = 16;
        let block = [0x00u8; 20];
        c.start_stream(&block, b"").unwrap();
        let out = c.take_output().unwrap();
        // HEADERS carrying 16 bytes, then CONTINUATION with the last 5
        assert_eq!(out[..4], [0, 0, 16, HEADERS]);
        assert_eq!(out[FRAME_HEADER_LEN], 0x20, "the update leads");
        let rest = &out[FRAME_HEADER_LEN + 16..];
        assert_eq!(rest[..5], [0, 0, 5, CONTINUATION, FLAG_END_HEADERS]);
        assert_eq!(rest.len(), FRAME_HEADER_LEN + 5);
    }

    /// The id field is 31 bits with the top one reserved, so past the last id
    /// the reserved bit would go on the wire and the peer would see a stream
    /// it cannot have. A connection that has run out has to be replaced, so it
    /// refuses new streams the way one that got a GOAWAY does.
    #[test]
    fn a_connection_that_runs_out_of_stream_ids_opens_no_more() {
        let mut c = connected();
        c.next_id = MAX_STREAM_ID;
        assert_eq!(
            c.start_stream(&[0x82], b""),
            Some(MAX_STREAM_ID),
            "the last id is usable"
        );
        assert!(c.stream_ids_exhausted());
        assert!(!c.can_open());
        assert!(
            c.start_stream_with(&[0x82], b"", |_| panic!("claimed a refused stream"))
                .is_none(),
            "and there is no next"
        );
    }

    #[test]
    fn goaway_stops_new_streams() {
        let mut c = connected();
        let mut events = Vec::new();
        c.feed(&frame(GOAWAY, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 0]), &mut events)
            .unwrap();
        assert!(matches!(events[0], Event::Goaway));
        assert!(c.start_stream(&[0x82], b"").is_none());
    }

    /// nginx with keepalive_requests 20 and 32 streams in flight: the GOAWAY
    /// names stream 39, and 1, 3 .. 39 are still answered while 41 onwards
    /// never were. Those come back as unprocessed the moment the GOAWAY is
    /// read, and the answered ones end as they always did.
    #[test]
    fn goaway_gives_back_the_streams_above_its_last_stream_id() {
        let mut c = connected();
        let mut events = Vec::new();
        for _ in 0..4 {
            c.start_stream(&[0x82], b"").unwrap();
        }
        c.take_output();
        // Last stream 3, NO_ERROR
        c.feed(&frame(GOAWAY, 0, 0, &[0, 0, 0, 3, 0, 0, 0, 0]), &mut events)
            .unwrap();
        let unprocessed: Vec<u32> = events
            .iter()
            .filter_map(|e| match e {
                Event::Unprocessed { stream_id } => Some(*stream_id),
                _ => None,
            })
            .collect();
        assert_eq!(unprocessed, [5, 7]);
        assert!(matches!(events.last(), Some(Event::Goaway)));

        // 1 and 3 are still the peer's to answer
        events.clear();
        c.feed(
            &frame(HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, 3, &[0x88]),
            &mut events,
        )
        .unwrap();
        assert!(
            matches!(events[1], Event::End { stream_id: 3, .. }),
            "{events:?}"
        );
        // And a late answer on a stream given back is not a second ending
        events.clear();
        c.feed(
            &frame(HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, 5, &[0x88]),
            &mut events,
        )
        .unwrap();
        assert!(
            !events.iter().any(|e| matches!(e, Event::End { .. })),
            "{events:?}"
        );
    }

    /// Node with maxConcurrentStreams: 8 refused 92 of the 100 streams in
    /// the first flight, and every one was an error. A refusal is not an
    /// answer: the request goes back to be sent again.
    #[test]
    fn a_refused_stream_is_given_back() {
        let mut c = connected();
        let mut events = Vec::new();
        for _ in 0..12 {
            c.start_stream(&[0x82], b"").unwrap();
        }
        c.take_output();
        c.feed(
            &frame(RST_STREAM, 0, 17, &REFUSED_STREAM.to_be_bytes()),
            &mut events,
        )
        .unwrap();
        assert!(
            matches!(events[..], [Event::Unprocessed { stream_id: 17 }]),
            "{events:?}"
        );

        // Any other code is a stream that went wrong
        events.clear();
        c.feed(&frame(RST_STREAM, 0, 21, &[0, 0, 0, 8]), &mut events)
            .unwrap();
        assert!(
            matches!(events[..], [Event::Reset { stream_id: 21 }]),
            "{events:?}"
        );
    }

    #[test]
    fn a_short_rst_stream_is_malformed() {
        let mut c = connected();
        let mut events = Vec::new();
        assert!(
            c.feed(&frame(RST_STREAM, 0, 1, &[0, 0, 7]), &mut events)
                .is_err()
        );
    }

    #[test]
    fn a_short_goaway_is_malformed() {
        let mut c = connected();
        let mut events = Vec::new();
        assert!(
            c.feed(&frame(GOAWAY, 0, 0, &[0, 0, 0, 1]), &mut events)
                .is_err()
        );
    }

    /// A client has no stream of the server's to name, so the field is 0
    /// whatever it has opened itself
    #[test]
    fn our_goaway_names_no_stream() {
        let mut c = connected();
        c.start_stream(&[0x82], b"").unwrap();
        c.start_stream(&[0x82], b"").unwrap();
        c.take_output();
        c.send_goaway();
        let out = c.take_output().unwrap();
        assert_eq!(out[3], GOAWAY);
        assert_eq!(
            &out[FRAME_HEADER_LEN..],
            &[0u8; 8],
            "last stream 0, NO_ERROR"
        );
    }

    #[test]
    fn padded_headers_are_trimmed() {
        let mut c = connected();
        let id = c.start_stream(&[0x82], b"").unwrap();
        c.take_output();
        let mut events = Vec::new();
        // One pad-length byte, the block, then two padding bytes
        let payload = [2u8, 0x88, 0, 0];
        c.feed(
            &frame(
                HEADERS,
                FLAG_END_HEADERS | FLAG_END_STREAM | FLAG_PADDED,
                id,
                &payload,
            ),
            &mut events,
        )
        .unwrap();
        assert!(matches!(events[0], Event::Status { status: 200, .. }));
    }

    #[test]
    fn window_update_credit_is_returned_in_bulk() {
        let mut c = connected();
        let id = c.start_stream(&[0x82], b"").unwrap();
        c.take_output();
        let mut events = Vec::new();
        let body = vec![0u8; 16384];
        c.feed(&frame(HEADERS, FLAG_END_HEADERS, id, &[0x88]), &mut events)
            .unwrap();
        // Well short of the refresh threshold: no update yet
        for _ in 0..16 {
            c.feed(&frame(DATA, 0, id, &body), &mut events).unwrap();
        }
        assert!(c.take_output().is_none());
        c.recv_consumed = WINDOW_REFRESH - 1;
        c.feed(&frame(DATA, 0, id, &[0]), &mut events).unwrap();
        let out = c.take_output().unwrap();
        assert_eq!(out[3], WINDOW_UPDATE);
    }
    #[test]
    fn a_late_reset_does_not_swallow_another_stream() {
        // A server that answers without reading the request body ends the
        // stream and then resets it. That RST_STREAM lands after the next
        // request has gone out, and retiring streams by count rather than by
        // id let it take the new stream's place: the new stream's own end was
        // then ignored and it never completed.
        let mut c = connected();
        let mut events = Vec::new();

        let first = c.start_stream(&[0x82], b"body").unwrap();
        c.feed(
            &frame(HEADERS, FLAG_END_HEADERS, first, &[0x88]),
            &mut events,
        )
        .unwrap();
        c.feed(&frame(DATA, FLAG_END_STREAM, first, b""), &mut events)
            .unwrap();
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::End { stream_id, .. } if *stream_id == first))
        );

        let second = c.start_stream(&[0x82], b"body").unwrap();
        // The reset for the finished stream arrives while `second` is open
        c.feed(&frame(RST_STREAM, 0, first, &[0, 0, 0, 0]), &mut events)
            .unwrap();

        events.clear();
        c.feed(
            &frame(HEADERS, FLAG_END_HEADERS, second, &[0x88]),
            &mut events,
        )
        .unwrap();
        c.feed(&frame(DATA, FLAG_END_STREAM, second, b""), &mut events)
            .unwrap();
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::End { stream_id, .. } if *stream_id == second)),
            "the second stream has to finish too, got {events:?}"
        );
    }
    /// Walk the DATA frames in `out` for `stream`, returning the bytes they
    /// carry and whether one of them ended the stream
    fn data_sent(out: &[u8], stream: u32) -> (usize, bool) {
        let mut pos = 0;
        let (mut bytes, mut ended) = (0, false);
        while pos + FRAME_HEADER_LEN <= out.len() {
            let len = u32::from_be_bytes([0, out[pos], out[pos + 1], out[pos + 2]]) as usize;
            let kind = out[pos + 3];
            let flags = out[pos + 4];
            let id = u32::from_be_bytes([out[pos + 5], out[pos + 6], out[pos + 7], out[pos + 8]]);
            if kind == DATA && id == stream {
                bytes += len;
                ended |= flags & FLAG_END_STREAM != 0;
            }
            pos += FRAME_HEADER_LEN + len;
        }
        (bytes, ended)
    }

    #[test]
    fn a_body_larger_than_the_window_leaves_as_credit_arrives() {
        // Both windows start at 65535. A body bigger than that used to mean
        // the stream was never opened, and nothing opened it later either.
        let mut c = connected();
        let body = vec![b'a'; 100_000];

        let id = c
            .start_stream(&[0x82], &body)
            .expect("the stream opens even though the body does not fit");
        let out = c.take_output().unwrap();
        let (sent, ended) = data_sent(&out, id);
        assert_eq!(sent, 65535, "only what the window allows goes out");
        assert!(!ended, "the stream cannot end with the body unfinished");

        // The peer reads the body and returns credit on both windows
        let mut events = Vec::new();
        let credit = 100_000u32.to_be_bytes();
        c.feed(&frame(WINDOW_UPDATE, 0, 0, &credit), &mut events)
            .unwrap();
        c.feed(&frame(WINDOW_UPDATE, 0, id, &credit), &mut events)
            .unwrap();
        c.pump_bodies(&body);

        let out = c.take_output().unwrap();
        let (rest, ended) = data_sent(&out, id);
        assert_eq!(sent + rest, body.len(), "the whole body goes out");
        assert!(ended, "the last frame ends the stream");
    }

    #[test]
    fn a_stream_window_alone_does_not_release_the_body() {
        // Credit on the stream is not credit on the connection; sending on the
        // strength of one alone would overrun the other
        let mut c = connected();
        let body = vec![b'a'; 100_000];
        let id = c.start_stream(&[0x82], &body).unwrap();
        c.take_output();

        let mut events = Vec::new();
        c.feed(
            &frame(WINDOW_UPDATE, 0, id, &100_000u32.to_be_bytes()),
            &mut events,
        )
        .unwrap();
        c.pump_bodies(&body);
        assert!(
            c.take_output().is_none(),
            "the connection window is still empty"
        );
    }
    #[test]
    fn no_more_streams_are_opened_than_a_silent_peer_is_likely_to_take() {
        // The first flight goes out with the client preface, a round trip
        // before the peer's SETTINGS arrives, so "unlimited until told
        // otherwise" means opening every stream the run asks for and having
        // the excess refused. 800 requests at 400 streams came back with 600
        // of them reset by httpd, h2o and nghttpx.
        let mut c = Connection::new();
        c.initiate();
        let mut opened = 0;
        while c.start_stream(&[0x82], b"").is_some() {
            opened += 1;
            assert!(opened <= 1000, "start_stream never refuses");
        }
        assert_eq!(opened, ASSUMED_MAX_CONCURRENT as usize);

        // And the peer's own figure replaces it as soon as it says
        let mut events = Vec::new();
        let mut payload = Vec::new();
        payload.extend_from_slice(&SETTINGS_MAX_CONCURRENT_STREAMS.to_be_bytes());
        payload.extend_from_slice(&300u32.to_be_bytes());
        c.feed(&frame(SETTINGS, 0, 0, &payload), &mut events)
            .unwrap();
        assert!(c.can_open(), "the peer allows more than we assumed");
    }
}
