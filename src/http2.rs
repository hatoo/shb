//! HTTP/2 benchmark worker (h2c prior knowledge, or ALPN "h2" over TLS)
//!
//! The protocol itself lives in [`conn`] and [`hpack`]; this module moves its
//! bytes with io_uring and turns its events into statistics.

mod conn;
mod hpack;
use hpack::{DynamicTable, Table};

mod transport;
use transport::{FeedStatus, Plaintext, Tls, Transport};

use std::net::TcpStream;
use std::os::fd::{FromRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::clock::Instant;

use self::conn::{Connection, Event, RequestHeaders};
use crate::budget::{Budget, Counted, RunBudget, RunControl, Timed};
use crate::buf_ring::{BufRing, RECV_BUF_SIZE};

use crate::rate::Pacer;
#[cfg(test)]
use crate::rate::Unlimited;
use crate::ready::ReadySlots;
use crate::stats::Stats;
use crate::target::Target;
use crate::tls::{TlsSession, TlsSetup};
use crate::uring::{
    self, CONN_IDX_BITS, OP_CONNECT, OP_CONNECT_TIMEOUT, OP_RECV, OP_SEND, TIMEOUT_USER_DATA,
};
use anyhow::{Context, Result, bail};
use io_uring::{Submitter, cqueue, squeue, types};

pub use crate::budget::Timeouts;

impl<B: RunBudget> RunControl<B> {
    fn stop<T: Transport, D: Table>(&mut self, conns: &mut [Conn<T, D>], stats: &mut Stats) {
        if self.stop_issuing() {
            // These attempts were waiting for an answer on their connection
            // before becoming retryable. Once issuing ends they cannot retry.
            for conn in conns {
                stats.errors += std::mem::take(&mut conn.held);
            }
        }
    }

    fn refresh<T: Transport, D: Table>(&mut self, conns: &mut [Conn<T, D>], stats: &mut Stats) {
        if !self.stopped && self.issuing_ended() {
            self.stop(conns, stats);
        }
    }

    fn fail_connect(
        &self,
        stats: &mut Stats,
        started: &mut u64,
        pace: &mut impl Pacer,
        conn_idx: usize,
    ) {
        // No synthetic request is charged for an idle handshake after issuing
        // has stopped. Existing live streams are still failed separately.
        if self.may_start(*started) && pace.ready() {
            // Make one admission decision for both the trace and the ledger.
            pace.claim(conn_idx, u64::MAX);
            pace.discard(conn_idx, u64::MAX);
            fail_connect(stats, started, self.budget);
        }
    }
}

// Estimate a burst of small responses (about 50 bytes each including framing).
// Round up in 8 KiB steps so intermediate stream counts fit without doubling
// every buffer in the ring. Larger responses can span multiple receives.
fn recv_buffer_size(parallel: usize) -> usize {
    // Preserve the 64 KiB minimum at 1024 streams, where 56 KiB lost throughput.
    let minimum = if parallel >= 1024 {
        64 * 1024
    } else {
        RECV_BUF_SIZE
    };
    parallel
        .saturating_mul(50)
        .clamp(minimum, 128 * 1024)
        .next_multiple_of(8 * 1024)
}

/// Build the HPACK block sent for every request on every connection
///
/// They are encoded once and then memcpy'd per request; nothing in them
/// depends on the stream or the connection.
fn build_header_block(target: &Target) -> Vec<u8> {
    let headers = crate::target::multiplexed_headers(&target.headers);
    hpack::encode_request(
        &target.method,
        if target.tls { "https" } else { "http" },
        &target.authority,
        &target.path,
        &headers,
        target.body.len(),
    )
}

/// Whether a run has had its one warning yet
static WARNED: AtomicBool = AtomicBool::new(false);

/// What to say about a server that would not take h2 in the handshake
const NO_H2: &str = "server did not negotiate h2; does it speak HTTP/2?";

/// Say something once per run, on stderr
///
/// What goes wrong in a run is a count in the report, not a message, since a
/// server under load goes wrong thousands of times a second. A server that
/// is not speaking HTTP/2 at all is a different thing: every request will be
/// an error and the report cannot say why, so the first such connection of
/// the run says it - once, however many workers and connections meet it.
fn warn_once(what: &str) {
    if !WARNED.swap(true, Ordering::Relaxed) {
        eprintln!("{what}");
    }
}

struct Conn<T: Transport = Plaintext, D: Table = ()> {
    fd: RawFd,
    /// Whether the TCP connection is established (true after a successful Connect CQE)
    connected: bool,
    /// HTTP/2 connection state machine (recreated per TCP connection)
    h2: Option<Connection<D>>,
    transport: T,
    /// Bytes currently being sent; must stay untouched while a Send is in flight
    out: Vec<u8>,
    out_off: usize,
    /// Whether a Send SQE is in flight for `out`
    sending: bool,
    /// Whether a multishot recv is active (cleared by a CQE without the MORE flag)
    recv_armed: bool,
    /// GOAWAY received: no new streams, reconnect once in-flight streams drain
    goaway: bool,
    /// Reconnect generation. Incremented on every close; CQEs from an old
    /// generation (e.g. a cancelled multishot recv) are identified via
    /// user_data and ignored
    generation: u64,
    /// Responses received on this connection since it was opened
    answered: u64,
    /// Unprocessed requests still counted in `started` until this connection
    /// completes its first response. If it never does, count them as errors.
    held: u64,
    /// When this connection was last seen with a request in flight, or was
    /// last started. What --timeout measures on a connection that has
    /// nothing in flight and something still to send.
    idle_since: Instant,
}

impl<T: Transport, D: Table> Conn<T, D> {
    fn live(&self) -> usize {
        self.h2.as_ref().map_or(0, |h| h.open.len())
    }
    fn oldest(&self) -> Option<Instant> {
        Some(self.h2.as_ref()?.open.slot(0)?.start)
    }
    #[cfg(test)]
    fn mock_open(&mut self, id: u64, start: Instant) {
        self.h2
            .get_or_insert_with(Connection::with_table)
            .mock_open(id, start);
    }

    fn new() -> Self {
        Conn {
            fd: -1,
            connected: false,
            h2: None,
            transport: T::default(),
            out: Vec::new(),
            out_off: 0,
            sending: false,
            recv_armed: false,
            goaway: false,
            generation: 0,
            answered: 0,
            held: 0,
            idle_since: Instant::now(),
        }
    }

    fn close(&mut self) {
        if self.fd >= 0 {
            // Close by turning the fd back into a TcpStream and dropping it
            drop(unsafe { TcpStream::from_raw_fd(self.fd) });
            self.fd = -1;
        }
        self.connected = false;
        self.recv_armed = false;
        self.sending = false;
        self.goaway = false;
        self.out.clear();
        self.out_off = 0;
        self.h2 = None;
        self.transport.reset();

        self.answered = 0;
        self.held = 0;
        self.idle_since = Instant::now();
        // Bump the generation so CQEs of operations on the old connection are ignored
        self.generation = (self.generation + 1) & uring::GENERATION_MASK;
    }

    /// Count all in-flight requests as errors (used when the connection dies),
    /// and with them whatever the peer gave back while this connection had
    /// answered nothing: it has now answered nothing at all, and those were
    /// not requests it declined but a connection it declined
    fn fail_inflight(&mut self, stats: &mut Stats) {
        stats.errors += self.live() as u64 + self.held;
        if let Some(h2) = self.h2.as_mut() {
            h2.open.clear();
        }
        self.held = 0;
    }

    fn timed_out(&mut self, now: Instant, limit: Duration, may_start: bool) -> bool {
        if let Some(oldest) = self.oldest() {
            self.idle_since = now;
            // fill_streams_paced timestamps requests once, in increasing stream-id
            // order. Ring keeps the oldest live request at slot zero, even
            // after out-of-order completions and compaction. If it has not
            // expired, no younger request can have expired either.
            now.duration_since(oldest) >= limit
        } else {
            // Nothing in flight and something still to send is a wait on
            // SETTINGS, a handshake, or a refused first flight. An exhausted
            // budget owes no idle connection a response, and a connection
            // that has not connected yet has its own connect timeout.
            self.connected
                && (self.held > 0 || may_start)
                && now.duration_since(self.idle_since) >= limit
        }
    }
}

impl<T: Transport, D: Table> Drop for Conn<T, D> {
    fn drop(&mut self) {
        // The worker drops its ring before its connections, including when
        // submission/cancellation fails and it exits without normal teardown.
        self.close();
    }
}

/// Open new streams until the parallelism target or the request budget is hit
///
/// Stops early when start_stream refuses (e.g. the peer's
/// SETTINGS_MAX_CONCURRENT_STREAMS limit); filling is retried after
/// completions.
#[cfg(test)]
fn fill_streams<B: RunBudget, T: Transport, D: Table>(
    conn: &mut Conn<T, D>,
    header_block: &[u8],
    body: &[u8],
    parallel: usize,
    started: &mut u64,
    control: &RunControl<B>,
) {
    fill_streams_paced(
        conn,
        &RequestHeaders::new(header_block.to_vec(), parallel),
        body,
        parallel,
        started,
        control,
        &mut Unlimited,
        0,
    );
}

#[allow(clippy::too_many_arguments)]
fn fill_streams_paced<P: Pacer, B: RunBudget, T: Transport, D: Table>(
    conn: &mut Conn<T, D>,
    headers: &RequestHeaders,
    body: &[u8],
    parallel: usize,
    started: &mut u64,
    control: &RunControl<B>,
    pace: &mut P,
    conn_idx: usize,
) {
    let Some(h2) = conn.h2.as_mut() else {
        return;
    };
    // Nothing leaves a TLS connection until its handshake is done, so a
    // stream opened before then is timed from before its request could go:
    // the first flight of every connection carried the handshake in its
    // latency, and a run at 50 connections reported a p50 of 24 ms against
    // 77 µs at one. The recv that finishes the handshake opens them instead.
    if conn.transport.is_handshaking() {
        return;
    }
    // A body that did not fit the windows when its stream opened leaves as the
    // peer grants credit, which is what has just arrived. That holds after a
    // GOAWAY too: the streams below its line are still going to be answered,
    // and only once their bodies have arrived
    h2.pump_bodies(body);
    if conn.goaway || control.stopped {
        return;
    }
    // Only unlimited, untraced batches share a start time. Draining
    // duration runs must still check their deadline before each admission.
    if !P::ENABLED && !P::TRACE && !control.drain && body.is_empty() && parallel > 1 {
        let remaining = control
            .budget
            .expected_requests()
            .unwrap_or(u64::MAX)
            .saturating_sub(*started);
        if let Some(n) = h2.start_batch(headers, parallel, remaining) {
            *started += n as u64;
            conn.goaway = h2.stream_ids_exhausted();
            return;
        }
    }
    // Streams opened together are flushed together. Keep individual
    // starts after each admission for rate scheduling and request traces.
    let mut batch_start = None;
    while h2.open.len() < parallel && control.may_start(*started) && pace.ready() {
        let opened = h2.start_stream_with(headers.block(), body, |stream_id| {
            pace.claim(conn_idx, stream_id as u64);
            let request_start = if P::ENABLED || P::TRACE {
                Instant::now()
            } else {
                *batch_start.get_or_insert_with(Instant::now)
            };
            pace.trace_start(conn_idx, stream_id as u64, request_start, conn.generation);
            request_start
        });
        if opened.is_none() {
            break;
        }
        *started += 1;
    }
    // Out of stream ids: this connection can carry no more requests, which is
    // the state a GOAWAY leaves it in, so it drains and is replaced the same
    // way.
    if h2.stream_ids_exhausted() {
        conn.goaway = true;
    }
}

/// Finish kernel access to this socket and its send storage before reusing the
/// connection. Closing the raw fd or replacing the fixed slot alone does neither.
fn retire<T: Transport, D: Table>(
    submitter: &Submitter<'_>,
    sq: &mut squeue::SubmissionQueue<'_>,
    conn_idx: usize,
    conn: &mut Conn<T, D>,
) -> Result<()> {
    if conn.fd >= 0 {
        // Fixed-file SQEs resolve their socket at submission. A partial send
        // or ENOBUFS rearm queued in this batch must still bind to the old slot.
        sq.sync();
        while !sq.is_empty() {
            match submitter.submit() {
                Ok(0) => bail!("io_uring made no progress before HTTP/2 socket retirement"),
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e).context("submit before HTTP/2 socket retirement failed"),
            }
            sq.sync();
        }
        // Synchronous cancellation (Linux 6.0, like RecvMulti) covers sends,
        // receives and connects on this slot. A canceled connect also ends its
        // linked timeout. Do not clear out until a blocked Send has stopped
        // reading it; consuming an SQE alone is not sufficient.
        let cancel = types::CancelBuilder::fd(types::Fixed(conn_idx as u32)).all();
        match submitter.register_sync_cancel(Some(Duration::from_secs(1).into()), cancel) {
            Ok(()) => {}
            // Operations may already have completed with CQEs still unreaped.
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
            Err(e) => return Err(e).context("cancel retired HTTP/2 I/O failed"),
        }
        submitter
            .register_files_update(conn_idx as u32, &[-1])
            .context("unregister retired HTTP/2 socket failed")?;
    }
    conn.close();
    Ok(())
}

/// Admission changes only when this connection handles I/O, times out, or
/// opens streams. Body/window progress is still processed on receive events.
fn ready_to_start<T: Transport, D: Table>(conn: &Conn<T, D>, parallel: usize) -> bool {
    conn.fd < 0
        || (!conn.transport.is_handshaking()
            && !conn.goaway
            && conn.live() < parallel
            && conn.h2.as_ref().is_some_and(Connection::can_open))
}

/// Move pending h2 output into the send buffer and submit it, unless a send
/// is already in flight
fn flush<T: Transport, D: Table>(
    submitter: &Submitter<'_>,
    sq: &mut squeue::SubmissionQueue<'_>,
    conn_idx: usize,
    conn: &mut Conn<T, D>,
) -> Result<()> {
    if conn.sending {
        return Ok(());
    }
    let Some(h2) = conn.h2.as_mut() else {
        return Ok(());
    };
    if conn.transport.prepare_output(h2, &mut conn.out)? {
        conn.out_off = 0;
        conn.sending = true;
        uring::push_send_slice(submitter, sq, conn_idx, conn.generation, &conn.out)?;
    }
    Ok(())
}

/// Pending connection slots, kept outside Conn so close/reconnect does not
/// discard a mark. Bits coalesce completions without per-mark allocation.
/// Scanning these contiguous words also retains connection-index flush order.
struct PendingFlush {
    words: Vec<u64>,
}

impl PendingFlush {
    fn new(connections: usize) -> Self {
        Self {
            words: vec![0; connections.div_ceil(64)],
        }
    }

    fn mark(&mut self, conn_idx: usize) {
        self.words[conn_idx / 64] |= 1 << (conn_idx % 64);
    }

    fn drain(&mut self, mut flush: impl FnMut(usize) -> Result<()>) -> Result<()> {
        for (word_idx, word) in self.words.iter_mut().enumerate() {
            let mut ready = std::mem::take(word);
            // A dense batch needs no bit search. Keep the ordinary bulk
            // path as a sequential loop over the whole group of slots.
            if ready == u64::MAX {
                for conn_idx in word_idx * 64..(word_idx + 1) * 64 {
                    flush(conn_idx)?;
                }
                continue;
            }
            while ready != 0 {
                let conn_idx = word_idx * 64 + ready.trailing_zeros() as usize;
                ready &= ready - 1;
                flush(conn_idx)?;
            }
        }
        Ok(())
    }
}

/// One flush per marked slot, using the current connection generation.
fn flush_pending<T: Transport, D: Table>(
    submitter: &Submitter<'_>,
    sq: &mut squeue::SubmissionQueue<'_>,
    conns: &mut [Conn<T, D>],
    pending: &mut PendingFlush,
) -> Result<()> {
    pending.drain(|conn_idx| flush(submitter, sq, conn_idx, &mut conns[conn_idx]))
}

/// Account for sends completed by the last submission, after the request
/// budget was met. This pass does not retry partial sends or process responses.
/// The later best-effort GOAWAY uses libc::send and remains outside this count.
fn drain_final_completions<T: Transport, D: Table>(
    cq: &mut cqueue::CompletionQueue<'_>,
    conns: &mut [Conn<T, D>],
    buf_ring: &mut BufRing,
    stats: &mut Stats,
) {
    cq.sync();
    for cqe in cq {
        let (ud, res, flags) = (cqe.user_data(), cqe.result(), cqe.flags());
        if let Some(bid) = cqueue::buffer_select(flags) {
            buf_ring.recycle(bid);
        }
        if uring::wait::is_control(ud) {
            continue;
        }
        let (op, conn_idx, generation) = uring::decode_user_data(ud);
        let conn = &mut conns[conn_idx];
        if op == OP_SEND && generation == conn.generation && res > 0 {
            stats.bytes_sent += res as u64;
            conn.out_off += res as usize;
            conn.sending = conn.out_off < conn.out.len();
        }
    }
}

/// Unpaced, untraced receives need the status and latency of each success.
/// Keep control events for the worker so it can settle retries after parsing.
struct Direct<'a> {
    stats: &'a mut Stats,
    events: &'a mut Vec<Event>,
    pending: Option<Responses>,
}

struct Responses {
    end: Instant,
    start: Instant,
    status: u16,
    count: usize,
}

impl conn::EventSink for Direct<'_> {
    fn push(&mut self, event: Event) {
        self.events.push(event);
    }

    #[inline(always)]
    fn end(&mut self, _: u32, status: u16, start: Instant) {
        // TLS can deliver several plaintext slices in one receive. All
        // responses share its first completion time, even across groups.
        let end = match &mut self.pending {
            Some(group) if group.start == start && group.status == status => {
                group.count += 1;
                return;
            }
            Some(group) => {
                group.record(self.stats);
                group.end
            }
            None => Instant::now(),
        };
        self.pending = Some(Responses {
            start,
            end,
            status,
            count: 1,
        });
    }
}

impl Responses {
    fn record(&self, stats: &mut Stats) {
        stats.record_successes_at(self.status, self.start, self.end, self.count);
    }
}

impl Drop for Direct<'_> {
    fn drop(&mut self) {
        // Keep completed responses even if parsing a later frame failed.
        if let Some(group) = &self.pending {
            group.record(self.stats);
        }
    }
}

/// Adapt synthetic events to the worker path used after parsing a response.
#[cfg(test)]
fn process_events<T: Transport, D: Table>(
    conn: &mut Conn<T, D>,
    events: &[Event],
    stats: &mut Stats,
    started: &mut u64,
    retry: bool,
) {
    // These worker fixtures synthesize events without calling feed.
    let mut events = events.to_vec();
    for event in &mut events {
        match event {
            Event::End {
                stream_id, start, ..
            } => {
                *start = conn
                    .h2
                    .as_mut()
                    .unwrap()
                    .open
                    .take((*stream_id).into())
                    .unwrap()
                    .start;
            }
            Event::Reset { stream_id } | Event::Unprocessed { stream_id } => {
                assert!(
                    conn.h2
                        .as_mut()
                        .unwrap()
                        .open
                        .take((*stream_id).into())
                        .is_some()
                );
            }
            _ => {}
        }
    }
    process_events_paced(conn, &events, stats, started, retry, &mut Unlimited, 0);
}

/// Account for completed, reset and unprocessed streams.
///
/// Paced runs count each attempt. When retries are enabled on an unpaced
/// run, refund unprocessed streams once the connection has answered at
/// least one request. GOAWAY can precede those responses, so hold early
/// rejections until then. This also bounds retries on a counted run when
/// the peer rejects every stream on every connection.
#[allow(clippy::too_many_arguments)]
fn process_events_paced<P: Pacer, T: Transport, D: Table>(
    conn: &mut Conn<T, D>,
    events: &[Event],
    stats: &mut Stats,
    started: &mut u64,
    retry: bool,
    pace: &mut P,
    conn_idx: usize,
) {
    for event in events {
        match *event {
            Event::Status { stream_id, status } => {
                if P::TRACE {
                    pace.trace_status(conn_idx, stream_id as u64, status);
                }
            }
            Event::End {
                stream_id,
                status,
                start,
            } => {
                // Only pacing and tracing need the stream ID for successful responses.
                pace.record(stats, status, start, conn_idx, stream_id as u64);
                conn.answered += 1;
                // The connection does answer, so what it gave back
                // before this can go and be sent again.
                *started -= conn.held;
                conn.held = 0;
            }
            Event::Reset { stream_id } => {
                pace.trace_failure(conn_idx, stream_id as u64, crate::trace::Outcome::Reset);
                stats.errors += 1;
                pace.discard(conn_idx, stream_id as u64);
            }
            Event::Unprocessed { stream_id } => {
                pace.trace_failure(conn_idx, stream_id as u64, crate::trace::Outcome::Rejected);
                // A rate slot is one attempt. Retrying as a fresh arrival
                // would erase its original queue delay and distort load.
                if P::ENABLED || !retry {
                    stats.errors += 1;
                } else if conn.answered > 0 {
                    *started -= 1;
                } else {
                    conn.held += 1;
                }
                pace.discard(conn_idx, stream_id as u64);
            }
            Event::Goaway => conn.goaway = true,
        }
    }
}

/// Failed connection attempts consume an unassigned request so an unreachable
/// peer cannot keep a counted run open forever. Attempts do not reserve one:
/// another connection may have opened every remaining request before this
/// failure arrived. Those live requests still need their responses measured.
fn fail_connect<B: RunBudget>(stats: &mut Stats, started: &mut u64, budget: B) {
    if budget.may_start(*started) {
        stats.errors += 1;
        stats.connect_errors += 1;
        *started += 1;
    }
}

/// Benchmark loop of a single HTTP/2 worker thread
///
/// On http:// speaks h2c with prior knowledge (no Upgrade dance): the client
/// preface is sent immediately after the TCP connect. On https:// the
/// protocol is negotiated via ALPN "h2". Up to `parallel` streams are kept in
/// flight per connection.
#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub fn run_worker(
    target: &Target,
    tls_setup: Option<&TlsSetup>,
    connections: usize,
    budget: Budget,
    batch_config: uring::BatchConfig,
    busy_poll: bool,
    timeouts: Timeouts,
    parallel: usize,
) -> Result<Stats> {
    run_worker_paced(
        target,
        tls_setup,
        connections,
        budget,
        batch_config,
        busy_poll,
        timeouts,
        parallel,
        false,
        Unlimited,
    )
}

// Resolve pacing first: even duration-based rate schedules have an exact
// arrival count. Select the concrete budget once, before entering the worker.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn run_worker_paced<P: Pacer>(
    target: &Target,
    tls_setup: Option<&TlsSetup>,
    connections: usize,
    budget: Budget,
    batch_config: uring::BatchConfig,
    busy_poll: bool,
    timeouts: Timeouts,
    parallel: usize,
    dynamic_table: bool,
    pace: P,
) -> Result<Stats> {
    match (tls_setup, dynamic_table) {
        (Some(setup), true) => run_worker_with_transport::<P, Tls, Box<DynamicTable>>(
            target,
            setup,
            connections,
            budget,
            batch_config,
            busy_poll,
            timeouts,
            parallel,
            pace,
        ),
        (Some(setup), false) => run_worker_with_transport::<P, Tls, ()>(
            target,
            setup,
            connections,
            budget,
            batch_config,
            busy_poll,
            timeouts,
            parallel,
            pace,
        ),
        (None, true) => run_worker_with_transport::<P, Plaintext, Box<DynamicTable>>(
            target,
            &(),
            connections,
            budget,
            batch_config,
            busy_poll,
            timeouts,
            parallel,
            pace,
        ),
        (None, false) => run_worker_with_transport::<P, Plaintext, ()>(
            target,
            &(),
            connections,
            budget,
            batch_config,
            busy_poll,
            timeouts,
            parallel,
            pace,
        ),
    }
}

// Select transport once, keeping TLS branches out of the plaintext loop.
#[allow(clippy::too_many_arguments)]
fn run_worker_with_transport<P: Pacer, T: Transport, D: Table>(
    target: &Target,
    setup: &T::Setup,
    connections: usize,
    budget: Budget,
    batch_config: uring::BatchConfig,
    busy_poll: bool,
    timeouts: Timeouts,
    parallel: usize,
    pace: P,
) -> Result<Stats> {
    match pace.budget(budget) {
        Budget::Requests(n) => run_worker_with_budget::<P, _, T, D>(
            target,
            setup,
            connections,
            Counted(n),
            batch_config,
            busy_poll,
            timeouts,
            parallel,
            pace,
        ),
        Budget::Duration(d) => run_worker_with_budget::<P, _, T, D>(
            target,
            setup,
            connections,
            Timed(d),
            batch_config,
            busy_poll,
            timeouts,
            parallel,
            pace,
        ),
    }
}

// Keep each budget/pacer specialization out of the dispatcher so their
// event loops have independent stack/register allocation.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_worker_with_budget<P: Pacer, B: RunBudget, T: Transport, D: Table>(
    target: &Target,
    setup: &T::Setup,
    connections: usize,
    budget: B,
    batch_config: uring::BatchConfig,
    busy_poll: bool,
    timeouts: Timeouts,
    parallel: usize,
    mut pace: P,
) -> Result<Stats> {
    if connections == 0 || budget.is_empty() {
        let mut stats = Stats::default();
        pace.finish(&mut stats);
        return Ok(stats);
    }
    if connections > 1 << CONN_IDX_BITS {
        bail!(
            "too many connections per thread (max {})",
            1u64 << CONN_IDX_BITS
        );
    }

    let headers = RequestHeaders::new(build_header_block(target), parallel);
    // Reused across receives so events never allocate on the hot path
    let mut events: Vec<Event> = Vec::with_capacity(64);

    // Declare buf_ring / conns before the ring. Reverse drop order then
    // destroys the ring first (its teardown waits for in-flight operations to
    // be cancelled), preventing a use-after-free where the kernel writes into
    // buffers that have already been freed.
    let buf_entries = (connections * 2).next_power_of_two().clamp(64, 32768) as u16;
    let mut buf_ring = BufRing::with_buffer_size(buf_entries, recv_buffer_size(parallel))?;
    let mut conns: Vec<Conn<T, D>> = Vec::with_capacity(connections);
    for _ in 0..connections {
        conns.push(Conn::new());
    }
    // One bit per slot, reused across batches without allocation.
    let mut pending_flush = PendingFlush::new(connections);

    let mut ready = P::ENABLED.then(|| ReadySlots::new(connections));
    let mut wait_timer = P::ENABLED.then(uring::wait::Wait::default);
    let mut ring = uring::build_worker_ring(connections)?;
    let batch = batch_config.for_streams(parallel, ring.params().is_feature_min_timeout());
    // Kept alive so that enter can use the registered ring fd; submitter, sq
    // and cq are disjoint borrows, and the ring is not touched from here on
    let (submitter, mut sq, mut cq) = ring.split();
    let submitter = uring::register_worker(submitter, connections, &buf_ring)?;
    if let Some(timer) = &wait_timer {
        timer.subscribe(&submitter, &mut sq)?;
    }

    // The sockaddr / Timespec referenced by Connect SQEs must stay at a stable
    // address until completion
    let raw_addr = Box::new(socket2::SockAddr::from(target.addr));
    let connect_timeout = Box::new(types::Timespec::from(timeouts.connect));

    let mut stats = Stats::default();
    if let Some(n) = budget.expected_requests() {
        // A rate schedule can be much larger than the work a stalled peer
        // completes. Reserve samples gradually, not storage for its backlog.
        let reserve = if P::ENABLED { n.min(4096) } else { n };
        stats.latencies_ns.reserve_first_chunk(reserve as usize);
    }
    // Number of streams opened (requests actually begun). Failed connect
    // attempts also consume one unit of the request budget so that -n
    // terminates when the server is unreachable.
    let mut started: u64 = 0;

    // Keep the SQE's timespec alive across deferred submission.
    let _deadline = if !P::ENABLED
        && let Some(after) = budget.deadline()
    {
        Some(uring::arm_deadline(&submitter, &mut sq, after)?)
    } else {
        None
    };
    let mut control = RunControl::new(budget, timeouts.drain)?;

    // Kick off the initial connects (streams are opened on connect completion)
    for (i, conn) in conns.iter_mut().enumerate() {
        if !control.may_start(i as u64) {
            break;
        }
        conn.fd = uring::start_connect(
            &submitter,
            &mut sq,
            i,
            conn.generation,
            &target.addr,
            &raw_addr,
            &connect_timeout,
        )?;
    }

    if let Some(ready) = &mut ready {
        for (index, conn) in conns.iter().enumerate() {
            ready.set(index, ready_to_start(conn, parallel));
        }
    }

    // Reusable buffer for decrypted plaintext (TLS mode)
    let mut scratch = T::new_scratch();
    'outer: loop {
        pace.begin_turn();
        if P::ENABLED && pace.expired() {
            control.stop(&mut conns, &mut stats);
        }
        control.refresh(&mut conns, &mut stats);
        if control.done(&pace, started, stats.completed + stats.errors) {
            break;
        }
        if crate::shutdown::requested() {
            break;
        }
        if P::ENABLED {
            let ready = ready.as_mut().unwrap();
            let mut cursor = 0;
            while let Some(conn_idx) = ready.next(cursor) {
                if !control.may_start(started) || !pace.ready() {
                    break;
                }
                cursor = conn_idx + 1;
                let conn = &mut conns[conn_idx];
                if conn.fd < 0 {
                    conn.fd = uring::start_connect(
                        &submitter,
                        &mut sq,
                        conn_idx,
                        conn.generation,
                        &target.addr,
                        &raw_addr,
                        &connect_timeout,
                    )?;
                }
                let before = started;
                fill_streams_paced(
                    conn,
                    &headers,
                    &target.body,
                    parallel,
                    &mut started,
                    &control,
                    &mut pace,
                    conn_idx,
                );
                if started != before {
                    pending_flush.mark(conn_idx);
                }
                ready.set(conn_idx, ready_to_start(conn, parallel));
            }
            flush_pending(&submitter, &mut sq, &mut conns, &mut pending_flush)?;
        }
        // Pacing has its own compile-time wait path. Unlimited retains the
        // submission/wait or busy-poll behavior without timer management.
        if P::ENABLED {
            let mut deadline = pace.deadline();
            if let Some(limit) = timeouts.request {
                let request_deadline = conns
                    .iter()
                    .filter_map(|conn| {
                        if let Some(oldest) = conn.oldest() {
                            oldest.checked_add(limit)
                        } else {
                            let awaiting = if P::ENABLED {
                                conn.transport.is_handshaking() && pace.ready()
                            } else {
                                control.may_start(started)
                            };
                            if conn.connected && (conn.held > 0 || awaiting) {
                                conn.idle_since.checked_add(limit)
                            } else {
                                None
                            }
                        }
                    })
                    .min();
                deadline = uring::wait::earlier(deadline, request_deadline);
            }
            wait_timer
                .as_mut()
                .unwrap()
                .arm(&submitter, &mut sq, deadline)?;
            sq.sync();
            uring::wait::submit(&submitter, batch)?;
        } else if busy_poll {
            uring::submit_nonblocking(&submitter, &mut sq)?;
        } else {
            sq.sync();
            uring::submit_and_wait_timeout(&submitter, control.wait_timeout(), batch)?;
        }

        cq.sync();
        if P::ENABLED && pace.expired() {
            control.stop(&mut conns, &mut stats);
            if !control.drain {
                break;
            }
        }
        control.refresh(&mut conns, &mut stats);

        // A response that never comes would otherwise hold the run open for
        // ever: a wedged server is a result to report, not a reason to wait
        if let Some(limit) = timeouts.request {
            let now = Instant::now();
            for (conn_idx, conn) in conns.iter_mut().enumerate() {
                // In rate mode, waiting for peer stream capacity is queueing,
                // not an unanswered request. Only a live stream or a pending
                // TLS handshake can time out; preserve the old idle timeout
                // rule verbatim for Unlimited.
                let awaiting = if P::ENABLED {
                    conn.transport.is_handshaking() && pace.ready()
                } else {
                    control.may_start(started)
                };
                let wedged = conn.timed_out(now, limit, awaiting);
                if !wedged {
                    continue;
                }
                if conn.live() == 0 && conn.held == 0 {
                    // It carried nothing at all: a connect that did not work
                    // out, which is what it costs the budget
                    control.fail_connect(&mut stats, &mut started, &mut pace, conn_idx);
                }
                pace.trace_clear(conn_idx, crate::trace::Outcome::Timeout);
                conn.fail_inflight(&mut stats);
                pace.clear(conn_idx);
                retire(&submitter, &mut sq, conn_idx, conn)?;
                if control.may_start(started) && pace.ready() {
                    match uring::start_connect(
                        &submitter,
                        &mut sq,
                        conn_idx,
                        conn.generation,
                        &target.addr,
                        &raw_addr,
                        &connect_timeout,
                    ) {
                        Ok(fd) => conn.fd = fd,
                        Err(e) => {
                            eprintln!("reconnect failed: {e}");
                            break 'outer;
                        }
                    }
                }
                if P::ENABLED {
                    ready
                        .as_mut()
                        .unwrap()
                        .set(conn_idx, ready_to_start(conn, parallel));
                }
            }
        }

        for cqe in &mut cq {
            let (ud, res, flags) = (cqe.user_data(), cqe.result(), cqe.flags());
            control.refresh(&mut conns, &mut stats);
            if ud == TIMEOUT_USER_DATA {
                control.stop(&mut conns, &mut stats);
                if !control.draining() {
                    break 'outer;
                }
                continue;
            }
            if P::ENABLED && uring::wait::is_control(ud) {
                wait_timer.as_mut().unwrap().completion(ud, res)?;
                continue;
            }
            let (op, conn_idx, generation) = uring::decode_user_data(ud);

            // Ignore CQEs of operations from an old generation (a closed
            // connection). If an old multishot recv completed with a buffer
            // attached, just return the buffer.
            if generation != conns[conn_idx].generation {
                if let Some(bid) = cqueue::buffer_select(flags) {
                    buf_ring.recycle(bid);
                }
                continue;
            }

            // The connection died (or refused); reconnect if budget remains
            let mut conn_broken = false;

            match op {
                OP_CONNECT => {
                    if res < 0 {
                        // e.g. ECONNREFUSED, or ECANCELED when the LinkTimeout fired
                        control.fail_connect(&mut stats, &mut started, &mut pace, conn_idx);
                        conn_broken = true;
                    } else {
                        let conn = &mut conns[conn_idx];
                        conn.connected = true;
                        // Arm a connection-lifetime multishot recv right away
                        uring::push_recv_multi(&submitter, &mut sq, conn_idx, conn.generation)?;
                        conn.recv_armed = true;
                        // Prior knowledge: send the client preface + SETTINGS
                        // and the first requests in a single flush. Over TLS
                        // neither goes until the handshake is done and the
                        // server has agreed to h2; this flush carries the
                        // ClientHello.
                        let mut h2 = Connection::<D>::with_table();
                        h2.set_status_events(P::TRACE);
                        if target.method == "HEAD" {
                            h2.set_head_request();
                        }
                        conn.transport.connect(setup, &mut h2)?;
                        conn.h2 = Some(h2);
                        fill_streams_paced(
                            conn,
                            &headers,
                            &target.body,
                            parallel,
                            &mut started,
                            &control,
                            &mut pace,
                            conn_idx,
                        );
                        pending_flush.mark(conn_idx);
                    }
                }
                OP_CONNECT_TIMEOUT => {
                    // Handled entirely on the OP_CONNECT side
                }
                OP_SEND => {
                    if res < 0 {
                        conn_broken = true;
                    } else {
                        stats.bytes_sent += res as u64;
                        let conn = &mut conns[conn_idx];
                        conn.out_off += res as usize;
                        if conn.out_off < conn.out.len() {
                            uring::push_send_slice(
                                &submitter,
                                &mut sq,
                                conn_idx,
                                conn.generation,
                                &conn.out[conn.out_off..],
                            )?;
                        } else {
                            conn.sending = false;
                            // Without TLS the buffer just sent is h2's own, and
                            // it goes back to be written into again
                            if let Some(h2) = conn.h2.as_mut() {
                                conn.transport.recycle_output(h2, &mut conn.out);
                            }
                            // More output may have accumulated while sending
                            pending_flush.mark(conn_idx);
                            if !conn.recv_armed {
                                // Re-arm if the multishot ended (e.g. due to ENOBUFS)
                                uring::push_recv_multi(
                                    &submitter,
                                    &mut sq,
                                    conn_idx,
                                    conn.generation,
                                )?;
                                conn.recv_armed = true;
                            }
                        }
                    }
                }
                OP_RECV => {
                    let conn = &mut conns[conn_idx];
                    // A CQE without the MORE flag means this multishot recv ended
                    if !cqueue::more(flags) {
                        conn.recv_armed = false;
                    }
                    if res < 0 {
                        if let Some(bid) = cqueue::buffer_select(flags) {
                            buf_ring.recycle(bid);
                        }
                        if res == -libc::ENOBUFS {
                            uring::push_recv_multi(&submitter, &mut sq, conn_idx, conn.generation)?;
                            conn.recv_armed = true;
                        } else {
                            conn_broken = true;
                        }
                    } else if res == 0 {
                        if let Some(bid) = cqueue::buffer_select(flags) {
                            buf_ring.recycle(bid);
                        }
                        // EOF mid-connection
                        conn_broken = true;
                    } else {
                        stats.bytes_received += res as u64;
                        let bid =
                            cqueue::buffer_select(flags).context("recv CQE without buffer id")?;
                        // In TLS mode decrypt into scratch and feed the
                        // plaintext; otherwise feed the socket bytes directly
                        events.clear();
                        let before = stats.completed;
                        let h2 = conn.h2.as_mut().context("recv without h2 connection")?;
                        let bytes = buf_ring.data(bid, res as usize);
                        let fed = if P::TRACE || P::ENABLED {
                            conn.transport.feed(h2, bytes, &mut scratch, &mut events)
                        } else {
                            conn.transport.feed(
                                h2,
                                bytes,
                                &mut scratch,
                                &mut Direct {
                                    stats: &mut stats,
                                    events: &mut events,
                                    pending: None,
                                },
                            )
                        };
                        if matches!(fed, Ok(FeedStatus::AlpnRejected)) {
                            warn_once(NO_H2);
                            control.fail_connect(&mut stats, &mut started, &mut pace, conn_idx);
                            conn_broken = true;
                        }
                        let fed = fed.map(|_| ());
                        buf_ring.recycle(bid);
                        // Parsing a large receive/TLS record can cross the
                        // issuing deadline. Settle held retries before these
                        // events can refund attempts that can no longer run.
                        control.refresh(&mut conns, &mut stats);
                        let conn = &mut conns[conn_idx];
                        // Even a failed feed may have completed earlier responses.
                        // A single success releases all held retries, including
                        // rejections from this batch, unless draining has begun.
                        if !P::TRACE && !P::ENABLED && stats.completed != before {
                            conn.answered += stats.completed - before;
                            started -= std::mem::take(&mut conn.held);
                        }
                        if !events.is_empty() {
                            process_events_paced(
                                conn,
                                &events,
                                &mut stats,
                                &mut started,
                                !control.draining(),
                                &mut pace,
                                conn_idx,
                            );
                        }
                        match fed {
                            Err(e) => {
                                let e = format!("{e:#}");
                                // nginx without http2 does not choose nothing
                                // from the offer of h2: it ends the handshake
                                // with a no_application_protocol alert. The
                                // same answer by another route.
                                if e.contains("NoApplicationProtocol") {
                                    warn_once(NO_H2);
                                } else {
                                    warn_once(&e);
                                }
                                conn_broken = true;
                            }
                            // The handshake ended without h2
                            Ok(()) if conn_broken => {}
                            // GOAWAY and every stream the peer was still
                            // going to answer has been answered: nothing is
                            // gained by waiting for it to close
                            Ok(()) if conn.goaway && conn.live() == 0 => conn_broken = true,
                            Ok(()) => {
                                fill_streams_paced(
                                    conn,
                                    &headers,
                                    &target.body,
                                    parallel,
                                    &mut started,
                                    &control,
                                    &mut pace,
                                    conn_idx,
                                );
                                // Window updates / ACKs / new request HEADERS
                                // go out in the flush pass below
                                pending_flush.mark(conn_idx);
                            }
                        }
                    }
                }
                _ => unreachable!(),
            }

            if conn_broken {
                let conn = &mut conns[conn_idx];
                // A connection lost before its handshake finished carried no
                // request, so there is nothing in flight to fail; it is a
                // connect that did not work out, and counts as one so a
                // counted run against such a server ends rather than
                // connecting again for ever
                if conn.transport.is_handshaking() {
                    control.fail_connect(&mut stats, &mut started, &mut pace, conn_idx);
                }
                // Whatever was still in flight is lost with the connection.
                // A connection that drained after a GOAWAY has nothing in
                // flight, and may still owe for what it gave back.
                conn.fail_inflight(&mut stats);
                pace.clear(conn_idx);
                retire(&submitter, &mut sq, conn_idx, conn)?;
                if control.may_start(started) && pace.ready() {
                    match uring::start_connect(
                        &submitter,
                        &mut sq,
                        conn_idx,
                        conn.generation,
                        &target.addr,
                        &raw_addr,
                        &connect_timeout,
                    ) {
                        Ok(fd) => conn.fd = fd,
                        Err(e) => {
                            eprintln!("reconnect failed: {e}");
                            break 'outer;
                        }
                    }
                }
            }
            if P::ENABLED {
                ready
                    .as_mut()
                    .unwrap()
                    .set(conn_idx, ready_to_start(&conns[conn_idx], parallel));
            }
        }

        // One send per connection for everything this batch produced. Sending
        // from each completion instead put a request on the wire on its own,
        // and TCP_NODELAY made each one its own segment.
        flush_pending(&submitter, &mut sq, &mut conns, &mut pending_flush)?;
    }

    stats.finish_requests(
        started,
        conns
            .iter()
            .map(|conn| conn.live() as u64 + conn.held)
            .sum(),
    )?;

    pace.finish(&mut stats);

    // Submit pending work and drain available completions once. Skip the
    // best-effort GOAWAY on sockets still sending so a direct write cannot
    // interleave with an outstanding send.
    sq.sync();
    let _ = uring::submit_and_wait_timeout(&submitter, Duration::ZERO, crate::uring::Batch::SINGLE);
    drain_final_completions(&mut cq, &mut conns, &mut buf_ring, &mut stats);
    for (conn_idx, conn) in conns.iter_mut().enumerate() {
        if conn.connected
            && !conn.sending
            // A connection still in its handshake has said nothing to go away from
            && !conn.transport.is_handshaking()
            && let Some(h2) = conn.h2.as_mut()
        {
            h2.send_goaway();
            if let Some(buf) = h2.take_output() {
                let bytes = conn.transport.encode_goaway(buf);
                if !bytes.is_empty() {
                    unsafe {
                        libc::send(
                            conn.fd,
                            bytes.as_ptr() as *const libc::c_void,
                            bytes.len(),
                            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                        );
                    }
                }
            }
        }
        retire(&submitter, &mut sq, conn_idx, conn)?;
    }

    Ok(stats)
}

#[test]
fn receive_buffer_size_scales_with_parallelism_and_is_capped() {
    for (parallel, kib) in [
        (1, 16),
        (327, 16),
        (328, 24),
        (384, 24),
        (512, 32),
        (768, 40),
        (1023, 56),
        (1024, 64),
        (1536, 80),
        (2048, 104),
        (usize::MAX, 128),
    ] {
        assert_eq!(recv_buffer_size(parallel), kib * 1024);
    }
}

#[cfg(test)]
mod budget_tests;

#[cfg(test)]
mod timeout_tests;

#[cfg(test)]
mod drain_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn open(conn: &mut Conn, ids: impl IntoIterator<Item = u32>) -> u64 {
        let mut started = 0;
        for id in ids {
            conn.mock_open(id as u64, Instant::now());
            started += 1;
        }
        started
    }

    fn answered(id: u32) -> [Event; 2] {
        [
            Event::Status {
                stream_id: id,
                status: 200,
            },
            Event::End {
                start: Instant::ZERO,
                stream_id: id,
                status: 200,
            },
        ]
    }

    /// nginx at keepalive_requests: the GOAWAY leaves ahead of the responses
    /// to the streams below its line, so the give-backs arrive first
    #[test]
    fn give_backs_wait_for_the_connection_to_answer_something() {
        let mut conn = Conn::new();
        let mut stats = Stats::default();
        let mut started = open(&mut conn, [1, 3, 5]);
        process_events(
            &mut conn,
            &[
                Event::Unprocessed { stream_id: 3 },
                Event::Unprocessed { stream_id: 5 },
                Event::Goaway,
            ],
            &mut stats,
            &mut started,
            true,
        );
        assert_eq!(started, 3, "not back in the budget yet");
        assert_eq!(conn.held, 2);
        process_events(&mut conn, &answered(1), &mut stats, &mut started, true);
        assert_eq!(started, 1, "the answer releases them");
        assert_eq!(conn.held, 0);
        assert_eq!((stats.completed, stats.errors), (1, 0));
    }

    /// Once the connection has answered, a give-back is sent again at once
    #[test]
    fn give_backs_after_an_answer_go_straight_back_to_the_budget() {
        let mut conn = Conn::new();
        let mut stats = Stats::default();
        let mut started = open(&mut conn, [1, 3]);
        process_events(&mut conn, &answered(1), &mut stats, &mut started, true);
        process_events(
            &mut conn,
            &[Event::Unprocessed { stream_id: 3 }],
            &mut stats,
            &mut started,
            true,
        );
        assert_eq!(started, 1);
        assert_eq!(conn.held, 0);
        assert_eq!(stats.errors, 0);
    }

    /// A connection that dies having answered nothing declined the
    /// connection, not the requests: what it gave back is failed with it
    #[test]
    fn a_connection_that_never_answers_fails_what_it_gave_back() {
        let mut conn = Conn::new();
        let mut stats = Stats::default();
        let mut started = open(&mut conn, [1, 3, 5]);
        process_events(
            &mut conn,
            &[
                Event::Unprocessed { stream_id: 1 },
                Event::Unprocessed { stream_id: 3 },
                Event::Goaway,
            ],
            &mut stats,
            &mut started,
            true,
        );
        conn.fail_inflight(&mut stats);
        assert_eq!(stats.errors, 3, "two given back, one still in flight");
        assert_eq!(started, 3, "and the budget is not refunded");
        assert_eq!(conn.held, 0);
        conn.close();
        assert_eq!((conn.answered, conn.held), (0, 0));
    }
}

#[cfg(test)]
mod flush_tests;

#[cfg(test)]
mod pending_tests;

#[cfg(test)]
mod lifetime_tests;

#[cfg(test)]
mod completion_tests;
