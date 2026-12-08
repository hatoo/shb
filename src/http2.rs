//! HTTP/2 benchmark worker (h2c prior knowledge, or ALPN "h2" over TLS)
//!
//! The protocol itself lives in [`conn`] and [`hpack`]; this module moves its
//! bytes with io_uring and turns its events into statistics.

mod conn;
mod hpack;

use std::net::TcpStream;
use std::os::fd::{FromRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::clock::Instant;

use self::conn::{Connection, Event};
use crate::budget::{Budget, Counted, RunBudget, Timed};
use crate::buf_ring::BufRing;
use crate::inflight::H2Ring;
use crate::rate::{Pacer, Unlimited};
use crate::stats::Stats;
use crate::target::Target;
use crate::tls::{TlsSession, TlsSetup};
use crate::uring::{
    self, CONN_IDX_BITS, OP_CONNECT, OP_CONNECT_TIMEOUT, OP_RECV, OP_SEND, TIMEOUT_USER_DATA,
};
use anyhow::{Context, Result, bail};
use io_uring::{Submitter, cqueue, squeue, types};

pub struct Timeouts {
    pub connect: Duration,
    pub request: Option<Duration>,
    pub drain: Option<Duration>,
}

/// Separate issuing and draining deadlines. Only the opt-in drain mode reads
/// the monotonic clock here; ordinary counted/cutoff runs retain their timer.
struct RunControl<B> {
    budget: B,
    stopped: bool,
    drain: Option<(std::time::Instant, std::time::Instant)>,
}

impl<B: RunBudget> RunControl<B> {
    fn new(budget: B, drain: Option<Duration>) -> Result<Self> {
        let drain = drain
            .map(|limit| {
                let duration = budget
                    .deadline()
                    .context("--drain-timeout requires --duration")?;
                let issuing = std::time::Instant::now()
                    .checked_add(duration)
                    .context("duration is too large")?;
                let finished = issuing
                    .checked_add(limit)
                    .context("drain timeout is too large")?;
                Ok::<_, anyhow::Error>((issuing, finished))
            })
            .transpose()?;
        Ok(Self {
            budget,
            stopped: false,
            drain,
        })
    }

    fn may_start(&self, started: u64) -> bool {
        !self.stopped
            && self.budget.may_start(started)
            && self
                .drain
                .is_none_or(|(issuing, _)| std::time::Instant::now() < issuing)
    }

    fn stop(&mut self, conns: &mut [Conn], stats: &mut Stats) {
        if !self.stopped && self.drain.is_some() {
            // These attempts were waiting for an answer on their connection
            // before becoming retryable. Once issuing ends they cannot retry.
            for conn in conns {
                stats.errors += std::mem::take(&mut conn.held);
            }
        }
        self.stopped = true;
    }

    fn refresh(&mut self, conns: &mut [Conn], stats: &mut Stats) {
        if !self.stopped
            && self
                .drain
                .is_some_and(|(issuing, _)| std::time::Instant::now() >= issuing)
        {
            self.stop(conns, stats);
        }
    }

    fn draining(&self) -> bool {
        self.stopped && self.drain.is_some()
    }

    fn expired(&self) -> bool {
        self.drain
            .is_some_and(|(_, finished)| std::time::Instant::now() >= finished)
    }

    fn wait_timeout(&self) -> Duration {
        self.drain
            .map_or(uring::WAIT_TIMEOUT, |(issuing, finished)| {
                let deadline = if self.stopped { finished } else { issuing };
                deadline
                    .saturating_duration_since(std::time::Instant::now())
                    .min(uring::WAIT_TIMEOUT)
            })
    }

    fn deadline(&self) -> Option<Instant> {
        self.drain.and_then(|(issuing, finished)| {
            let deadline = if self.stopped { finished } else { issuing };
            Instant::now()
                .checked_add(deadline.saturating_duration_since(std::time::Instant::now()))
        })
    }

    fn fail_connect(&self, stats: &mut Stats, started: &mut u64) {
        // No synthetic request is charged for an idle handshake after issuing
        // has stopped. Existing live streams are still failed separately.
        if self.drain.is_none() || self.may_start(*started) {
            fail_connect(stats, started, self.budget);
        }
    }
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

/// An in-flight request (one open stream)
struct InFlight {
    start: Instant,
    /// Status code from :status (0 = not received yet)
    status: u16,
}

struct Conn {
    fd: RawFd,
    /// Whether the TCP connection is established (true after a successful Connect CQE)
    connected: bool,
    /// HTTP/2 connection state machine (recreated per TCP connection)
    h2: Option<Connection>,
    /// TLS session (https URLs only; recreated per TCP connection)
    tls: Option<TlsSession>,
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
    /// In-flight requests, up to the configured parallelism
    streams: H2Ring<InFlight>,
    /// Responses received on this connection since it was opened
    answered: u64,
    /// Requests the peer gave back before it had answered anything on this
    /// connection. They are kept out of the budget until it answers
    /// something, and charged as errors if it never does.
    held: u64,
    /// When this connection was last seen with a request in flight, or was
    /// last started. What --timeout measures on a connection that has
    /// nothing in flight and something still to send.
    idle_since: Instant,
}

impl Conn {
    fn new() -> Self {
        Conn {
            fd: -1,
            connected: false,
            h2: None,
            tls: None,
            out: Vec::new(),
            out_off: 0,
            sending: false,
            recv_armed: false,
            goaway: false,
            generation: 0,
            streams: H2Ring::new(),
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
        self.tls = None;
        self.streams.clear();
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
        stats.errors += self.streams.len() as u64 + self.held;
        self.streams.clear();
        self.held = 0;
    }

    fn timed_out(&mut self, now: Instant, limit: Duration, may_start: bool) -> bool {
        if let Some(oldest) = self.streams.slot(0) {
            self.idle_since = now;
            // fill_streams timestamps requests once, in increasing stream-id
            // order. Ring keeps the oldest live request at slot zero, even
            // after out-of-order completions and compaction. If it has not
            // expired, no younger request can have expired either.
            now.duration_since(oldest.start) >= limit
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

impl Drop for Conn {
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
fn fill_streams<B: RunBudget>(
    conn: &mut Conn,
    header_block: &[u8],
    body: &[u8],
    parallel: usize,
    started: &mut u64,
    control: &RunControl<B>,
) {
    fill_streams_paced::<_, _, true>(
        conn,
        header_block,
        body,
        parallel,
        started,
        control,
        &mut Unlimited,
        0,
    );
}

#[allow(clippy::too_many_arguments)]
fn fill_streams_paced<P: Pacer, B: RunBudget, const TLS: bool>(
    conn: &mut Conn,
    header_block: &[u8],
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
    if TLS && conn.tls.as_ref().is_some_and(TlsSession::is_handshaking) {
        return;
    }
    // A body that did not fit the windows when its stream opened leaves as the
    // peer grants credit, which is what has just arrived. That holds after a
    // GOAWAY too: the streams below its line are still going to be answered,
    // and only once their bodies have arrived
    h2.pump_bodies(body);
    if conn.goaway {
        return;
    }
    while conn.streams.len() < parallel && control.may_start(*started) && pace.ready() {
        let Some(stream_id) = h2.start_stream(header_block, body) else {
            break;
        };
        pace.claim(conn_idx, stream_id as u64);
        let request_start = Instant::now();
        pace.trace_start(conn_idx, stream_id as u64, request_start, conn.generation);
        conn.streams.push(
            stream_id as u64,
            InFlight {
                start: request_start,
                status: 0,
            },
        );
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
fn retire(
    submitter: &Submitter<'_>,
    sq: &mut squeue::SubmissionQueue<'_>,
    conn_idx: usize,
    conn: &mut Conn,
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

/// Move pending h2 output into the send buffer and submit it, unless a send
/// is already in flight
fn flush<const TLS: bool>(
    submitter: &Submitter<'_>,
    sq: &mut squeue::SubmissionQueue<'_>,
    conn_idx: usize,
    conn: &mut Conn,
) -> Result<()> {
    if conn.sending {
        return Ok(());
    }
    let Some(h2) = conn.h2.as_mut() else {
        return Ok(());
    };
    if TLS && let Some(tls) = &mut conn.tls {
        // Encrypt h2 output and send pending handshake messages as well.
        if let Some(buf) = h2.take_output() {
            tls.write_plaintext(&buf)?;
            h2.recycle(buf);
        }
        tls.take_ciphertext_into(&mut conn.out)?;
        if !conn.out.is_empty() {
            conn.out_off = 0;
            conn.sending = true;
            uring::push_send_slice(submitter, sq, conn_idx, conn.generation, &conn.out)?;
        }
    } else if let Some(buf) = h2.take_output() {
        conn.out = buf;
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
fn flush_pending<const TLS: bool>(
    submitter: &Submitter<'_>,
    sq: &mut squeue::SubmissionQueue<'_>,
    conns: &mut [Conn],
    pending: &mut PendingFlush,
) -> Result<()> {
    pending.drain(|conn_idx| flush::<TLS>(submitter, sq, conn_idx, &mut conns[conn_idx]))
}

/// Account for sends completed by the last submission, after the request
/// budget was met. This pass does not retry partial sends or process responses.
/// The later best-effort GOAWAY uses libc::send and remains outside this count.
fn drain_final_completions(
    cq: &mut cqueue::CompletionQueue<'_>,
    conns: &mut [Conn],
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

/// Turn the connection's events into statistics
///
/// A request is found by its stream number, which is where its slot is.
///
/// A request the peer never acted on goes back to the budget rather than to
/// either count, and the next fill sends it again as a new request - timed
/// from then, since what the first attempt measured was a server declining
/// to look at it. That has to stop somewhere, or a server that acts on
/// nothing keeps a run going for ever, and the line is the connection: one
/// that has answered a request is declining requests, however many, and one
/// that never answers anything is declining the connection, and what it gave
/// back is failed with it. The give-backs of a connection that has not
/// answered yet wait for its first answer rather than being judged on the
/// spot, since they routinely arrive ahead of it - nginx queues its GOAWAY in
/// front of the responses to the streams below its line, and nghttp2 sends
/// its RST_STREAMs before the DATA that ends the responses it did take.
///
/// Counting retries per run instead let a server that answers ten streams a
/// connection run out of retries partway through a long run: nginx with
/// keepalive_requests 10 failed 761 of 1000 requests at 100 streams.
#[cfg(test)]
fn process_events(
    conn: &mut Conn,
    events: &[Event],
    stats: &mut Stats,
    started: &mut u64,
    retry: bool,
) {
    process_events_paced(conn, events, stats, started, retry, &mut Unlimited, 0);
}

#[allow(clippy::too_many_arguments)]
fn process_events_paced<P: Pacer>(
    conn: &mut Conn,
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
                if let Some(inflight) = conn.streams.get_mut(stream_id as u64) {
                    inflight.status = status;
                    pace.trace_status(conn_idx, stream_id as u64, status);
                }
            }
            Event::End { stream_id } => {
                if let Some(inflight) = conn.streams.take(stream_id as u64) {
                    if inflight.status == 0 {
                        // Every response begins with HEADERS carrying :status
                        // (RFC 9113 Section 8.1). A stream that ends without
                        // one is not a response, and counting it as a success
                        // would report a request that never got an answer
                        stats.errors += 1;
                    } else {
                        pace.record(
                            stats,
                            inflight.status,
                            inflight.start,
                            conn_idx,
                            stream_id as u64,
                        );
                        conn.answered += 1;
                        // The connection does answer, so what it gave back
                        // before this can go and be sent again
                        *started -= conn.held;
                        conn.held = 0;
                    }
                }
            }
            Event::Reset { stream_id } => {
                pace.trace_failure(conn_idx, stream_id as u64, crate::trace::Outcome::Reset);
                if conn.streams.take(stream_id as u64).is_some() {
                    stats.errors += 1;
                }
            }
            Event::Unprocessed { stream_id } => {
                pace.trace_failure(conn_idx, stream_id as u64, crate::trace::Outcome::Rejected);
                if conn.streams.take(stream_id as u64).is_some() {
                    // A rate slot is one attempt. Retrying as a fresh arrival
                    // would erase its original queue delay and distort load.
                    if P::ENABLED || !retry {
                        stats.errors += 1;
                    } else if conn.answered > 0 {
                        *started -= 1;
                    } else {
                        conn.held += 1;
                    }
                }
            }
            Event::Goaway => conn.goaway = true,
        }
        match *event {
            Event::End { stream_id }
            | Event::Reset { stream_id }
            | Event::Unprocessed { stream_id } => pace.discard(conn_idx, stream_id as u64),
            _ => {}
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
pub fn run_worker(
    target: &Target,
    tls_setup: Option<&TlsSetup>,
    connections: usize,
    budget: Budget,
    timeouts: Timeouts,
    parallel: usize,
) -> Result<Stats> {
    run_worker_paced(
        target,
        tls_setup,
        connections,
        budget,
        timeouts,
        parallel,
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
    timeouts: Timeouts,
    parallel: usize,
    pace: P,
) -> Result<Stats> {
    if tls_setup.is_some() {
        run_worker_with_transport::<P, true>(
            target,
            tls_setup,
            connections,
            budget,
            timeouts,
            parallel,
            pace,
        )
    } else {
        run_worker_with_transport::<P, false>(
            target,
            tls_setup,
            connections,
            budget,
            timeouts,
            parallel,
            pace,
        )
    }
}

// Select transport once, keeping TLS branches out of the plaintext loop.
#[allow(clippy::too_many_arguments)]
fn run_worker_with_transport<P: Pacer, const TLS: bool>(
    target: &Target,
    tls_setup: Option<&TlsSetup>,
    connections: usize,
    budget: Budget,
    timeouts: Timeouts,
    parallel: usize,
    pace: P,
) -> Result<Stats> {
    match pace.budget(budget) {
        Budget::Requests(n) => run_worker_with_budget::<P, _, TLS>(
            target,
            tls_setup,
            connections,
            Counted(n),
            timeouts,
            parallel,
            pace,
        ),
        Budget::Duration(d) => run_worker_with_budget::<P, _, TLS>(
            target,
            tls_setup,
            connections,
            Timed(d),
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
fn run_worker_with_budget<P: Pacer, B: RunBudget, const TLS: bool>(
    target: &Target,
    tls_setup: Option<&TlsSetup>,
    connections: usize,
    budget: B,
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

    let header_block = build_header_block(target);
    // Reused across receives so events never allocate on the hot path
    let mut events: Vec<Event> = Vec::with_capacity(64);

    // Declare buf_ring / conns before the ring. Reverse drop order then
    // destroys the ring first (its teardown waits for in-flight operations to
    // be cancelled), preventing a use-after-free where the kernel writes into
    // buffers that have already been freed.
    let buf_entries = (connections * 2).next_power_of_two().clamp(64, 32768) as u16;
    let mut buf_ring = BufRing::new(buf_entries)?;
    let mut conns: Vec<Conn> = Vec::with_capacity(connections);
    for _ in 0..connections {
        conns.push(Conn::new());
    }
    // One bit per slot, reused across batches without allocation.
    let mut pending_flush = PendingFlush::new(connections);

    let mut wait_timer = P::ENABLED.then(uring::wait::Wait::default);
    let mut ring = uring::build_worker_ring(connections)?;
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

    // Held for its lifetime: the SQE points at it until the run is over
    let _deadline = uring::arm_deadline(
        &submitter,
        &mut sq,
        if P::ENABLED { None } else { budget.deadline() },
    )?;
    let mut control = RunControl::new(budget, if P::ENABLED { None } else { timeouts.drain })?;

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

    // Reusable buffer for decrypted plaintext (TLS mode)
    let mut scratch = if TLS {
        vec![0u8; 64 * 1024]
    } else {
        Vec::new()
    };
    // How many completions one wait should collect before returning
    let batch = uring::batch_size_multiplexed(parallel);

    'outer: loop {
        pace.begin_turn();
        control.refresh(&mut conns, &mut stats);
        if budget.is_met(stats.completed + stats.errors) && pace.arrivals_finished() {
            break;
        }
        if crate::shutdown::requested() {
            break;
        }
        if control.expired()
            || (control.stopped
                && (control.drain.is_none()
                    || conns
                        .iter()
                        .all(|conn| conn.streams.is_empty() && conn.held == 0 && !conn.sending)))
        {
            break;
        }
        if P::ENABLED {
            if pace.expired() {
                break;
            }
            for (conn_idx, conn) in conns.iter_mut().enumerate() {
                if conn.fd < 0 && pace.ready() && control.may_start(started) {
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
                fill_streams_paced::<_, _, TLS>(
                    conn,
                    &header_block,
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
            }
            flush_pending::<TLS>(&submitter, &mut sq, &mut conns, &mut pending_flush)?;
        }
        // Pacing has its own compile-time wait path. Unlimited retains the
        // original submission/wait behavior and never enters timer management.
        if P::ENABLED {
            let mut deadline = uring::wait::earlier(pace.deadline(), control.deadline());
            if let Some(limit) = timeouts.request {
                let request_deadline = conns
                    .iter()
                    .filter_map(|conn| {
                        if let Some(oldest) = conn.streams.slot(0) {
                            oldest.start.checked_add(limit)
                        } else {
                            let awaiting = if P::ENABLED {
                                (TLS && conn.tls.as_ref().is_some_and(TlsSession::is_handshaking))
                                    && pace.ready()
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
        } else {
            sq.sync();
            uring::submit_and_wait_timeout(&submitter, control.wait_timeout(), batch)?;
        }

        cq.sync();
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
                    (TLS && conn.tls.as_ref().is_some_and(TlsSession::is_handshaking))
                        && pace.ready()
                } else {
                    control.may_start(started)
                };
                let wedged = conn.timed_out(now, limit, awaiting);
                if !wedged {
                    continue;
                }
                if conn.streams.is_empty() && conn.held == 0 {
                    // It carried nothing at all: a connect that did not work
                    // out, which is what it costs the budget
                    if !P::ENABLED || (control.may_start(started) && pace.ready()) {
                        if !P::TRACE
                            || ((control.drain.is_none() || control.may_start(started))
                                && control.budget.may_start(started))
                        {
                            pace.claim(conn_idx, u64::MAX);
                            pace.discard(conn_idx, u64::MAX);
                        }
                        control.fail_connect(&mut stats, &mut started);
                    }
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
            }
        }

        for cqe in &mut cq {
            let (ud, res, flags) = (cqe.user_data(), cqe.result(), cqe.flags());
            control.refresh(&mut conns, &mut stats);
            if control.expired() {
                if let Some(bid) = cqueue::buffer_select(flags) {
                    buf_ring.recycle(bid);
                }
                break 'outer;
            }
            if ud == TIMEOUT_USER_DATA {
                control.stop(&mut conns, &mut stats);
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
                        if !P::ENABLED || (control.may_start(started) && pace.ready()) {
                            if !P::TRACE
                                || ((control.drain.is_none() || control.may_start(started))
                                    && control.budget.may_start(started))
                            {
                                pace.claim(conn_idx, u64::MAX);
                                pace.discard(conn_idx, u64::MAX);
                            }
                            control.fail_connect(&mut stats, &mut started);
                        }
                        conn_broken = true;
                    } else {
                        let conn = &mut conns[conn_idx];
                        conn.connected = true;
                        // Arm a connection-lifetime multishot recv right away
                        uring::push_recv_multi(&submitter, &mut sq, conn_idx, conn.generation)?;
                        conn.recv_armed = true;
                        if TLS && let Some(setup) = tls_setup {
                            conn.tls = Some(TlsSession::new(setup)?);
                        }
                        // Prior knowledge: send the client preface + SETTINGS
                        // and the first requests in a single flush. Over TLS
                        // neither goes until the handshake is done and the
                        // server has agreed to h2; this flush carries the
                        // ClientHello.
                        let mut h2 = Connection::new();
                        if target.method == "HEAD" {
                            h2.set_head_request();
                        }
                        if !TLS {
                            h2.initiate();
                        }
                        conn.h2 = Some(h2);
                        fill_streams_paced::<_, _, TLS>(
                            conn,
                            &header_block,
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
                            if !TLS && let Some(h2) = conn.h2.as_mut() {
                                h2.recycle(std::mem::take(&mut conn.out));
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
                        let fed = {
                            let h2 = conn.h2.as_mut().context("recv without h2 connection")?;
                            if TLS {
                                match &mut conn.tls {
                                    Some(tls) => {
                                        let was_handshaking = tls.is_handshaking();
                                        let fed = tls.feed_into(
                                            buf_ring.data(bid, res as usize),
                                            &mut scratch,
                                            |plain| h2.feed(plain, &mut events),
                                        );
                                        // This receive finished the handshake, so
                                        // the preface can go - if the server
                                        // agreed to h2. One that chose nothing
                                        // from the ALPN offer will answer it
                                        // with HTTP/1.1 or silence, and there is
                                        // no sense sending it: the connection is
                                        // a connect that did not work out, and
                                        // counts as one.
                                        if fed.is_ok() && was_handshaking && !tls.is_handshaking() {
                                            if tls.alpn_protocol().is_some_and(|p| p == b"h2") {
                                                h2.initiate();
                                            } else {
                                                warn_once(NO_H2);
                                                if !P::ENABLED
                                                    || (control.may_start(started) && pace.ready())
                                                {
                                                    if !P::TRACE
                                                        || ((control.drain.is_none()
                                                            || control.may_start(started))
                                                            && control.budget.may_start(started))
                                                    {
                                                        pace.claim(conn_idx, u64::MAX);
                                                        pace.discard(conn_idx, u64::MAX);
                                                    }
                                                    control.fail_connect(&mut stats, &mut started);
                                                }
                                                conn_broken = true;
                                            }
                                        }
                                        fed
                                    }
                                    None => h2.feed(buf_ring.data(bid, res as usize), &mut events),
                                }
                            } else {
                                h2.feed(buf_ring.data(bid, res as usize), &mut events)
                            }
                        };
                        buf_ring.recycle(bid);
                        // Parsing a large receive/TLS record can cross the
                        // issuing deadline. Settle held retries before these
                        // events can refund attempts that can no longer run.
                        control.refresh(&mut conns, &mut stats);
                        let conn = &mut conns[conn_idx];
                        process_events_paced(
                            conn,
                            &events,
                            &mut stats,
                            &mut started,
                            !control.draining(),
                            &mut pace,
                            conn_idx,
                        );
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
                            Ok(()) if conn.goaway && conn.streams.is_empty() => conn_broken = true,
                            Ok(()) => {
                                fill_streams_paced::<_, _, TLS>(
                                    conn,
                                    &header_block,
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
                if (TLS && conn.tls.as_ref().is_some_and(TlsSession::is_handshaking))
                    && (!P::ENABLED || (control.may_start(started) && pace.ready()))
                {
                    if !P::TRACE
                        || ((control.drain.is_none() || control.may_start(started))
                            && control.budget.may_start(started))
                    {
                        pace.claim(conn_idx, u64::MAX);
                        pace.discard(conn_idx, u64::MAX);
                    }
                    control.fail_connect(&mut stats, &mut started);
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
        }

        // One send per connection for everything this batch produced. Sending
        // from each completion instead put a request on the wire on its own,
        // and TCP_NODELAY made each one its own segment.
        flush_pending::<TLS>(&submitter, &mut sq, &mut conns, &mut pending_flush)?;

        if control.stopped && control.drain.is_none() {
            break;
        }
    }

    if control.drain.is_some() {
        // At the bound (or interruption), every still-owned request is an
        // error, exactly once. Retirement below retains the kernel I/O barrier.
        for (conn_idx, conn) in conns.iter_mut().enumerate() {
            pace.trace_clear(
                conn_idx,
                if crate::shutdown::requested() {
                    crate::trace::Outcome::Cancelled
                } else {
                    crate::trace::Outcome::Timeout
                },
            );
            conn.fail_inflight(&mut stats);
        }
        debug_assert_eq!(started, stats.completed + stats.errors);
    }

    stats.finish_requests(
        started,
        conns
            .iter()
            .map(|conn| conn.streams.len() as u64 + conn.held)
            .sum(),
    )?;

    pace.finish(&mut stats);

    // Best-effort GOAWAY before closing so servers do not log our teardown as
    // a connection error. The frame is tiny, so a non-blocking send on the raw
    // fd is enough; if the socket buffer is full we just close as before.
    //
    // It has to follow what the ring is sending rather than land in the
    // middle of it. The sends the last flush pushed were never submitted, and
    // a TCP send completes at submission unless the socket buffer is full, so
    // one submit that does not wait finishes nearly all of them; a connection
    // whose send is still not done gets no GOAWAY and is closed as before.
    sq.sync();
    let _ = uring::submit_and_wait_timeout(&submitter, Duration::ZERO, 1);
    drain_final_completions(&mut cq, &mut conns, &mut buf_ring, &mut stats);
    for (conn_idx, conn) in conns.iter_mut().enumerate() {
        if conn.connected
            && !conn.sending
            // A connection still in its handshake has said nothing to go away from
            && !(TLS && conn.tls.as_ref().is_some_and(TlsSession::is_handshaking))
            && let Some(h2) = conn.h2.as_mut()
        {
            h2.send_goaway();
            if let Some(buf) = h2.take_output() {
                let bytes = if TLS && let Some(tls) = &mut conn.tls {
                    let _ = tls.write_plaintext(&buf);
                    tls.take_ciphertext().unwrap_or_default()
                } else {
                    buf
                };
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
            conn.streams.push(
                id as u64,
                InFlight {
                    start: Instant::now(),
                    status: 0,
                },
            );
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
            Event::End { stream_id: id },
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
