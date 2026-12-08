//! HTTP/1.1 benchmark worker

mod parse;

use std::net::TcpStream;
use std::os::fd::{FromRawFd, RawFd};
use std::time::Duration;

#[cfg(test)]
mod header_tests;

#[cfg(test)]
mod trailer_tests;

#[cfg(test)]
mod idle_tests;

#[cfg(test)]
mod lifetime_tests;

use crate::clock::Instant;

use anyhow::{Context, Result, bail};
use io_uring::{Submitter, cqueue, squeue, types};

use self::parse::Parser;
use crate::budget::{Budget, Counted, RunBudget, Timed};
use crate::buf_ring::BufRing;
use crate::rate::{Pacer, Unlimited};
use crate::stats::Stats;
use crate::target::Target;
use crate::tls::{TlsSession, TlsSetup};
use crate::uring::{
    self, CONN_IDX_BITS, OP_CONNECT, OP_CONNECT_TIMEOUT, OP_RECV, OP_SEND, TIMEOUT_USER_DATA,
};

struct Conn {
    /// -1 when there is no connection. start_connect installs a socket before
    /// its Connect CQE arrives; [`Conn::close`] releases it.
    fd: RawFd,
    /// A successful Connect CQE has been consumed. An installed fd alone
    /// does not prove that the queued/submitted connect has finished.
    connected: bool,
    parser: Parser,
    /// TLS session (https URLs only; recreated per TCP connection)
    tls: Option<TlsSession>,
    /// Bytes currently being sent; must stay untouched while a Send is in flight
    out: Vec<u8>,
    out_off: usize,
    /// Whether a Send SQE is in flight for `out`
    sending: bool,
    /// Whether the next request is waiting for that Send to finish. A server
    /// may answer before it has read the whole request - nginx does for a
    /// location that returns a fixed status - and the request after it must
    /// still follow the end of this one on the wire
    queued: bool,
    /// Plain close-after-one requests use terminal receives, rearmed only
    /// while a response is incomplete. Fixed for this worker's lifetime.
    recv_single: bool,
    /// A receive is queued or active (cleared by a CQE without the MORE flag)
    recv_armed: bool,
    /// Reconnect generation. Incremented on every close; CQEs from an old
    /// generation (e.g. a cancelled multishot recv) are identified via
    /// user_data and ignored
    generation: u64,
    /// When the request in flight left for the socket, which is where its
    /// latency counts from. Meaningless while `unsent` is set.
    request_start: Instant,
    /// Whether the request in flight has yet to reach the socket. The clock
    /// starts when it does: a latency is how long the server took to answer
    /// the request, not how long the connection took to be ready for it, so
    /// the TCP connect and the TLS handshake ahead of a first request are
    /// not counted - which is also where wrk starts its timer. Leaving them
    /// in put a handshake on every fiftieth sample of a `-c 50 -n 200` run
    /// over TLS, and p90 at ten times p50.
    unsent: bool,
    /// A request is still owed. Unlike `deadline`, this also tracks requests
    /// when --timeout is disabled. An idle socket's late EOF/send error must
    /// not be charged against another connection's remaining request budget.
    active: bool,
    /// When the request in flight stops being worth waiting for, if --timeout
    /// was given. None means nothing is outstanding. Unlike the latency it
    /// counts from when the request was decided on, so a connect that never
    /// answers is given up on too.
    deadline: Option<Instant>,
}

impl Conn {
    fn new() -> Self {
        Conn {
            fd: -1,
            connected: false,
            parser: Parser::new(),
            tls: None,
            out: Vec::new(),
            out_off: 0,
            sending: false,
            queued: false,
            recv_single: false,
            recv_armed: false,
            generation: 0,
            request_start: Instant::now(),
            unsent: true,
            active: false,
            deadline: None,
        }
    }

    /// The bytes this connection is sending, wherever they live: ciphertext
    /// it built for itself, or the request, which every connection on the run
    /// shares and none of them writes to. `out_off` is how far into it the
    /// socket has got, and is the only part of that which is per-connection.
    fn outbound<'a, const TLS: bool>(&'a self, request: &'a [u8]) -> &'a [u8] {
        if TLS && self.tls.is_some() {
            &self.out
        } else {
            request
        }
    }

    /// Reset after retire has stopped all kernel access, or after ring teardown.
    fn close(&mut self) {
        if self.fd >= 0 {
            self.send_close_notify();
            // Close by turning the fd back into a TcpStream and dropping it
            drop(unsafe { TcpStream::from_raw_fd(self.fd) });
            self.fd = -1;
        }
        self.connected = false;
        self.recv_armed = false;
        self.sending = false;
        self.queued = false;
        self.tls = None;
        self.out.clear();
        self.out_off = 0;
        // Bump the generation so CQEs of operations on the old connection are ignored
        self.generation = (self.generation + 1) & uring::GENERATION_MASK;
    }

    /// Only terminal CQEs prove that no operation can still resolve this
    /// fixed slot or borrow send storage. Keep the existing barrier for all
    /// other modes, as well as early responses, rearmed receives and connects.
    fn io_quiescent(&self) -> bool {
        self.recv_single && self.connected && !self.recv_armed && !self.sending
    }

    /// Best-effort close_notify before the socket goes, so a TLS server sees
    /// a connection that finished rather than one that was cut off (RFC 8446
    /// Section 6.1): OpenSSL 3 logs the bare FIN as an unexpected EOF. The
    /// alert is one small record, so a non-blocking send on the raw fd is
    /// enough, and if the socket buffer is full it closes as it did before.
    /// The send buffer is the kernel's while a send is in flight, and a
    /// connection closed mid-send is being torn down for an error, so that
    /// case keeps the bare close.
    fn send_close_notify(&mut self) {
        let Some(tls) = &mut self.tls else {
            return;
        };
        if self.sending {
            return;
        }
        tls.send_close_notify();
        if tls.take_ciphertext_into(&mut self.out).is_err() || self.out.is_empty() {
            return;
        }
        unsafe {
            libc::send(
                self.fd,
                self.out.as_ptr() as *const libc::c_void,
                self.out.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            );
        }
    }

    /// Reset per-request state for the next request
    fn begin_request(&mut self, timeout: Option<Duration>) {
        self.active = true;
        self.unsent = true;
        self.deadline = timeout.map(|t| Instant::now() + t);
    }

    fn end_request(&mut self) {
        self.active = false;
        self.deadline = None;
    }

    fn fail_request(&mut self, stats: &mut Stats) {
        if self.active {
            stats.errors += 1;
            self.end_request();
        }
    }

    /// The request's bytes are going to the socket: start its clock
    fn mark_sent(&mut self) {
        if self.unsent {
            self.unsent = false;
            self.request_start = Instant::now();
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

#[inline(always)]
fn observe_trace<P: Pacer>(pace: &mut P, conn_idx: usize, conn: &Conn) {
    if P::TRACE && conn.active && !conn.unsent {
        pace.trace_start(conn_idx, 0, conn.request_start, conn.generation);
        pace.trace_status(conn_idx, 0, conn.parser.pending_status());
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
        if !conn.io_quiescent() {
            // Fixed-file SQEs resolve their socket at submission. A partial send
            // or ENOBUFS rearm queued in this batch must still bind to the old slot.
            sq.sync();
            while !sq.is_empty() {
                match submitter.submit() {
                    Ok(0) => bail!("io_uring made no progress before HTTP/1.1 socket retirement"),
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        return Err(e).context("submit before HTTP/1.1 socket retirement failed");
                    }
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
                Err(e) => return Err(e).context("cancel retired HTTP/1.1 I/O failed"),
            }
        }
        submitter
            .register_files_update(conn_idx as u32, &[-1])
            .context("unregister retired HTTP/1.1 socket failed")?;
    }
    // Keep sending set through close: a canceled partial TLS record must not
    // be followed by close_notify, which would splice an alert into ciphertext.
    conn.close();
    Ok(())
}

/// Queue the request bytes for sending on this connection
///
/// TLS appends to the ciphertext behind whatever is in flight. Plaintext
/// sends read the request where it already is, so starting one is only
/// rewinding the offset - which must wait while a Send is still working
/// through the previous copy: rewound under it, the Send CQE would carry on
/// from the new offset and splice the tail of one request into the head of
/// the next.
fn queue_request<const TLS: bool>(conn: &mut Conn, request: &[u8]) -> Result<()> {
    if TLS && let Some(tls) = &mut conn.tls {
        return tls.write_plaintext(request);
    }
    if conn.sending {
        conn.queued = true;
    } else {
        conn.out_off = 0;
    }
    Ok(())
}

/// Borrow the immutable request until TLS has accepted and drained its bytes.
/// A pending Send still owns `out`, so an early response keeps the queued path.
fn queue_and_flush_request<const TLS: bool>(
    submitter: &Submitter<'_>,
    sq: &mut squeue::SubmissionQueue<'_>,
    conn_idx: usize,
    conn: &mut Conn,
    request: &[u8],
) -> Result<()> {
    if TLS
        && !conn.sending
        && let Some(tls) = &mut conn.tls
    {
        tls.write_plaintext_and_take_ciphertext(request, &mut conn.out)?;
        return submit_tls_output(submitter, sq, conn_idx, conn);
    }
    queue_request::<TLS>(conn, request)?;
    flush::<TLS>(submitter, sq, conn_idx, conn, request)
}

/// Submit already prepared TLS output without draining (and clearing) it again.
fn submit_tls_output(
    submitter: &Submitter<'_>,
    sq: &mut squeue::SubmissionQueue<'_>,
    conn_idx: usize,
    conn: &mut Conn,
) -> Result<()> {
    if !conn.out.is_empty() {
        // Only the first flush after the handshake carries the request.
        if !conn.tls.as_ref().unwrap().is_handshaking() {
            conn.mark_sent();
        }
        conn.out_off = 0;
        conn.sending = true;
        uring::push_send_slice(submitter, sq, conn_idx, conn.generation, &conn.out)?;
    }
    Ok(())
}

/// Submit pending output unless a send is already in flight
///
/// TLS mode drains the pending ciphertext (handshake messages included)
/// into `out` first.
fn flush<const TLS: bool>(
    submitter: &Submitter<'_>,
    sq: &mut squeue::SubmissionQueue<'_>,
    conn_idx: usize,
    conn: &mut Conn,
    request: &[u8],
) -> Result<()> {
    if conn.sending {
        return Ok(());
    }
    if TLS && let Some(tls) = &mut conn.tls {
        tls.take_ciphertext_into(&mut conn.out)?;
        submit_tls_output(submitter, sq, conn_idx, conn)?;
    } else if conn.out_off < conn.outbound::<TLS>(request).len() {
        conn.mark_sent();
        conn.sending = true;
        let generation = conn.generation;
        uring::push_send_slice(
            submitter,
            sq,
            conn_idx,
            generation,
            &conn.outbound::<TLS>(request)[conn.out_off..],
        )?;
    }
    Ok(())
}

/// The stream ended: a close-delimited body completes normally here, and
/// anything else was cut short
#[cfg(test)]
fn finish_at_eof(conn: &mut Conn, stats: &mut Stats) {
    finish_at_eof_paced(conn, stats, &mut Unlimited, 0);
}

fn finish_at_eof_paced<P: Pacer>(
    conn: &mut Conn,
    stats: &mut Stats,
    pace: &mut P,
    conn_idx: usize,
) {
    if !conn.active {
        return;
    }
    if conn.parser.mark_eof() {
        pace.record(stats, conn.parser.status(), conn.request_start, conn_idx, 0);
    } else {
        stats.errors += 1;
    }
    conn.end_request();
}

fn push_recv(
    submitter: &Submitter<'_>,
    sq: &mut squeue::SubmissionQueue<'_>,
    conn_idx: usize,
    conn: &mut Conn,
) -> Result<()> {
    if conn.recv_single {
        uring::push_recv_single(submitter, sq, conn_idx, conn.generation)?;
    } else {
        uring::push_recv_multi(submitter, sq, conn_idx, conn.generation)?;
    }
    conn.recv_armed = true;
    Ok(())
}

/// Benchmark loop of a single HTTP/1.1 worker thread
///
/// Owns a dedicated io_uring and set of connections; shares no state with
/// other threads.
pub fn run_worker(
    target: &Target,
    tls_setup: Option<&TlsSetup>,
    connections: usize,
    budget: Budget,
    connect_timeout: Duration,
    timeout: Option<Duration>,
) -> Result<Stats> {
    run_worker_paced(
        target,
        tls_setup,
        connections,
        budget,
        connect_timeout,
        timeout,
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
    connect_timeout: Duration,
    timeout: Option<Duration>,
    pace: P,
) -> Result<Stats> {
    if tls_setup.is_some() {
        run_worker_with_transport::<P, true>(
            target,
            tls_setup,
            connections,
            budget,
            connect_timeout,
            timeout,
            pace,
        )
    } else {
        run_worker_with_transport::<P, false>(
            target,
            tls_setup,
            connections,
            budget,
            connect_timeout,
            timeout,
            pace,
        )
    }
}

// Resolve transport once, outside the loop. Keep Conn's layout the same for
// both modes; the constant removes TLS work from plaintext send/receive paths.
#[allow(clippy::too_many_arguments)]
fn run_worker_with_transport<P: Pacer, const TLS: bool>(
    target: &Target,
    tls_setup: Option<&TlsSetup>,
    connections: usize,
    budget: Budget,
    connect_timeout: Duration,
    timeout: Option<Duration>,
    pace: P,
) -> Result<Stats> {
    match pace.budget(budget) {
        Budget::Requests(n) => run_worker_with_budget::<P, _, TLS>(
            target,
            tls_setup,
            connections,
            Counted(n),
            connect_timeout,
            timeout,
            pace,
        ),
        Budget::Duration(d) => run_worker_with_budget::<P, _, TLS>(
            target,
            tls_setup,
            connections,
            Timed(d),
            connect_timeout,
            timeout,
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
    connect_timeout: Duration,
    timeout: Option<Duration>,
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

    let is_head = target.method == "HEAD";

    // Declare buf_ring / conns before the ring. Reverse drop order then
    // destroys the ring first (its teardown waits for in-flight operations to
    // be cancelled), preventing a use-after-free where the kernel writes into
    // buffers that have already been freed.
    let buf_entries = (connections * 2).next_power_of_two().clamp(64, 32768) as u16;
    let mut buf_ring = BufRing::new(buf_entries)?;
    let mut conns: Vec<Conn> = Vec::with_capacity(connections);
    for _ in 0..connections {
        let mut conn = Conn::new();
        conn.recv_single = target.disable_keepalive && !TLS;
        // The method never changes during a run, so the parser is told once
        conn.parser.set_head_request(is_head);
        conns.push(conn);
    }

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
    let connect_timeout = Box::new(types::Timespec::from(connect_timeout));

    let mut stats = Stats::default();
    if let Some(n) = budget.expected_requests() {
        // A rate schedule can be much larger than the work a stalled peer
        // completes. Reserve samples gradually, not storage for its backlog.
        let reserve = if P::ENABLED { n.min(4096) } else { n };
        stats.latencies_ns.reserve_first_chunk(reserve as usize);
    }
    let mut started: u64 = 0;

    // Held for its lifetime: the SQE points at it until the run is over
    let _deadline = uring::arm_deadline(
        &submitter,
        &mut sq,
        if P::ENABLED { None } else { budget.deadline() },
    )?;

    // Kick off the initial requests (connection setup is async via io_uring too)
    for (i, conn) in conns.iter_mut().enumerate() {
        if P::ENABLED || !budget.may_start(started) {
            break;
        }
        started += 1;
        pace.claim(i, 0);
        conn.begin_request(timeout);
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

    let mut stop = false;
    // Plaintext scratch for the TLS path, reused across receives
    let mut plain = if TLS {
        vec![0u8; 32 * 1024]
    } else {
        Vec::new()
    };
    // How many completions one wait should collect before returning
    let batch = uring::batch_size(connections);

    'outer: loop {
        pace.begin_turn();
        if budget.is_met(stats.completed + stats.errors) && pace.arrivals_finished() {
            break;
        }
        if crate::shutdown::requested() {
            break;
        }
        if P::ENABLED {
            if pace.expired() {
                break;
            }
            for (conn_idx, conn) in conns.iter_mut().enumerate() {
                if conn.active || !pace.ready() || !budget.may_start(started) {
                    continue;
                }
                pace.claim(conn_idx, 0);
                started += 1;
                conn.begin_request(timeout);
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
                } else {
                    if !conn.recv_armed {
                        push_recv(&submitter, &mut sq, conn_idx, conn)?;
                    }
                    queue_and_flush_request::<TLS>(
                        &submitter,
                        &mut sq,
                        conn_idx,
                        conn,
                        &target.request_bytes,
                    )?;
                }
            }
        }
        // Pacing has its own compile-time wait path. Unlimited retains the
        // original submission/wait behavior and never enters timer management.
        if P::ENABLED {
            let mut deadline = pace.deadline();
            if timeout.is_some() {
                deadline = uring::wait::earlier(
                    deadline,
                    conns.iter().filter_map(|conn| conn.deadline).min(),
                );
            }
            wait_timer
                .as_mut()
                .unwrap()
                .arm(&submitter, &mut sq, deadline)?;
            sq.sync();
            uring::wait::submit(&submitter, batch)?;
        } else {
            sq.sync();
            uring::submit_and_wait_timeout(&submitter, uring::WAIT_TIMEOUT, batch)?;
        }

        cq.sync();

        // A response that never comes would otherwise hold the run open for
        // ever: a wedged server is a result to report, not a reason to wait
        if timeout.is_some() {
            let now = Instant::now();
            for (conn_idx, conn) in conns.iter_mut().enumerate() {
                if conn.deadline.is_some_and(|d| now >= d) {
                    observe_trace(&mut pace, conn_idx, conn);
                    pace.trace_clear(conn_idx, crate::trace::Outcome::Timeout);
                    conn.fail_request(&mut stats);
                    pace.clear(conn_idx);
                    retire(&submitter, &mut sq, conn_idx, conn)?;
                    conn.parser.reset();
                    if P::ENABLED || stop || !budget.may_start(started) {
                        continue;
                    }
                    started += 1;
                    // The replacement is owed while connecting; the response
                    // timeout is re-armed by OP_CONNECT as before.
                    pace.claim(conn_idx, 0);
                    conn.begin_request(None);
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
            if ud == TIMEOUT_USER_DATA {
                stop = true;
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

            observe_trace(&mut pace, conn_idx, &conns[conn_idx]);
            let mut request_finished = false;
            let mut keep_conn = true;

            match op {
                OP_CONNECT => {
                    conns[conn_idx].connected = res >= 0;
                    if res < 0 {
                        // e.g. ECONNREFUSED, or ECANCELED when the LinkTimeout fired
                        stats.errors += 1;
                        stats.connect_errors += 1;
                        pace.trace_failure(conn_idx, 0, crate::trace::Outcome::ConnectError);
                        request_finished = true;
                        keep_conn = false;
                    } else {
                        let conn = &mut conns[conn_idx];
                        // Arm a receive before sending the first request
                        push_recv(&submitter, &mut sq, conn_idx, conn)?;
                        if TLS && let Some(setup) = tls_setup {
                            conn.tls = Some(TlsSession::new(setup)?);
                        }
                        // Re-arms the response deadline, which a reconnect
                        // otherwise loses; the latency clock waits for the
                        // request itself to leave
                        conn.begin_request(timeout);
                        queue_and_flush_request::<TLS>(
                            &submitter,
                            &mut sq,
                            conn_idx,
                            conn,
                            &target.request_bytes,
                        )?;
                    }
                }
                OP_CONNECT_TIMEOUT => {
                    // The LinkTimeout CQE arrives whether the connect succeeded
                    // or not (-ECANCELED if the connect finished first, -ETIME
                    // if it fired). Everything is handled on the OP_CONNECT
                    // side, so there is nothing to do here.
                }
                OP_SEND => {
                    if res < 0 {
                        conns[conn_idx].fail_request(&mut stats);
                        request_finished = true;
                        keep_conn = false;
                    } else {
                        stats.bytes_sent += res as u64;
                        let conn = &mut conns[conn_idx];
                        conn.out_off += res as usize;
                        if conn.out_off < conn.outbound::<TLS>(&target.request_bytes).len() {
                            let generation = conn.generation;
                            uring::push_send_slice(
                                &submitter,
                                &mut sq,
                                conn_idx,
                                generation,
                                &conn.outbound::<TLS>(&target.request_bytes)[conn.out_off..],
                            )?;
                        } else {
                            conn.sending = false;
                            // The request that finished under this send goes
                            // out now, from the start
                            if conn.queued {
                                conn.queued = false;
                                conn.out_off = 0;
                            }
                            // TLS may have produced more ciphertext meanwhile
                            flush::<TLS>(
                                &submitter,
                                &mut sq,
                                conn_idx,
                                conn,
                                &target.request_bytes,
                            )?;
                            if !conn.recv_armed {
                                // Re-arm if the receive ended (e.g. due to ENOBUFS)
                                push_recv(&submitter, &mut sq, conn_idx, conn)?;
                            }
                        }
                    }
                }
                OP_RECV => {
                    let conn = &mut conns[conn_idx];
                    // No MORE means this receive has released the socket.
                    if !cqueue::more(flags) {
                        conn.recv_armed = false;
                    }
                    if res < 0 {
                        // Return the buffer in the unlikely case one is attached
                        if let Some(bid) = cqueue::buffer_select(flags) {
                            buf_ring.recycle(bid);
                        }
                        if res == -libc::ENOBUFS {
                            // The receive merely stopped because the pool ran
                            // dry; buffers are returned while processing this
                            // batch, so just re-arm
                            push_recv(&submitter, &mut sq, conn_idx, conn)?;
                        } else {
                            conn.fail_request(&mut stats);
                            request_finished = true;
                            keep_conn = false;
                        }
                    } else if res == 0 {
                        if let Some(bid) = cqueue::buffer_select(flags) {
                            buf_ring.recycle(bid);
                        }
                        finish_at_eof_paced(conn, &mut stats, &mut pace, conn_idx);
                        request_finished = true;
                        keep_conn = false;
                    } else {
                        stats.bytes_received += res as u64;
                        let bid =
                            cqueue::buffer_select(flags).context("recv CQE without buffer id")?;
                        // Plaintext feeds the received bytes to the parser
                        // as they are; TLS decrypts into a reused scratch
                        // buffer first
                        let done: Result<usize> = if TLS {
                            match &mut conn.tls {
                                Some(tls) => {
                                    let parser = &mut conn.parser;
                                    let mut completed = 0;
                                    tls.feed_into(
                                        buf_ring.data(bid, res as usize),
                                        &mut plain,
                                        |bytes| {
                                            completed += parser.feed(bytes)?;
                                            Ok(())
                                        },
                                    )
                                    .map(|()| completed)
                                }
                                None => conn.parser.feed(buf_ring.data(bid, res as usize)),
                            }
                        } else {
                            conn.parser.feed(buf_ring.data(bid, res as usize))
                        };
                        buf_ring.recycle(bid);
                        match done {
                            // The server's close_notify ends the stream as
                            // a FIN would, and the FIN may not follow until
                            // it has ours
                            Ok(0) if TLS && conn.tls.as_ref().is_some_and(|t| t.peer_closed()) => {
                                finish_at_eof_paced(conn, &mut stats, &mut pace, conn_idx);
                                request_finished = true;
                                keep_conn = false;
                            }
                            Ok(0) => {
                                if !conn.recv_armed {
                                    push_recv(&submitter, &mut sq, conn_idx, conn)?;
                                }
                                // The TLS handshake may need to send its next
                                // flight even though no request completed
                                flush::<TLS>(
                                    &submitter,
                                    &mut sq,
                                    conn_idx,
                                    conn,
                                    &target.request_bytes,
                                )?;
                            }
                            Ok(_) => {
                                if conn.active {
                                    pace.record(
                                        &mut stats,
                                        conn.parser.status(),
                                        conn.request_start,
                                        conn_idx,
                                        0,
                                    );
                                }
                                request_finished = true;
                                keep_conn = conn.parser.keep_alive() && !target.disable_keepalive;
                            }
                            Err(_) => {
                                conn.fail_request(&mut stats);
                                request_finished = true;
                                keep_conn = false;
                            }
                        }
                    }
                }
                _ => unreachable!(),
            }

            if P::TRACE {
                pace.trace_status(conn_idx, 0, conns[conn_idx].parser.pending_status());
            }
            if request_finished {
                let conn = &mut conns[conn_idx];
                conn.end_request();
                pace.clear(conn_idx);
                if !P::ENABLED && !stop && budget.may_start(started) {
                    started += 1;
                    pace.claim(conn_idx, 0);
                    conn.begin_request(timeout);
                    // Every path that finishes a request also says whether the
                    // connection survives it, and none of them keeps one that
                    // was never established
                    debug_assert!(!keep_conn || conn.fd >= 0, "reusing a closed connection");
                    if keep_conn {
                        if !conn.recv_armed {
                            push_recv(&submitter, &mut sq, conn_idx, conn)?;
                        }
                        queue_and_flush_request::<TLS>(
                            &submitter,
                            &mut sq,
                            conn_idx,
                            conn,
                            &target.request_bytes,
                        )?;
                    } else {
                        retire(&submitter, &mut sq, conn_idx, conn)?;
                        conn.parser.reset();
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
                } else if !keep_conn {
                    retire(&submitter, &mut sq, conn_idx, conn)?;
                }
            }
        }

        if stop {
            break;
        }
    }

    if P::TRACE {
        for (conn_idx, conn) in conns.iter().enumerate() {
            observe_trace(&mut pace, conn_idx, conn);
        }
    }
    stats.finish_requests(
        started,
        conns.iter().filter(|conn| conn.active).count() as u64,
    )?;
    pace.finish(&mut stats);
    for (conn_idx, conn) in conns.iter_mut().enumerate() {
        retire(&submitter, &mut sq, conn_idx, conn)?;
    }

    Ok(stats)
}
