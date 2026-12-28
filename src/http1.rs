//! HTTP/1.1 benchmark worker

mod parse;
mod transport;
use transport::{Plaintext, Tls, Transport};

use crate::backend::RawFd;
use std::time::Duration;
#[cfg(all(test, target_os = "linux", feature = "io-uring"))]
use std::{net::TcpStream, os::fd::FromRawFd};

#[cfg(test)]
mod header_tests;

#[cfg(test)]
mod trailer_tests;

#[cfg(test)]
mod idle_tests;

#[cfg(all(test, target_os = "linux", feature = "io-uring"))]
mod lifetime_tests;

use crate::backend::{Completions, Io, Receive, Wait, Worker};
use crate::clock::Instant;

use crate::backend::cqueue;
use anyhow::{Context, Result, bail};
#[cfg(all(test, target_os = "linux", feature = "io-uring"))]
use io_uring::types;

use self::parse::Parser;
use crate::backend::{
    self, CONN_IDX_BITS, OP_CONNECT, OP_CONNECT_TIMEOUT, OP_RECV, OP_SEND, TIMEOUT_USER_DATA,
};
use crate::budget::{Budget, Counted, RunBudget, RunControl, Timed, Timeouts};
#[cfg(all(test, target_os = "linux", feature = "io-uring"))]
use crate::buf_ring::BufRing;
use crate::rate::Pacer;
#[cfg(test)]
use crate::rate::Unlimited;
use crate::ready::ReadySlots;
use crate::stats::Stats;
use crate::target::Target;
use crate::tls::{TlsSession, TlsSetup};
#[cfg(all(test, target_os = "linux", feature = "io-uring"))]
use crate::uring;

struct Conn<T: Transport = Plaintext> {
    /// -1 when there is no connection. start_connect installs a socket before
    /// its Connect CQE arrives; [`Conn::close`] releases it.
    fd: RawFd,
    /// A successful Connect CQE has been consumed. An installed fd alone
    /// does not prove that the queued/submitted connect has finished.
    connected: bool,
    parser: Parser,
    transport: T,
    out_off: usize,
    /// Whether a Send SQE borrows the shared request or transport ciphertext
    sending: bool,
    /// Whether the next request is waiting for that Send to finish. A server
    /// may answer before it has read the whole request - nginx does for a
    /// location that returns a fixed status - and the request after it must
    /// still follow the end of this one on the wire
    queued: bool,
    /// Use one-shot receives for both plain HTTP and TLS when keep-alive is disabled.
    recv_single: bool,
    /// A receive is queued or active (cleared by a CQE without the MORE flag)
    recv_armed: bool,
    /// Reconnect generation. Incremented on every close; CQEs from an old
    /// generation (e.g. a cancelled multishot recv) are identified via
    /// user_data and ignored
    generation: u64,
    /// Send-based latency starts just before queuing the request for plain
    /// HTTP or the first send after the TLS handshake. Valid once `unsent`
    /// is cleared.
    request_start: Instant,
    /// Stays set through TCP connect and the TLS handshake. Partial writes
    /// continue the same request without restarting its clock.
    unsent: bool,
    /// A request is still owed. Unlike `deadline`, this also tracks requests
    /// when --timeout is disabled. An idle socket's late EOF/send error must
    /// not be charged against another connection's remaining request budget.
    active: bool,
    /// Optional request timeout, rearmed on successful connect. A replacement
    /// after a timeout relies on the linked connect timeout until then.
    /// Use `active` to check for an outstanding request even without a deadline.
    deadline: Option<Instant>,
}

impl<T: Transport> Conn<T> {
    fn new() -> Self {
        Conn {
            fd: -1,
            connected: false,
            parser: Parser::new(),
            transport: T::default(),
            out_off: 0,
            sending: false,
            queued: false,
            recv_single: false,
            recv_armed: false,
            generation: 0,
            request_start: Instant::ZERO,
            unsent: true,
            active: false,
            deadline: None,
        }
    }

    /// Plain HTTP shares the request bytes across connections. TLS sends
    /// per-connection ciphertext. `out_off` tracks progress through either slice.
    fn outbound<'a>(&'a self, request: &'a [u8]) -> &'a [u8] {
        self.transport.outbound(request)
    }

    /// Reset after retire has stopped all kernel access, or after ring teardown.
    fn close(&mut self) {
        if self.fd != -1 {
            self.transport.close_notify(self.fd, self.sending);
            unsafe { backend::socket::close(self.fd) };
            self.fd = -1;
        }
        self.connected = false;
        self.recv_armed = false;
        self.sending = false;
        self.queued = false;
        self.transport.reset();
        self.out_off = 0;
        // Bump the generation so CQEs of operations on the old connection are ignored
        self.generation = (self.generation + 1) & backend::GENERATION_MASK;
    }

    /// Only terminal CQEs prove that no operation can still resolve this
    /// fixed slot or borrow send storage. Keep the existing barrier for all
    /// other modes, as well as early responses, rearmed receives and connects.
    fn io_quiescent(&self) -> bool {
        self.recv_single && self.connected && !self.recv_armed && !self.sending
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

    /// Start the send-based latency clock once per request.
    fn mark_sent(&mut self) {
        if self.unsent {
            self.unsent = false;
            self.request_start = Instant::now();
        }
    }
}

impl<T: Transport> Drop for Conn<T> {
    fn drop(&mut self) {
        // The worker drops its ring before its connections, including when
        // submission/cancellation fails and it exits without normal teardown.
        self.close();
    }
}

#[inline(always)]
fn observe_trace<P: Pacer, T: Transport>(pace: &mut P, conn_idx: usize, conn: &Conn<T>) {
    if P::TRACE && conn.active && !conn.unsent {
        pace.trace_start(conn_idx, 0, conn.request_start, conn.generation);
        pace.trace_status(conn_idx, 0, conn.parser.pending_status());
    }
}

/// Finish kernel access to this socket and its send storage before reusing the
/// connection. Closing the raw fd or replacing the fixed slot alone does neither.
fn retire<T: Transport, I: Io>(
    submitter: &I,
    sq: &mut I::Sq,
    conn_idx: usize,
    conn: &mut Conn<T>,
) -> Result<()> {
    if conn.fd != -1 {
        submitter.retire(sq, conn_idx, !conn.io_quiescent())?;
    }
    conn.close();
    Ok(())
}

fn queue_and_flush_request<T: Transport, I: Io>(
    submitter: &I,
    sq: &mut I::Sq,
    conn_idx: usize,
    conn: &mut Conn<T>,
    request: &[u8],
) -> Result<()> {
    T::queue_and_flush(conn, submitter, sq, conn_idx, request)
}

fn flush<T: Transport, I: Io>(
    submitter: &I,
    sq: &mut I::Sq,
    conn_idx: usize,
    conn: &mut Conn<T>,
    request: &[u8],
) -> Result<()> {
    T::flush(conn, submitter, sq, conn_idx, request)
}

/// The stream ended: a close-delimited body completes normally here, and
/// anything else was cut short
#[cfg(test)]
fn finish_at_eof<T: Transport>(conn: &mut Conn<T>, stats: &mut Stats) {
    finish_at_eof_paced(conn, stats, &mut Unlimited, 0);
}

fn finish_at_eof_paced<P: Pacer, T: Transport>(
    conn: &mut Conn<T>,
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

fn push_recv<T: Transport, I: Io>(
    submitter: &I,
    sq: &mut I::Sq,
    conn_idx: usize,
    conn: &mut Conn<T>,
) -> Result<()> {
    if conn.recv_single {
        submitter.receive(sq, conn_idx, conn.generation, Receive::Once, None)?;
    } else {
        submitter.receive(sq, conn_idx, conn.generation, Receive::Stream, None)?;
    }
    conn.recv_armed = true;
    Ok(())
}

/// Benchmark loop of a single HTTP/1.1 worker thread
///
/// Owns a dedicated I/O backend and set of connections; shares no state with
/// other threads.
#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub fn run_worker(
    target: &Target,
    tls_setup: Option<&TlsSetup>,
    connections: usize,
    budget: Budget,
    batch_config: backend::BatchConfig,
    connect_timeout: Duration,
    timeout: Option<Duration>,
    busy_poll: bool,
) -> Result<Stats> {
    run_worker_paced::<crate::TestWorker, _>(
        target,
        tls_setup,
        connections,
        budget,
        batch_config,
        Timeouts {
            connect: connect_timeout,
            request: timeout,
            drain: false,
        },
        busy_poll,
        Unlimited,
    )
}

// Resolve pacing first: even duration-based rate schedules have an exact
// arrival count. Select the concrete budget once, before entering the worker.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn run_worker_paced<W: Worker, P: Pacer>(
    target: &Target,
    tls_setup: Option<&TlsSetup>,
    connections: usize,
    budget: Budget,
    batch_config: backend::BatchConfig,
    timeouts: Timeouts,
    busy_poll: bool,
    pace: P,
) -> Result<Stats> {
    if let Some(setup) = tls_setup {
        run_worker_with_transport::<W, P, Tls>(
            target,
            setup,
            connections,
            budget,
            batch_config,
            timeouts,
            busy_poll,
            pace,
        )
    } else {
        run_worker_with_transport::<W, P, Plaintext>(
            target,
            &(),
            connections,
            budget,
            batch_config,
            timeouts,
            busy_poll,
            pace,
        )
    }
}

// Resolve transport once, outside the loop, including its connection storage.
#[allow(clippy::too_many_arguments)]
fn run_worker_with_transport<W: Worker, P: Pacer, T: Transport>(
    target: &Target,
    setup: &T::Setup,
    connections: usize,
    budget: Budget,
    batch_config: backend::BatchConfig,
    timeouts: Timeouts,
    busy_poll: bool,
    pace: P,
) -> Result<Stats> {
    match pace.budget(budget) {
        Budget::Requests(n) => run_worker_with_budget::<W, P, _, T>(
            target,
            setup,
            connections,
            Counted(n),
            batch_config,
            timeouts,
            busy_poll,
            pace,
        ),
        Budget::Duration(d) => run_worker_with_budget::<W, P, _, T>(
            target,
            setup,
            connections,
            Timed(d),
            batch_config,
            timeouts,
            busy_poll,
            pace,
        ),
    }
}

// After a burst, check for more completions before entering a batch wait.
// Limit empty polls so slow or idle peers still let the worker sleep.
struct AdaptivePoll {
    limit: u8,
    remaining: u8,
}

impl AdaptivePoll {
    fn new(config: backend::BatchConfig, batch: backend::Batch, enabled: bool) -> Self {
        let limit = if enabled
            && batch.completions > 1
            && config.size == 0
            && config.linger == backend::DEFAULT_BATCH_LINGER
        {
            8
        } else {
            0
        };
        Self {
            limit,
            remaining: limit,
        }
    }

    fn take(&mut self) -> bool {
        if self.remaining == 0 {
            return false;
        }
        self.remaining -= 1;
        true
    }

    fn on_completion(&mut self) {
        self.remaining = self.limit;
    }
}

// Keep each budget/pacer specialization out of the dispatcher so their
// event loops have independent stack/register allocation.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_worker_with_budget<W: Worker, P: Pacer, B: RunBudget, T: Transport>(
    target: &Target,
    setup: &T::Setup,
    connections: usize,
    budget: B,
    batch_config: backend::BatchConfig,
    timeouts: Timeouts,
    busy_poll: bool,
    mut pace: P,
) -> Result<Stats> {
    let Timeouts {
        connect: _,
        request: timeout,
        drain,
    } = timeouts;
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
    let mut buf_ring = W::buffers(buf_entries, crate::buf_ring::RECV_BUF_SIZE)?;
    let mut conns: Vec<Conn<T>> = Vec::with_capacity(connections);
    for _ in 0..connections {
        let mut conn = Conn::new();
        conn.recv_single = target.disable_keepalive;
        // The method never changes during a run, so the parser is told once
        conn.parser.set_head_request(is_head);
        conns.push(conn);
    }

    let mut idle = P::ENABLED.then(|| {
        let mut slots = ReadySlots::new(connections);
        for index in 0..connections {
            slots.set(index, true);
        }
        slots
    });
    let mut wait_timer = P::ENABLED.then(W::Timer::default);
    let mut ring = W::new(connections)?;
    let batch = batch_config.for_connections(connections, ring.batching());
    let mut adaptive = AdaptivePoll::new(
        batch_config,
        batch,
        !P::ENABLED && !busy_poll && !target.tls && !target.disable_keepalive,
    );
    let (guard, mut sq, mut cq) = ring.split(connections, &buf_ring)?;
    let submitter = &*guard;
    if let Some(timer) = &wait_timer {
        submitter.subscribe(&mut sq, timer)?;
    }
    let raw_addr = Box::new(socket2::SockAddr::from(target.addr));
    let connect_timeout = Box::new(<<W::Driver<'_> as Io>::Timeout>::from(timeouts.connect));
    let mut stats = Stats::default();
    if let Some(n) = budget.expected_requests() {
        // A rate schedule can be much larger than the work a stalled peer
        // completes. Reserve samples gradually, not storage for its backlog.
        let reserve = if P::ENABLED { n.min(4096) } else { n };
        stats.latencies_ns.reserve_first_chunk(reserve as usize);
    }
    let mut started: u64 = 0;

    // Keep the SQE's timespec alive across deferred submission.
    let mut control = RunControl::new(budget, drain)?;
    let _deadline = if !P::ENABLED
        && let Some(after) = budget.deadline()
    {
        Some(submitter.deadline(&mut sq, after)?)
    } else {
        None
    };

    // Kick off the initial requests (connection setup is async via io_uring too)
    for (i, conn) in conns.iter_mut().enumerate() {
        if P::ENABLED || !control.may_start(started) {
            break;
        }
        started += 1;
        pace.claim(i, 0);
        conn.begin_request(timeout);
        conn.fd = submitter.connect(
            &mut sq,
            i,
            conn.generation,
            &target.addr,
            &raw_addr,
            &connect_timeout,
        )?;
    }

    // Transport-specific storage, reused across receives in this worker.
    let mut scratch = T::new_scratch();

    'outer: loop {
        pace.begin_turn();
        control.stopped = control.issuing_ended() || (P::ENABLED && pace.expired());
        if control.done(&pace, started, stats.completed + stats.errors) {
            break;
        }
        if crate::shutdown::requested() {
            break;
        }
        if P::ENABLED {
            let idle = idle.as_mut().unwrap();
            while let Some(conn_idx) = idle.next(0) {
                if !control.may_start(started) || !pace.ready() {
                    break;
                }
                idle.set(conn_idx, false);
                let conn = &mut conns[conn_idx];
                debug_assert!(!conn.active);
                pace.claim(conn_idx, 0);
                started += 1;
                conn.begin_request(timeout);
                if conn.fd == -1 {
                    conn.fd = submitter.connect(
                        &mut sq,
                        conn_idx,
                        conn.generation,
                        &target.addr,
                        &raw_addr,
                        &connect_timeout,
                    )?;
                } else {
                    if !conn.recv_armed {
                        push_recv(submitter, &mut sq, conn_idx, conn)?;
                    }
                    queue_and_flush_request(
                        submitter,
                        &mut sq,
                        conn_idx,
                        conn,
                        &target.request_bytes,
                    )?;
                }
            }
        }
        // Pacing has its own compile-time wait path. Unlimited selects batch
        // waiting or busy polling without entering timer management.
        let mode = if P::ENABLED {
            let mut deadline = pace.deadline();
            if timeout.is_some() {
                deadline = backend::earlier(
                    deadline,
                    conns.iter().filter_map(|conn| conn.deadline).min(),
                );
            }
            Wait::Paced(deadline)
        } else if busy_poll || adaptive.take() {
            Wait::Poll
        } else {
            Wait::Timeout(control.wait_timeout())
        };
        submitter.wait(
            &mut sq,
            &mut cq,
            &mut buf_ring,
            mode,
            batch,
            wait_timer.as_mut(),
        )?;
        cq.sync();
        control.stopped = control.issuing_ended() || (P::ENABLED && pace.expired());
        if control.stopped && !control.drain {
            break;
        }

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
                    retire(submitter, &mut sq, conn_idx, conn)?;
                    conn.parser.reset();
                    if P::ENABLED {
                        idle.as_mut().unwrap().set(conn_idx, true);
                    }
                    if P::ENABLED || !control.may_start(started) {
                        continue;
                    }
                    started += 1;
                    // The replacement is owed while connecting; the response
                    // timeout is re-armed by OP_CONNECT as before.
                    pace.claim(conn_idx, 0);
                    conn.begin_request(None);
                    match submitter.connect(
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

        while let Some((ud, res, flags)) = cq.next_event() {
            if ud == TIMEOUT_USER_DATA {
                control.stopped = true;
                if !control.draining() {
                    break 'outer;
                }
                continue;
            }
            if P::ENABLED && backend::is_control(ud) {
                submitter.control(wait_timer.as_mut().unwrap(), ud, res)?;
                continue;
            }
            let (op, conn_idx, generation) = backend::decode_user_data(ud);

            // Ignore CQEs of operations from an old generation (a closed
            // connection). If an old multishot recv completed with a buffer
            // attached, just return the buffer.
            if generation != conns[conn_idx].generation {
                if let Some(bid) = cqueue::buffer_select(flags) {
                    buf_ring.recycle(bid);
                }
                continue;
            }

            adaptive.on_completion();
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
                        push_recv(submitter, &mut sq, conn_idx, conn)?;
                        conn.transport.connect(setup)?;
                        // Re-arms the response deadline, which a reconnect
                        // otherwise loses; the latency clock waits for the
                        // request itself to leave
                        conn.begin_request(timeout);
                        queue_and_flush_request(
                            submitter,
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
                        if conn.out_off < conn.outbound(&target.request_bytes).len() {
                            let generation = conn.generation;
                            submitter.send(
                                &mut sq,
                                conn_idx,
                                generation,
                                &conn.outbound(&target.request_bytes)[conn.out_off..],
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
                            flush(submitter, &mut sq, conn_idx, conn, &target.request_bytes)?;
                            if !conn.recv_armed {
                                // Re-arm if the receive ended (e.g. due to ENOBUFS)
                                push_recv(submitter, &mut sq, conn_idx, conn)?;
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
                            push_recv(submitter, &mut sq, conn_idx, conn)?;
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
                        let done = conn.transport.feed(
                            &mut conn.parser,
                            buf_ring.data(bid, res as usize),
                            &mut scratch,
                        );
                        buf_ring.recycle(bid);
                        match done {
                            // The server's close_notify ends the stream as
                            // a FIN would, and the FIN may not follow until
                            // it has ours
                            Ok(0) if conn.transport.peer_closed() => {
                                finish_at_eof_paced(conn, &mut stats, &mut pace, conn_idx);
                                request_finished = true;
                                keep_conn = false;
                            }
                            Ok(0) => {
                                if !conn.recv_armed {
                                    push_recv(submitter, &mut sq, conn_idx, conn)?;
                                }
                                // The TLS handshake may need to send its next
                                // flight even though no request completed
                                flush(submitter, &mut sq, conn_idx, conn, &target.request_bytes)?;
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
                if P::ENABLED {
                    idle.as_mut().unwrap().set(conn_idx, true);
                }
                if !P::ENABLED && control.may_start(started) {
                    started += 1;
                    pace.claim(conn_idx, 0);
                    conn.begin_request(timeout);
                    // Every path that finishes a request also says whether the
                    // connection survives it, and none of them keeps one that
                    // was never established
                    debug_assert!(!keep_conn || conn.fd != -1, "reusing a closed connection");
                    if keep_conn {
                        if !conn.recv_armed {
                            push_recv(submitter, &mut sq, conn_idx, conn)?;
                        }
                        queue_and_flush_request(
                            submitter,
                            &mut sq,
                            conn_idx,
                            conn,
                            &target.request_bytes,
                        )?;
                    } else {
                        retire(submitter, &mut sq, conn_idx, conn)?;
                        conn.parser.reset();
                        match submitter.connect(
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
                    retire(submitter, &mut sq, conn_idx, conn)?;
                }
            }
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
        retire(submitter, &mut sq, conn_idx, conn)?;
    }

    Ok(stats)
}

#[test]
fn adaptive_poll_exhausts_and_replenishes_after_activity() {
    let config = backend::BatchConfig::default();
    let mut poll = AdaptivePoll::new(config, config.for_connections(64, true), true);
    for _ in 0..2 {
        for _ in 0..8 {
            assert!(poll.take());
        }
        assert!(!poll.take());
        assert!(!poll.take());
        poll.on_completion();
    }
}

#[test]
fn adaptive_poll_requires_automatic_multi_completion_waits() {
    let config = backend::BatchConfig::default();
    for (config, batching, enabled, connections) in [
        (config, false, true, 64),
        (config, true, false, 64),
        (config, true, true, 1),
        (backend::BatchConfig { size: 8, ..config }, true, true, 64),
        (
            backend::BatchConfig {
                linger: 1,
                ..config
            },
            true,
            true,
            64,
        ),
    ] {
        let batch = config.for_connections(connections, batching);
        let mut poll = AdaptivePoll::new(config, batch, enabled);
        assert!(!poll.take());
        poll.on_completion();
        assert!(!poll.take());
    }
}
