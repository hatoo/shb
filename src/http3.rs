//! HTTP/3 benchmark worker (QUIC in [`crate::quic`], H3 and QPACK in [`proto`]
//! and [`qpack`])
//!
//! Every layer is Sans I/O: the QUIC connection turns UDP datagrams into
//! stream data and this module turns stream data into completed requests. The
//! datagrams are moved with the same io_uring machinery as the TCP workers - a
//! connected UDP socket and a multishot recvmsg. UDP GRO can carry several
//! datagrams in one completion; ancillary metadata restores their boundaries
//! before QUIC sees them. With UDP GSO, `SendMsg` can carry up to 64
//! datagrams within the payload limit. Only the last segment may be
//! shorter. Single datagrams use `Send`.

pub mod proto;
pub mod qpack;
mod recv;
mod schedule;

#[cfg(test)]
#[path = "../tests/support/h3_server.rs"]
mod test_server;

#[cfg(test)]
#[path = "../tests/support/h3_duplicates.rs"]
mod duplicate_tests;

use std::collections::VecDeque;
use std::net::UdpSocket;
use std::os::fd::{FromRawFd, RawFd};
use std::sync::Arc;
use std::time::Duration;

use crate::clock::Instant;

use crate::budget::{Budget, Counted, RunBudget, RunControl, Timed, Timeouts};
use crate::buf_ring::BufRing;
use crate::inflight::H3Ring;
use crate::quic::conn::{Connection, Event as QuicEvent, LocalParamsInput};
use crate::rate::Pacer;
#[cfg(test)]
use crate::rate::Unlimited;
use crate::ready::ReadySlots;
use crate::stats::{ResponseBatch, Stats};
use crate::target::Target;
use crate::uring::{self, CONN_IDX_BITS, OP_RECV, OP_SEND, TIMEOUT_USER_DATA};
use anyhow::{Context, Result, bail};

use self::proto::{ResponseReader, UniReader};

const RECEIVE_WINDOW: u32 = (1 << 30) - 1;

/// UDP_SEGMENT socket option (missing from libc for linux-gnu)
const UDP_SEGMENT: libc::c_int = 103;

/// A datagram within this much of the limit was cut off by the limit rather
/// than by running out of things to say, so there is probably more behind it.
/// A full one never reaches the limit exactly: the header and the frame
/// lengths take a variable few bytes off the top.
const NEARLY_FULL: usize = crate::quic::conn::MAX_DATAGRAM - 64;

/// Segment cap per UDP GSO send, also subject to `GSO_MAX_PAYLOAD`.
const GSO_SEGMENTS: usize = 64;

/// UDP_SEGMENT still limits the whole sendmsg to one maximum-size IP packet.
/// Use the IPv4 payload ceiling (65535 minus IP/UDP headers) for both families.
const GSO_MAX_PAYLOAD: usize = 65_507;

/// Storage for a single datagram or a GSO batch with an optional shorter
/// tail. An oversized final datagram needs a separate send from this buffer.
#[derive(Default)]
struct Datagram {
    buf: Vec<u8>,
    segment_size: usize,
    offset: usize,
    /// An oversized final packet shares the allocation and is sent after this prefix.
    split: Option<usize>,
}

impl Datagram {
    fn payload(&self) -> &[u8] {
        &self.buf[self.offset..self.split.unwrap_or(self.buf.len())]
    }
}

/// Pinned storage for a sendmsg SQE (msghdr + iovec + GSO cmsg); must stay at
/// a stable address while the SQE is in flight
#[repr(C)]
struct MsgState {
    iov: libc::iovec,
    msg: libc::msghdr,
    cmsg: [u8; 64],
}

/// A send whose connection was closed from under it
///
/// The SQE was pushed, and may not even have been submitted yet, so the
/// kernel is still going to read the datagram - and the msghdr and iovec
/// that point at it, when it is a GSO batch. Freeing them with the
/// connection is what made nginx log "quic fixed bit is not set" once per
/// reconnect: the old connection's CONNECTION_CLOSE was read from freed
/// memory and sent through the socket that had since taken its slot. They
/// stay here until the completion that carries their user_data is reaped,
/// whatever generation it belongs to.
struct Retired {
    user_data: u64,
    _datagram: Datagram,
    _msg_state: Box<MsgState>,
}

/// How long a connection that has decided to close keeps its socket, waiting
/// for the send of its CONNECTION_CLOSE to complete. A UDP send completes as
/// soon as the kernel has copied it, so this is only for a socket that has
/// stopped taking anything at all.
const CLOSE_GRACE: Duration = Duration::from_secs(1);

/// Whether the kernel supports UDP GSO (UDP_SEGMENT)
fn probe_gso(addr: &std::net::SocketAddr) -> bool {
    let Ok(fd) = uring::make_udp_socket(addr) else {
        return false;
    };
    let zero: libc::c_int = 0;
    let ok = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_UDP,
            UDP_SEGMENT,
            &zero as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    } == 0;
    drop(unsafe { UdpSocket::from_raw_fd(fd) });
    ok
}

/// Build the QPACK field section sent for every request
///
/// Encoded once; nothing in it depends on the stream or the connection.
fn build_field_section(target: &Target) -> Vec<u8> {
    let headers = crate::target::multiplexed_headers(&target.headers);
    qpack::encode_request(
        &target.method,
        "https",
        &target.authority,
        &target.path,
        &headers,
        target.body.len(),
    )
}

/// The least shb will wait on a connection with nothing arriving before it
/// counts it as gone. A slow response is a result to report and --timeout
/// is what bounds waiting for one, so the idle timeout only has to outlast
/// it; below that, thirty seconds is what the browsers and the QUIC
/// libraries advertise.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// What shb asks of the peer, and what it promises in return
///
/// The windows are large because the point is to keep the link full: a
/// benchmark client that stalls on flow control is measuring its own limits.
fn local_params(connect_timeout: Duration, timeout: Option<Duration>) -> LocalParamsInput {
    LocalParamsInput {
        initial_max_data: RECEIVE_WINDOW as u64,
        initial_max_stream_data: RECEIVE_WINDOW as u64,
        // The control stream and the two QPACK streams, and nothing else
        initial_max_streams_uni: 3,
        // Binds both sides: the peer closes a connection idle for this long,
        // and so does shb. It used to be the connect timeout, which made a
        // response slower than five seconds an idle connection.
        max_idle_timeout_ms: IDLE_TIMEOUT
            .max(timeout.unwrap_or(Duration::ZERO))
            .as_millis() as u64,
        // What makes a server that never answers a failed connect
        handshake_timeout_ms: connect_timeout.as_millis() as u64,
    }
}

/// Requests a connection gave back - ones the server never started on, so
/// they can be sent again without anything happening twice - and what
/// became of them
///
/// A give-back is sent again unless the connection it came from answered
/// nothing at all, in which case it is an error: that ends a run against a
/// server that turns everything away in one round trip per connection,
/// while a server that answers some of each connection's requests and
/// turns the rest away - nginx past `keepalive_requests`, however many
/// streams are open - is never cut off. The verdict is not always ready
/// when the give-back is: a GOAWAY can arrive a datagram ahead of the
/// responses it lets through, so a give-back from a connection that has
/// answered nothing yet waits until it does, or until nothing is left in
/// flight to answer.
#[derive(Default)]
struct GiveBacks {
    /// Requests answered on this connection since it was opened
    completed: u64,
    /// Given back while nothing had been answered, verdict pending
    unjudged: u64,
    /// Sent again from this connection
    retried: u64,
}

impl GiveBacks {
    fn give_back(&mut self, parallel: usize, stats: &mut Stats, started: &mut u64) {
        if self.completed == 0 {
            self.unjudged += 1;
        } else if self.retried < parallel as u64 * self.completed {
            // A bound that nothing well-behaved reaches: at most the streams
            // open at once come back from a connection that closes, and a
            // server that keeps a connection open only to turn away more
            // than it answers, many times over, is asked no further
            self.retried += 1;
            *started -= 1;
        } else {
            stats.errors += 1;
        }
    }

    /// Settle the give-backs that were waiting on this connection, once it
    /// has answered something or has nothing left in flight
    fn judge(&mut self, drained: bool, parallel: usize, stats: &mut Stats, started: &mut u64) {
        if self.unjudged == 0 {
            return;
        }
        if self.completed > 0 {
            for _ in 0..std::mem::take(&mut self.unjudged) {
                self.give_back(parallel, stats, started);
            }
        } else if drained {
            stats.errors += std::mem::take(&mut self.unjudged);
        }
    }
}

// Keep each request in a single 64-byte cache line on 64-bit targets.
#[cfg_attr(target_pointer_width = "64", repr(align(64)))]
struct InFlight {
    start: Instant,
    /// Response frame reader for this stream
    reader: ResponseReader,
    /// Bytes of the shared request still waiting for stream credit.
    unsent: usize,
}

/// Three critical streams, kept open after their prefixes have been queued.
/// Only a flow-controlled startup retains this state between drive calls.
struct H3Init {
    ids: [u64; 3],
    preludes: [&'static [u8]; 3],
    written: [usize; 3],
}

impl H3Init {
    fn new(quic: &mut Connection) -> Result<Self> {
        let mut ids = [0; 3];
        for id in &mut ids {
            *id = quic.open_uni().context("the peer allowed no uni streams")?;
        }
        Ok(Self {
            ids,
            preludes: [
                proto::control_stream_prelude(),
                &[proto::STREAM_QPACK_ENCODER as u8],
                &[proto::STREAM_QPACK_DECODER as u8],
            ],
            written: [0; 3],
        })
    }

    fn flush(&mut self, quic: &mut Connection) -> bool {
        let mut ready = true;
        for ((&id, prelude), written) in self.ids.iter().zip(&self.preludes).zip(&mut self.written)
        {
            if *written < prelude.len() {
                *written += quic.write(id, &prelude[*written..]);
            }
            ready &= *written == prelude.len();
        }
        // No FIN: RFC 9114 Section 6.2 makes these critical streams; closing
        // one would be H3_CLOSED_CRITICAL_STREAM.
        ready
    }
}

struct Conn {
    fd: RawFd,
    is_head: bool,
    quic: Option<Connection>,
    /// QUIC handshake finished and the H3 control/QPACK streams are set up
    h3_ready: bool,
    /// Present only when peer credit blocked one of the initial prefixes.
    h3_init: Option<Box<H3Init>>,
    /// Peer-opened unidirectional streams, by QUIC stream id
    uni: Vec<(u64, UniReader)>,
    /// Datagrams have been handed to the endpoint since the state machine was
    /// last driven
    pending: bool,
    /// GOAWAY stops new streams. The peer rejected streams at or above this
    /// ID. The worker accounts for them according to the run's retry policy.
    goaway: Option<u64>,
    /// Outgoing datagrams; the front one is in flight while `sending`
    out_queue: VecDeque<Datagram>,
    /// Reuse completed send buffers across batches to avoid growing a fresh
    /// vector for each GSO payload.
    spare: Vec<Vec<u8>>,
    /// Pinned sendmsg bookkeeping for GSO sends
    msg_state: Box<MsgState>,
    sending: bool,
    /// Whether a multishot recv is active (cleared by a CQE without the MORE flag)
    recv_armed: bool,
    /// Distinguishes late CQEs from work on the current socket. Retired sends
    /// still need completion accounting and receives can own selected buffers.
    generation: u64,
    /// In-flight requests, up to the configured parallelism
    streams: H3Ring<InFlight>,
    /// Some request bytes may still need QUIC stream credit. Retirement can
    /// leave this true until the next flush, but false means there are none.
    has_unsent: bool,
    give_backs: GiveBacks,
    /// The connection is over and its requests are accounted for, but the
    /// socket stays until the send of its CONNECTION_CLOSE completes, or
    /// until this deadline. Closing the socket earlier would hand the
    /// datagram to whichever socket next took the slot.
    closing: Option<Instant>,
}

impl Conn {
    fn new() -> Self {
        Conn {
            fd: -1,
            is_head: false,
            quic: None,
            h3_ready: false,
            h3_init: None,
            uni: Vec::new(),
            pending: false,
            goaway: None,
            out_queue: VecDeque::new(),
            spare: Vec::new(),
            msg_state: Box::new(unsafe { std::mem::zeroed() }),
            sending: false,
            recv_armed: false,
            generation: 0,
            streams: H3Ring::new(),
            has_unsent: false,
            give_backs: GiveBacks::default(),
            closing: None,
        }
    }

    fn arm_recv(
        &mut self,
        submitter: &io_uring::Submitter<'_>,
        sq: &mut io_uring::squeue::SubmissionQueue<'_>,
        conn_idx: usize,
        recv_msg: &libc::msghdr,
    ) -> Result<()> {
        if !self.recv_armed {
            uring::push_recvmsg_multi(submitter, sq, conn_idx, self.generation, recv_msg)?;
            self.recv_armed = true;
        }
        Ok(())
    }

    /// Close the socket and forget the connection
    ///
    /// A send still in flight keeps what it points at: the datagram and the
    /// sendmsg bookkeeping move to `retired` until its completion arrives.
    fn close(&mut self, conn_idx: usize, retired: &mut Vec<Retired>) {
        if self.sending
            && let Some(datagram) = self.out_queue.pop_front()
        {
            let msg_state =
                std::mem::replace(&mut self.msg_state, Box::new(unsafe { std::mem::zeroed() }));
            retired.push(Retired {
                user_data: uring::user_data(conn_idx, self.generation, OP_SEND),
                _datagram: datagram,
                _msg_state: msg_state,
            });
        }
        if self.fd >= 0 {
            // Close by turning the fd back into a UdpSocket and dropping it
            drop(unsafe { UdpSocket::from_raw_fd(self.fd) });
            self.fd = -1;
        }
        self.quic = None;
        self.uni.clear();
        self.h3_ready = false;
        self.h3_init = None;
        self.goaway = None;
        self.out_queue.clear();
        self.sending = false;
        self.recv_armed = false;
        self.streams.clear();
        self.has_unsent = false;
        self.give_backs = GiveBacks::default();
        self.closing = None;
        // Keep late CQEs from changing the new socket's state.
        self.generation = (self.generation + 1) & uring::GENERATION_MASK;
    }

    /// Count all in-flight requests as errors (used when the connection dies)
    fn fail_inflight(&mut self, stats: &mut Stats, narrate: bool) {
        if narrate && !self.streams.is_empty() {
            eprintln!(
                "[broken] {} requests in flight discarded",
                self.streams.len()
            );
        }
        stats.errors += self.streams.len() as u64;
        self.streams.clear();
        self.has_unsent = false;
        // Nothing will be answered on it now, so what was waiting on that
        // is settled the same way
        stats.errors += std::mem::take(&mut self.give_backs.unjudged);
    }
}

/// Push whatever of a request the QUIC stream would not take earlier
///
/// A fresh stream has its whole window free and requests are tiny, so this
/// normally moves nothing; it exists so a peer with a small
/// `initial_max_stream_data` cannot lose a request.
fn flush_unsent(
    quic: &mut Connection,
    streams: &mut H3Ring<InFlight>,
    has_unsent: &mut bool,
    request: &[u8],
) {
    if !*has_unsent {
        return;
    }
    let mut remaining = false;
    for (id, inflight) in streams.entries_mut() {
        if inflight.unsent == 0 {
            continue;
        }
        let offset = request.len() - inflight.unsent;
        inflight.unsent -= quic.write(id, &request[offset..]);
        if inflight.unsent == 0 {
            quic.finish(id);
        } else {
            remaining = true;
        }
    }
    *has_unsent = remaining;
}

fn stop_issuing<B: RunBudget>(control: &mut RunControl<B>, conns: &mut [Conn], stats: &mut Stats) {
    if control.stop_issuing() {
        for conn in conns {
            stats.errors += std::mem::take(&mut conn.give_backs.unjudged);
        }
    }
}

/// Open new request streams until the parallelism target or budget is hit
///
/// Each request is one QUIC bidirectional stream carrying a HEADERS frame
/// (and a DATA frame when there is a body), then a FIN.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn fill_streams(
    conn: &mut Conn,
    request: &[u8],
    parallel: usize,
    started: &mut u64,
    budget: Budget,
    stop: bool,
) -> Result<()> {
    let mut control = RunControl::new(budget, false).unwrap();
    control.stopped = stop;
    fill_streams_paced(
        conn,
        request,
        parallel,
        started,
        &control,
        &mut Unlimited,
        0,
    )
}

#[allow(clippy::too_many_arguments)]
fn fill_streams_paced<P: Pacer, B: RunBudget>(
    conn: &mut Conn,
    request: &[u8],
    parallel: usize,
    started: &mut u64,
    control: &RunControl<B>,
    pace: &mut P,
    conn_idx: usize,
) -> Result<()> {
    if conn.goaway.is_some() || !conn.h3_ready {
        return Ok(());
    }
    let Some(quic) = conn.quic.as_mut() else {
        return Ok(());
    };
    // Draining runs check the deadline before each individual admission.
    if !P::ENABLED && !P::TRACE && !control.drain && !control.stopped {
        let remaining = control
            .budget
            .expected_requests()
            .unwrap_or(u64::MAX)
            .saturating_sub(*started);
        let limit = remaining.min(parallel.saturating_sub(conn.streams.len()) as u64) as usize;
        if let Some((first, count)) = quic.send_batch(request, limit) {
            let start = Instant::now();
            conn.streams.extend_streams(
                first,
                (0..count).map(|_| InFlight {
                    start,
                    reader: ResponseReader::new(conn.is_head),
                    unsent: 0,
                }),
            );
            *started += count as u64;
            return Ok(());
        }
    }
    // Requests opened together are flushed together. Preserve per-request
    // timing for rate scheduling and traces.
    let mut batch_start = None;
    while conn.streams.len() < parallel && control.may_start(*started) && pace.ready() {
        // None = the server's MAX_STREAMS limit; retry after completions
        let Some((qsid, sent)) = quic.send_oneshot(request) else {
            break;
        };
        if sent < request.len() {
            conn.has_unsent = true;
        }
        pace.claim(conn_idx, qsid);
        let request_start = if P::ENABLED || P::TRACE {
            Instant::now()
        } else {
            *batch_start.get_or_insert_with(Instant::now)
        };
        pace.trace_start(conn_idx, qsid, request_start, conn.generation);
        conn.streams.push(
            qsid,
            InFlight {
                start: request_start,
                reader: ResponseReader::new(conn.is_head),
                unsent: request.len() - sent,
            },
        );
        *started += 1;
    }
    Ok(())
}

/// Submit the front of the send queue (plain send, or sendmsg with a GSO
/// cmsg for multi-segment batches)
fn push_front_send(
    submitter: &io_uring::Submitter<'_>,
    sq: &mut io_uring::squeue::SubmissionQueue<'_>,
    conn_idx: usize,
    conn: &mut Conn,
) -> Result<()> {
    let Some(front) = conn.out_queue.front() else {
        return Ok(());
    };
    conn.sending = true;
    if front.segment_size > 0 {
        unsafe {
            let state = &mut *conn.msg_state;
            state.iov.iov_base = front.payload().as_ptr() as *mut libc::c_void;
            state.iov.iov_len = front.payload().len();
            state.msg = std::mem::zeroed();
            state.msg.msg_iov = &mut state.iov;
            state.msg.msg_iovlen = 1;
            state.msg.msg_control = state.cmsg.as_mut_ptr() as *mut libc::c_void;
            // These two are size_t against glibc and socklen_t against musl,
            // so the cast has to be inferred rather than named
            state.msg.msg_controllen = libc::CMSG_SPACE(2) as _;
            let cmsg = libc::CMSG_FIRSTHDR(&state.msg);
            (*cmsg).cmsg_level = libc::SOL_UDP;
            (*cmsg).cmsg_type = UDP_SEGMENT;
            (*cmsg).cmsg_len = libc::CMSG_LEN(2) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(cmsg) as *mut u16, front.segment_size as u16);
            let entry = io_uring::opcode::SendMsg::new(
                io_uring::types::Fixed(conn_idx as u32),
                &state.msg as *const libc::msghdr,
            )
            .build()
            .user_data(uring::user_data(conn_idx, conn.generation, OP_SEND));
            uring::push_sqe(submitter, sq, entry)?;
        }
    } else {
        uring::push_send_slice(submitter, sq, conn_idx, conn.generation, front.payload())?;
    }
    Ok(())
}

/// Retire the datagram at the front of the queue, keeping its buffer to fill
/// again. A couple of spares is all one connection ever needs at once.
fn recycle(conn: &mut Conn) {
    if let Some(front) = conn.out_queue.front_mut()
        && let Some(split) = front.split.take()
    {
        front.offset = split;
        front.segment_size = 0;
        return;
    }
    const SPARES: usize = 2;
    if let Some(sent) = conn.out_queue.pop_front()
        && conn.spare.len() < SPARES
    {
        conn.spare.push(sent.buf);
    }
}

/// A successful send still contributed bytes even if its socket generation
/// closed before the CQE arrived. Only the retained operation owns those bytes;
/// it must not change the replacement connection's queue or sending state.
fn complete_retired_send(ud: u64, res: i32, retired: &mut Vec<Retired>, stats: &mut Stats) {
    if let Some(index) = retired.iter().position(|r| r.user_data == ud) {
        retired.swap_remove(index);
        if res > 0 {
            stats.bytes_sent += res as u64;
        }
    }
}

/// Reap shutdown completions without driving QUIC, starting more sends, or
/// changing request results and clocks. The later raw CONNECTION_CLOSE is
/// best-effort teardown and remains outside benchmark byte accounting.
fn drain_final_completions(
    cq: &mut io_uring::cqueue::CompletionQueue<'_>,
    conns: &mut [Conn],
    retired: &mut Vec<Retired>,
    buf_ring: &mut BufRing,
    stats: &mut Stats,
) {
    cq.sync();
    for cqe in cq {
        let (ud, res, flags) = (cqe.user_data(), cqe.result(), cqe.flags());
        if let Some(bid) = io_uring::cqueue::buffer_select(flags) {
            buf_ring.recycle(bid);
        }
        if uring::wait::is_control(ud) {
            continue;
        }
        let (op, conn_idx, generation) = uring::decode_user_data(ud);
        if op != OP_SEND {
            continue;
        }
        let conn = &mut conns[conn_idx];
        if generation != conn.generation {
            complete_retired_send(ud, res, retired, stats);
        } else if conn.sending {
            if res > 0 {
                stats.bytes_sent += res as u64;
            }
            conn.sending = false;
            recycle(conn);
        }
    }
}

/// Submit the last queued operations, then settle kernel ownership before
/// reading their results. UDP normally completes during submission, but a
/// blocked send may be asynchronous. Cancel it rather than waiting for socket
/// capacity after the run has ended. The same cancellation stops receives and
/// the deadline. Reap every outstanding send, including a cancellation whose
/// linked completion is published after the cancellation itself returns.
#[allow(clippy::too_many_arguments)]
fn finish_io(
    submitter: &io_uring::Submitter<'_>,
    sq: &mut io_uring::squeue::SubmissionQueue<'_>,
    cq: &mut io_uring::cqueue::CompletionQueue<'_>,
    conns: &mut [Conn],
    retired: &mut Vec<Retired>,
    buf_ring: &mut BufRing,
    stats: &mut Stats,
) -> Result<()> {
    sq.sync();
    while !sq.is_empty() {
        match submitter.submit() {
            Ok(0) => bail!("io_uring made no progress before UDP shutdown"),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e).context("submit before UDP shutdown failed"),
        }
        sq.sync();
    }
    match submitter.register_sync_cancel(
        Some(CLOSE_GRACE.into()),
        io_uring::types::CancelBuilder::any(),
    ) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
        Err(e) => return Err(e).context("cancel final UDP I/O failed"),
    }
    let deadline = Instant::now() + CLOSE_GRACE;
    let mut wait = Duration::ZERO;
    loop {
        // DEFER_TASKRUN needs an enter with GETEVENTS to publish deferred CQEs.
        uring::submit_and_wait_timeout(submitter, wait, crate::uring::Batch::SINGLE)?;
        drain_final_completions(cq, conns, retired, buf_ring, stats);
        if !conns.iter().any(|conn| conn.sending) && retired.is_empty() {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            bail!("timed out reaping final UDP sends");
        }
        wait = deadline - now;
    }
    Ok(())
}

/// Move pending QUIC datagrams into the send queue and start sending
#[allow(clippy::too_many_arguments)]
fn pump_transmits(
    submitter: &io_uring::Submitter<'_>,
    sq: &mut io_uring::squeue::SubmissionQueue<'_>,
    conn_idx: usize,
    conn: &mut Conn,
    now: Instant,
    transmit_buf: &mut Vec<u8>,
    gso: bool,
    narrate: bool,
) -> Result<()> {
    if let Some(quic) = conn.quic.as_mut() {
        // Datagrams are built back to back into one buffer so the kernel can
        // send them as a single GSO batch. They all come out the same size
        // except possibly the last, which is what GSO requires.
        // The first datagram sets the segment size and the rest are padded to
        // match, because GSO splits one send into equal parts and only the
        // last may be shorter. Left to themselves they vary by a few bytes -
        // a packet number or a stream offset crossing a varint width - which
        // is enough to make every batch one segment long.
        // A probe goes out as at most two datagrams (RFC 9002 Section 7.5).
        // Batching it defeats the point: the path that lost the packets being
        // probed for is often losing whole batches, and a probe that is itself
        // a batch is lost the same way, so the timeout doubles and nothing
        // ever gets through.
        let mut max = match (gso, quic.probing()) {
            (_, true) => 2,
            (true, false) => GSO_SEGMENTS,
            (false, false) => 1,
        };
        transmit_buf.clear();
        let mut segment_size = 0usize;
        let mut count = 0usize;
        // A packet that cannot join the batch. It still has to be sent: by the
        // time its size is known its number is spent and its frames are
        // recorded as sent, so dropping it would leave the peer waiting for
        // bytes this end believes it already wrote.
        let mut oversize = None;
        while count < max {
            let before = transmit_buf.len();
            let pad = (count > 0).then_some(segment_size);
            let n = quic.poll_transmit(now, transmit_buf, pad)?;
            if n == 0 {
                break;
            }
            if count == 0 {
                segment_size = n;
                // The segment count alone is insufficient: 64 full QUIC
                // datagrams exceed the UDP message ceiling and fail with
                // EMSGSIZE, discarding the whole batch until loss recovery.
                max = max.min(GSO_MAX_PAYLOAD / segment_size);
                // Only worth batching if the first one filled up; a short
                // datagram means there was nothing more to send, and padding
                // the next one to match would truncate it
                if n < NEARLY_FULL {
                    count = 1;
                    break;
                }
            } else if n < segment_size {
                // A shorter last segment is what GSO allows, so this one still
                // travels with the batch; it just ends it
                count += 1;
                break;
            } else if n > segment_size {
                // Padding cannot shrink a packet, so this one cannot be a
                // segment of this batch. It leaves on its own, behind it.
                oversize = Some(before);
                break;
            }
            count += 1;
        }
        if !transmit_buf.is_empty() {
            if narrate {
                eprintln!("[gso] {count} segments of {segment_size}");
            }
            let empty = conn.spare.pop().unwrap_or_default();
            conn.out_queue.push_back(Datagram {
                buf: std::mem::replace(transmit_buf, empty),
                segment_size: if count > 1 { segment_size } else { 0 },
                offset: 0,
                split: oversize,
            });
        }
    }
    if !conn.sending {
        push_front_send(submitter, sq, conn_idx, conn)?;
    }
    Ok(())
}

fn uni_reader(uni: &mut Vec<(u64, UniReader)>, id: u64) -> &mut UniReader {
    let slot = match uni.iter().position(|(uid, _)| *uid == id) {
        Some(pos) => pos,
        None => {
            uni.push((id, UniReader::default()));
            uni.len() - 1
        }
    };
    &mut uni[slot].1
}

fn check_critical_close(quic: &mut Connection, reader: &UniReader) -> Result<()> {
    if reader.critical_closed() {
        quic.close(proto::H3_CLOSED_CRITICAL_STREAM, b"critical stream closed");
        bail!("peer closed a critical HTTP/3 stream");
    }
    Ok(())
}

/// Drive the QUIC and H3 state machines after input (datagrams or timeouts)
///
/// Returns false if the connection is broken.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn drive(
    conn: &mut Conn,
    stats: &mut Stats,
    request: &[u8],
    parallel: usize,
    started: &mut u64,
    budget: Budget,
    stop: bool,
    narrate: bool,
) -> bool {
    let mut control = RunControl::new(budget, false).unwrap();
    control.stopped = stop;
    drive_paced(
        conn,
        stats,
        request,
        parallel,
        started,
        &control,
        &mut Unlimited,
        0,
        narrate,
    )
}

/// FINs need only a stream ID. Preserve the order of resets relative to
/// subsequent FINs by switching to full records at the first reset.
#[derive(Default)]
struct Completions {
    fins: Vec<u64>,
    tail: Vec<(u64, Option<u64>)>,
}

impl Completions {
    fn push(&mut self, id: u64, reset: Option<u64>) {
        if reset.is_none() && self.tail.is_empty() {
            self.fins.push(id);
        } else {
            self.tail.push((id, reset));
        }
    }

    fn iter(&self) -> impl Iterator<Item = (u64, Option<u64>)> + '_ {
        self.fins
            .iter()
            .map(|&id| (id, None))
            .chain(self.tail.iter().copied())
    }
}

#[allow(clippy::too_many_arguments)]
fn drive_paced<P: Pacer, B: RunBudget>(
    conn: &mut Conn,
    stats: &mut Stats,
    request: &[u8],
    parallel: usize,
    started: &mut u64,
    control: &RunControl<B>,
    pace: &mut P,
    conn_idx: usize,
    narrate: bool,
) -> bool {
    let mut completions = Completions::default();
    let result = (|| -> Result<bool> {
        let Some(quic) = conn.quic.as_mut() else {
            return Ok(true);
        };
        let mut alive = true;

        // A known critical stream closing invalidates the whole batch. For
        // unknown stream types, remember FIN or reset before consuming data
        // so that a newly identified critical stream fails at its read event.
        let closed = quic.peer_closures().find(|&id| {
            let reader = uni_reader(&mut conn.uni, id);
            reader.closed = true;
            reader.critical_closed()
        });
        if let Some(id) = closed {
            check_critical_close(quic, uni_reader(&mut conn.uni, id))?;
        }

        // The leading direct FINs are already in completion order. Trace
        // them before any later event can fail, but defer accounting until
        // all readable events (including GOAWAY) have been processed.
        completions.fins = quic.take_completions();
        if P::TRACE {
            for &id in &completions.fins {
                if let Some(inflight) = conn.streams.get_mut(id) {
                    pace.trace_status(conn_idx, id, inflight.reader.final_status());
                }
            }
        }
        while let Some(event) = quic.poll_event() {
            match event {
                QuicEvent::Connected => {
                    // RFC 9114 Section 6.2: the control stream and the two
                    // QPACK streams. The QPACK ones stay empty for the life of
                    // the connection - neither side may insert - but they have
                    // to exist.
                    let mut init = H3Init::new(quic)?;
                    conn.h3_ready = init.flush(quic);
                    if !conn.h3_ready {
                        conn.h3_init = Some(Box::new(init));
                    }
                }
                QuicEvent::Lost(why) => {
                    if narrate {
                        eprintln!("[lost] {why}");
                    }
                    alive = false;
                }
                QuicEvent::Readable(id)
                | QuicEvent::Opened(id)
                | QuicEvent::ReadableFinished(id) => {
                    if let Some(inflight) = conn.streams.get_mut(id) {
                        let reader = &mut inflight.reader;
                        reader.on_readable();
                        quic.consume(id, |data| reader.feed(data))?;
                        if P::TRACE {
                            pace.trace_status(conn_idx, id, reader.status());
                        }
                        if matches!(event, QuicEvent::ReadableFinished(_)) {
                            completions.push(id, None);
                        }
                    } else {
                        let reader = uni_reader(&mut conn.uni, id);
                        quic.consume(id, |data| reader.feed(data))?;
                        check_critical_close(quic, reader)?;
                        if let Some(id) = reader.goaway {
                            conn.goaway = Some(conn.goaway.map_or(id, |prev| prev.min(id)));
                        }
                    }
                }
                // The rest of the request stays unsent; whether the server
                // still answers is for the stream's end to say
                QuicEvent::Stopped(id) => {
                    if let Some(inflight) = conn.streams.get_mut(id) {
                        inflight.unsent = 0;
                    }
                }
                QuicEvent::Finished { id, reset } => {
                    if id & 3 != 3 {
                        // Only traces need the status before the completion pass,
                        // in case a later event fails the connection.
                        if P::TRACE
                            && reset.is_none()
                            && let Some(inflight) = conn.streams.get_mut(id)
                        {
                            inflight.reader.on_readable();
                            pace.trace_status(conn_idx, id, inflight.reader.status());
                        }
                        completions.push(id, reset);
                    }
                }
            }
        }
        let mut batch = ResponseBatch::default();
        for (id, reset) in completions.iter() {
            let Some((status, complete, start)) = conn.streams.remove_with(id, |inflight| {
                (
                    if reset.is_none() {
                        inflight.reader.final_status()
                    } else {
                        inflight.reader.status()
                    },
                    inflight.reader.complete(),
                    inflight.start,
                )
            }) else {
                continue;
            };
            pace.trace_status(conn_idx, id, status);
            // A GOAWAY says nothing at or above its stream id was processed
            // (RFC 9114 Section 5.2), whatever code a reset there carries:
            // nginx past twice keepalive_requests ends the connection and
            // resets what is open with H3_INTERNAL_ERROR, having said so
            // in the GOAWAY it queued first
            let unprocessed = status == 0 && conn.goaway.is_some_and(|goaway| id >= goaway);
            if reset == Some(proto::H3_REQUEST_REJECTED) || (reset.is_some() && unprocessed) {
                pace.trace_failure(conn_idx, id, crate::trace::Outcome::Rejected);
                // The server never started on it, so it can be sent again
                // without anything happening twice (RFC 9114 Section
                // 4.1.1). It goes back to the budget and out on the next
                // connection, timed from there: what is measured is a
                // request the server answered, not one it turned away.
                // Rate slots and requests rejected during drain cannot retry.
                if P::ENABLED || (control.drain && control.issuing_ended()) {
                    stats.errors += 1;
                } else {
                    conn.give_backs.give_back(parallel, stats, started);
                }
                pace.discard(conn_idx, id);
            } else if reset.is_some() || !complete {
                pace.trace_failure(
                    conn_idx,
                    id,
                    if reset.is_some() {
                        crate::trace::Outcome::Reset
                    } else {
                        crate::trace::Outcome::Error
                    },
                );
                // FIN is successful only after a final status, complete
                // frames. Content-Length is not checked. A partial frame gets no
                // success/status count or latency sample.
                if narrate {
                    eprintln!("[fail] stream {id} reset={reset:?} status={status}");
                }
                stats.errors += 1;
                pace.discard(conn_idx, id);
            } else {
                if P::ENABLED || P::TRACE {
                    pace.record(stats, status, start, conn_idx, id);
                } else {
                    batch.push(stats, status, start);
                }
                conn.give_backs.completed += 1;
            }
            quic.retire(id, proto::H3_REQUEST_CANCELLED);
        }
        batch.finish(stats);
        quic.reuse_completions(std::mem::take(&mut completions.fins));
        completions.tail.clear();

        if let Some(goaway) = conn.goaway {
            // RFC 9114 Section 5.2: nothing on a stream at or above the id
            // was processed, so those requests go back to the budget now
            // rather than waiting to be reset one at a time. The rest will
            // finish, and once they have the connection is of no further
            // use: it is closed here rather than left for the server to
            // close, so the replacement is not waiting on it.
            let unprocessed: Vec<u64> = conn
                .streams
                .entries_mut()
                .map(|(id, _)| id)
                .filter(|&id| id >= goaway)
                .collect();
            if narrate && !unprocessed.is_empty() {
                eprintln!(
                    "[goaway] {} requests from stream {goaway} sent again",
                    unprocessed.len()
                );
            }
            for id in unprocessed {
                pace.trace_failure(conn_idx, id, crate::trace::Outcome::Rejected);
                conn.streams.take(id);
                pace.discard(conn_idx, id);
                quic.retire(id, proto::H3_REQUEST_CANCELLED);
                // Rate slots and requests rejected during drain cannot retry.
                if P::ENABLED || (control.drain && control.issuing_ended()) {
                    stats.errors += 1;
                } else {
                    conn.give_backs.give_back(parallel, stats, started);
                }
            }
            if conn.streams.is_empty() {
                quic.close(proto::H3_NO_ERROR, b"");
                alive = false;
            }
        }
        if conn.give_backs.unjudged != 0 && control.drain && control.issuing_ended() {
            // Processing this batch may have crossed the admission deadline.
            stats.errors += std::mem::take(&mut conn.give_backs.unjudged);
        } else {
            conn.give_backs
                .judge(conn.streams.is_empty(), parallel, stats, started);
        }

        // MAX_STREAM_DATA updates need not produce an application event.
        // Retry after input, without reopening streams or starting requests
        // (and their latency clocks) while any prefix is still blocked.
        if let Some(init) = conn.h3_init.as_mut()
            && init.flush(quic)
        {
            conn.h3_init = None;
            conn.h3_ready = true;
        }
        flush_unsent(quic, &mut conn.streams, &mut conn.has_unsent, request);
        fill_streams_paced(conn, request, parallel, started, control, pace, conn_idx)?;
        Ok(alive)
    })();

    match result {
        Ok(alive) => alive,
        Err(e) => {
            // A later parse error can abort the completion pass. Publish only
            // the FINs already observed, without counting them as successes.
            for (id, reset) in completions.iter() {
                if reset.is_none()
                    && let Some(inflight) = conn.streams.get_mut(id)
                {
                    inflight.reader.on_readable();
                }
            }
            if narrate {
                eprintln!("[drive] {e:#}");
            }
            false
        }
    }
}

/// Benchmark loop of a single HTTP/3 worker thread
#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub fn run_worker(
    target: &Target,
    connections: usize,
    budget: Budget,
    batch_config: uring::BatchConfig,
    busy_poll: bool,
    connect_timeout: Duration,
    timeout: Option<Duration>,
    parallel: usize,
    narrate: bool,
) -> Result<Stats> {
    run_worker_paced(
        target,
        connections,
        budget,
        batch_config,
        busy_poll,
        Timeouts {
            connect: connect_timeout,
            request: timeout,
            drain: false,
        },
        parallel,
        Unlimited,
        narrate,
    )
}

// Resolve pacing first: even duration-based rate schedules have an exact
// arrival count. Select the concrete budget once, before entering the worker.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn run_worker_paced<P: Pacer>(
    target: &Target,
    connections: usize,
    budget: Budget,
    batch_config: uring::BatchConfig,
    busy_poll: bool,
    timeouts: Timeouts,
    parallel: usize,
    pace: P,
    narrate: bool,
) -> Result<Stats> {
    match pace.budget(budget) {
        Budget::Requests(n) => run_worker_with_budget(
            target,
            connections,
            Counted(n),
            batch_config,
            busy_poll,
            timeouts,
            parallel,
            pace,
            narrate,
        ),
        Budget::Duration(d) => run_worker_with_budget(
            target,
            connections,
            Timed(d),
            batch_config,
            busy_poll,
            timeouts,
            parallel,
            pace,
            narrate,
        ),
    }
}

// Keep each budget/pacer specialization out of the dispatcher so their
// event loops have independent stack/register allocation.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_worker_with_budget<P: Pacer, B: RunBudget>(
    target: &Target,
    connections: usize,
    budget: B,
    batch_config: uring::BatchConfig,
    busy_poll: bool,
    timeouts: Timeouts,
    parallel: usize,
    mut pace: P,
    narrate: bool,
) -> Result<Stats> {
    let Timeouts {
        connect: connect_timeout,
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

    let request = target
        .h3_request
        .get_or_init(|| {
            let field_section = build_field_section(target);
            Arc::new(proto::request_bytes(&field_section, &target.body))
        })
        .as_slice();
    let tls_config = crate::tls::client_config(b"h3")?;
    let gso = probe_gso(&target.addr);

    // Declare buf_ring / conns before the ring (see the h1/h2 workers)
    let buf_entries = (connections * 2).next_power_of_two().clamp(64, 32768) as u16;
    let mut buf_ring = BufRing::with_buffer_size(buf_entries, recv::BUFFER_SIZE)?;
    let recv_msg = recv::template();
    let mut conns: Vec<Conn> = Vec::with_capacity(connections);
    for _ in 0..connections {
        conns.push(Conn {
            is_head: target.method == "HEAD",
            ..Conn::new()
        });
    }
    // Sends outliving their connection; before the ring for the same reason
    let mut retired: Vec<Retired> = Vec::new();

    let mut wait_timer = P::ENABLED.then(uring::wait::Wait::default);
    let mut ring = uring::build_worker_ring(connections)?;
    let batch = batch_config.for_connections(connections, ring.params().is_feature_min_timeout());
    // Kept alive so that enter can use the registered ring fd; submitter, sq
    // and cq are disjoint borrows, and the ring is not touched from here on
    let (submitter, mut sq, mut cq) = ring.split();
    let submitter = uring::register_worker(submitter, connections, &buf_ring)?;
    if let Some(timer) = &wait_timer {
        timer.subscribe(&submitter, &mut sq)?;
    }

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
        Some(uring::arm_deadline(&submitter, &mut sq, after)?)
    } else {
        None
    };

    // Kick off the initial connections
    let mut transmit_buf: Vec<u8> = Vec::with_capacity(2048);
    let now = Instant::now();
    for (i, conn) in conns.iter_mut().enumerate() {
        if !control.may_start(i as u64) {
            break;
        }
        conn.fd = uring::make_udp_socket(&target.addr)?;
        submitter
            .register_files_update(i as u32, &[conn.fd])
            .context("register_files_update failed")?;
        conn.quic = Some(
            Connection::connect(
                tls_config.clone(),
                &target.host,
                local_params(connect_timeout, timeout),
            )?
            .with_request(target.h3_request.get().cloned()),
        );
        conn.arm_recv(&submitter, &mut sq, i, &recv_msg)?;
        pump_transmits(
            &submitter,
            &mut sq,
            i,
            conn,
            now,
            &mut transmit_buf,
            gso,
            narrate,
        )?;
    }

    // Limit diagnostic snapshots to one every two seconds when narrating.
    let mut last_dump = Instant::now();
    let mut pending = ReadySlots::new(connections);
    let mut changed = ReadySlots::new(connections);
    let mut due = ReadySlots::new(connections);
    let mut schedule = schedule::Schedule::new(connections, timeout, parallel, P::ENABLED);
    for (index, conn) in conns.iter().enumerate() {
        schedule.update(index, conn);
    }

    'outer: loop {
        pace.begin_turn();
        if control.issuing_ended() || (P::ENABLED && pace.expired()) {
            stop_issuing(&mut control, &mut conns, &mut stats);
        }
        if control.done(&pace, started, stats.completed + stats.errors) {
            break;
        }
        if crate::shutdown::requested() {
            break;
        }

        // Service expired QUIC timers and bound the wait by the nearest one
        let now = Instant::now();
        if narrate && last_dump.elapsed() > Duration::from_secs(2) {
            last_dump = Instant::now();
            for (i, conn) in conns.iter().enumerate().take(3) {
                match conn.quic.as_ref() {
                    Some(q) => eprintln!("[{i}] ready={} {}", conn.h3_ready, q.debug_state()),
                    None => eprintln!("[{i}] no connection"),
                }
            }
        }

        // Collect due slots before updating any deadline: a connection is
        // serviced at most once per turn, in the same slot order as admission.
        while let Some(index) = schedule.transport.pop_due(now) {
            due.set(index, true);
        }
        let mut cursor = 0;
        loop {
            let admitted = if P::ENABLED && pace.ready() && control.may_start(started) {
                schedule.ready.as_ref().unwrap().next(cursor)
            } else {
                None
            };
            let conn_idx = match (due.next(cursor), admitted) {
                (Some(a), Some(b)) => a.min(b),
                (Some(index), None) | (None, Some(index)) => index,
                (None, None) => break,
            };
            cursor = conn_idx + 1;
            due.set(conn_idx, false);
            let conn = &mut conns[conn_idx];
            if let Some(deadline) = conn.closing {
                if deadline <= now {
                    finish_close(
                        &submitter,
                        &mut sq,
                        conn_idx,
                        conn,
                        &tls_config,
                        connect_timeout,
                        timeout,
                        target,
                        &mut started,
                        budget,
                        control.issuing_ended() || (P::ENABLED && !pace.ready()),
                        &mut transmit_buf,
                        gso,
                        &mut retired,
                        &recv_msg,
                        narrate,
                    )?;
                }
                schedule.update(conn_idx, conn);
                continue;
            }
            if P::ENABLED && conn.fd < 0 && pace.ready() && control.may_start(started) {
                finish_close(
                    &submitter,
                    &mut sq,
                    conn_idx,
                    conn,
                    &tls_config,
                    connect_timeout,
                    timeout,
                    target,
                    &mut started,
                    budget,
                    control.issuing_ended(),
                    &mut transmit_buf,
                    gso,
                    &mut retired,
                    &recv_msg,
                    narrate,
                )?;
            }
            let mut expired = P::ENABLED && pace.ready();
            if let Some(quic) = conn.quic.as_mut() {
                while let Some(deadline) = quic.poll_timeout() {
                    if deadline <= now {
                        quic.handle_timeout(now);
                        expired = true;
                    } else {
                        break;
                    }
                }
            }
            if expired {
                let alive = drive_paced(
                    conn,
                    &mut stats,
                    request,
                    parallel,
                    &mut started,
                    &control,
                    &mut pace,
                    conn_idx,
                    narrate,
                );
                pump_transmits(
                    &submitter,
                    &mut sq,
                    conn_idx,
                    conn,
                    now,
                    &mut transmit_buf,
                    gso,
                    narrate,
                )?;
                if !alive {
                    begin_close_paced(
                        &submitter,
                        &mut sq,
                        conn_idx,
                        conn,
                        &mut stats,
                        &tls_config,
                        connect_timeout,
                        timeout,
                        target,
                        &mut started,
                        budget,
                        control.issuing_ended() || (P::ENABLED && !pace.ready()),
                        &mut transmit_buf,
                        gso,
                        now,
                        &mut retired,
                        &recv_msg,
                        &mut pace,
                        narrate,
                    )?;
                }
            }
            // Both input and sending can move recovery deadlines. Closing may
            // replace the connection even if no later CQE wakes the worker.
            schedule.update(conn_idx, conn);
        }

        // A QUIC timer can fail the last stream without another I/O event.
        if control.draining() && started == stats.completed + stats.errors {
            break;
        }

        // Pacing has its own compile-time wait path. Unlimited retains the
        // submission/wait or busy-poll behavior without a pacing timer. QUIC
        // deadlines are still serviced above on every iteration.
        if P::ENABLED {
            wait_timer.as_mut().unwrap().arm(
                &submitter,
                &mut sq,
                uring::wait::earlier(schedule.next(), pace.deadline()),
            )?;
            sq.sync();
            uring::wait::submit(&submitter, batch)?;
        } else if busy_poll {
            uring::submit_nonblocking(&submitter, &mut sq)?;
        } else {
            sq.sync();
            let bound = control.wait_timeout();
            let wait = schedule.next().map_or(bound, |deadline| {
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(bound)
            });
            uring::submit_and_wait_timeout(&submitter, wait, batch)?;
        }

        cq.sync();
        if control.issuing_ended() || (P::ENABLED && pace.expired()) {
            stop_issuing(&mut control, &mut conns, &mut stats);
        }
        if control.stopped && !control.drain {
            break;
        }

        let now = Instant::now();
        for cqe in &mut cq {
            let (ud, res, flags) = (cqe.user_data(), cqe.result(), cqe.flags());
            if ud == TIMEOUT_USER_DATA {
                stop_issuing(&mut control, &mut conns, &mut stats);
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
            if generation != conns[conn_idx].generation {
                if let Some(bid) = io_uring::cqueue::buffer_select(flags) {
                    buf_ring.recycle(bid);
                }
                // The kernel is done with what the send pointed at
                if op == OP_SEND {
                    complete_retired_send(ud, res, &mut retired, &mut stats);
                }
                continue;
            }

            let mut conn_broken = false;
            match op {
                OP_SEND => {
                    let conn = &mut conns[conn_idx];
                    conn.sending = false;
                    if res == -libc::EMSGSIZE {
                        // An MTU probe the kernel will not carry. Dropping it
                        // is exactly what the probe timing out expects, so
                        // discard the datagram and keep the connection
                        recycle(conn);
                        push_front_send(&submitter, &mut sq, conn_idx, conn)?;
                    } else if res < 0 {
                        if narrate {
                            eprintln!("[send] {}", std::io::Error::from_raw_os_error(-res));
                        }
                        conn_broken = true;
                    } else {
                        stats.bytes_sent += res as u64;
                        recycle(conn);
                        push_front_send(&submitter, &mut sq, conn_idx, conn)?;
                    }
                    // The CONNECTION_CLOSE has left, so the socket can go
                    if conn.closing.is_some() && !conn.sending {
                        conn_broken = true;
                    }
                }
                OP_RECV => {
                    changed.set(conn_idx, true);
                    let conn = &mut conns[conn_idx];
                    let was_pending = conn.pending;
                    conn_broken = recv::complete(
                        conn,
                        &mut stats,
                        now,
                        res,
                        flags,
                        &mut buf_ring,
                        &recv_msg,
                        narrate,
                    );
                    // One mark per receive batch, regardless of datagram count.
                    if conn.pending && !was_pending {
                        pending.set(conn_idx, true);
                    }
                    if !conn_broken {
                        conn.arm_recv(&submitter, &mut sq, conn_idx, &recv_msg)?;
                    }
                }
                _ => unreachable!(),
            }

            if conn_broken {
                changed.set(conn_idx, true);
                let conn = &mut conns[conn_idx];
                begin_close_paced(
                    &submitter,
                    &mut sq,
                    conn_idx,
                    conn,
                    &mut stats,
                    &tls_config,
                    connect_timeout,
                    timeout,
                    target,
                    &mut started,
                    budget,
                    control.issuing_ended(),
                    &mut transmit_buf,
                    gso,
                    now,
                    &mut retired,
                    &recv_msg,
                    &mut pace,
                    narrate,
                )?;
            }
        }

        // Turn the state machines once for the whole batch of datagrams
        let now = Instant::now();
        let mut cursor = 0;
        while let Some(conn_idx) = pending.next(cursor) {
            cursor = conn_idx + 1;
            pending.set(conn_idx, false);
            let conn = &mut conns[conn_idx];
            if !conn.pending || conn.closing.is_some() {
                conn.pending = false;
                continue;
            }
            conn.pending = false;
            let alive = drive_paced(
                conn,
                &mut stats,
                request,
                parallel,
                &mut started,
                &control,
                &mut pace,
                conn_idx,
                narrate,
            );
            pump_transmits(
                &submitter,
                &mut sq,
                conn_idx,
                conn,
                now,
                &mut transmit_buf,
                gso,
                narrate,
            )?;
            if !alive {
                begin_close_paced(
                    &submitter,
                    &mut sq,
                    conn_idx,
                    conn,
                    &mut stats,
                    &tls_config,
                    connect_timeout,
                    timeout,
                    target,
                    &mut started,
                    budget,
                    control.issuing_ended(),
                    &mut transmit_buf,
                    gso,
                    now,
                    &mut retired,
                    &recv_msg,
                    &mut pace,
                    narrate,
                )?;
            }
        }

        // Refresh each touched connection once after all of its datagrams
        // and application events have been processed. Stale-generation CQEs
        // never mark a replacement connection as changed.
        let mut cursor = 0;
        while let Some(index) = changed.next(cursor) {
            cursor = index + 1;
            changed.set(index, false);
            schedule.update(index, &conns[index]);
        }

        let now = Instant::now();
        // A response that never comes would otherwise hold the run open for
        // ever: a wedged server is a result to report, not a reason to wait.
        // Looked at after the batch has been read, so that a response that
        // arrived in it is not counted as one that never came. The server
        // is told: it used to be left to find out from its idle timer,
        // which for nginx meant "quic client timed out" in its log five
        // seconds after every request shb gave up on.
        while let Some(conn_idx) = schedule
            .requests
            .as_mut()
            .and_then(|requests| requests.pop_due(now))
        {
            let conn = &mut conns[conn_idx];
            pace.trace_clear(conn_idx, crate::trace::Outcome::Timeout);
            if let Some(quic) = conn.quic.as_mut() {
                // What the code means (RFC 9114 Section 8.1): the
                // connection goes because shb has cancelled what it was
                // waiting for on it, which a server's log can tell from
                // a client that was simply done
                quic.close(proto::H3_REQUEST_CANCELLED, b"");
            }
            pump_transmits(
                &submitter,
                &mut sq,
                conn_idx,
                conn,
                now,
                &mut transmit_buf,
                gso,
                narrate,
            )?;
            begin_close_paced(
                &submitter,
                &mut sq,
                conn_idx,
                conn,
                &mut stats,
                &tls_config,
                connect_timeout,
                timeout,
                target,
                &mut started,
                budget,
                control.issuing_ended(),
                &mut transmit_buf,
                gso,
                now,
                &mut retired,
                &recv_msg,
                &mut pace,
                narrate,
            )?;
            schedule.update(conn_idx, conn);
        }
    }

    stats.finish_requests(
        started,
        conns
            .iter()
            .map(|conn| conn.streams.len() as u64 + conn.give_backs.unjudged)
            .sum(),
    )?;
    pace.finish(&mut stats);
    finish_io(
        &submitter,
        &mut sq,
        &mut cq,
        &mut conns,
        &mut retired,
        &mut buf_ring,
        &mut stats,
    )?;

    // Best-effort CONNECTION_CLOSE so servers see a clean shutdown
    let now = Instant::now();
    for (conn_idx, conn) in conns.iter_mut().enumerate() {
        if let Some(quic) = conn.quic.as_mut() {
            quic.close(proto::H3_NO_ERROR, b"");
            transmit_buf.clear();
            if let Ok(n) = quic.poll_transmit(now, &mut transmit_buf, None)
                && n > 0
            {
                unsafe {
                    libc::send(
                        conn.fd,
                        transmit_buf.as_ptr() as *const libc::c_void,
                        n,
                        libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                    );
                }
            }
        }
        conn.close(conn_idx, &mut retired);
    }

    Ok(stats)
}

/// Give up on a connection
///
/// Its requests are accounted for now. The socket is not closed yet: the
/// send in flight - the CONNECTION_CLOSE, on the paths that send one - has
/// to complete on this socket first, and until it does its buffer is in
/// use. The close and the reconnect happen when its completion arrives, or
/// at the deadline set here.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn begin_close(
    submitter: &io_uring::Submitter<'_>,
    sq: &mut io_uring::squeue::SubmissionQueue<'_>,
    conn_idx: usize,
    conn: &mut Conn,
    stats: &mut Stats,
    tls_config: &Arc<rustls::ClientConfig>,
    connect_timeout: Duration,
    timeout: Option<Duration>,
    target: &Target,
    started: &mut u64,
    budget: Budget,
    stop: bool,
    transmit_buf: &mut Vec<u8>,
    gso: bool,
    now: Instant,
    retired: &mut Vec<Retired>,
    recv_msg: &libc::msghdr,
    narrate: bool,
) -> Result<()> {
    begin_close_paced(
        submitter,
        sq,
        conn_idx,
        conn,
        stats,
        tls_config,
        connect_timeout,
        timeout,
        target,
        started,
        budget,
        stop,
        transmit_buf,
        gso,
        now,
        retired,
        recv_msg,
        &mut Unlimited,
        narrate,
    )
}

#[allow(clippy::too_many_arguments)]
fn begin_close_paced<P: Pacer, B: RunBudget>(
    submitter: &io_uring::Submitter<'_>,
    sq: &mut io_uring::squeue::SubmissionQueue<'_>,
    conn_idx: usize,
    conn: &mut Conn,
    stats: &mut Stats,
    tls_config: &Arc<rustls::ClientConfig>,
    connect_timeout: Duration,
    timeout: Option<Duration>,
    target: &Target,
    started: &mut u64,
    budget: B,
    stop: bool,
    transmit_buf: &mut Vec<u8>,
    gso: bool,
    now: Instant,
    retired: &mut Vec<Retired>,
    recv_msg: &libc::msghdr,
    pace: &mut P,
    narrate: bool,
) -> Result<()> {
    if conn.closing.is_none() {
        if conn.h3_ready {
            conn.fail_inflight(stats, narrate);
            pace.clear(conn_idx);
        } else if (!stop || budget.deadline().is_none())
            && budget.may_start(*started)
            && pace.ready()
        {
            pace.claim(conn_idx, u64::MAX);
            pace.discard(conn_idx, u64::MAX);
            // Never got as far as a working HTTP/3 connection: count it like
            // the TCP workers count a failed connect, consuming one unit of
            // budget. Handshakes do not reserve a request, so other
            // connections may already have assigned the entire budget.
            stats.errors += 1;
            stats.connect_errors += 1;
            *started += 1;
        }
        conn.closing = Some(now + CLOSE_GRACE);
    }
    if conn.sending {
        return Ok(());
    }
    finish_close(
        submitter,
        sq,
        conn_idx,
        conn,
        tls_config,
        connect_timeout,
        timeout,
        target,
        started,
        budget,
        stop || (P::ENABLED && !pace.ready()),
        transmit_buf,
        gso,
        retired,
        recv_msg,
        narrate,
    )
}

/// Close the socket of a connection that is over, and open the next one if
/// the request budget allows
#[allow(clippy::too_many_arguments)]
fn finish_close<B: RunBudget>(
    submitter: &io_uring::Submitter<'_>,
    sq: &mut io_uring::squeue::SubmissionQueue<'_>,
    conn_idx: usize,
    conn: &mut Conn,
    tls_config: &Arc<rustls::ClientConfig>,
    connect_timeout: Duration,
    timeout: Option<Duration>,
    target: &Target,
    started: &mut u64,
    budget: B,
    stop: bool,
    transmit_buf: &mut Vec<u8>,
    gso: bool,
    retired: &mut Vec<Retired>,
    recv_msg: &libc::msghdr,
    narrate: bool,
) -> Result<()> {
    // Fixed-file SQEs resolve their socket at submission, not when queued.
    // Bind every pending receive/send to the old slot before replacing it,
    // including a receive rearmed earlier in this completion batch.
    sq.sync();
    while !sq.is_empty() {
        match submitter.submit() {
            Ok(0) => bail!("io_uring made no progress before socket retirement"),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e).context("submit before socket retirement failed"),
        }
        sq.sync();
    }
    if conn.recv_armed {
        // Replacing the slot does not cancel a submitted multishot receive:
        // it would keep the old socket alive until the entire worker exits.
        // Synchronous cancellation (6.0, like RecvMsgMulti) bounds retention
        // without a queue of retired sockets or a second completion identity.
        let cancel = io_uring::types::CancelBuilder::user_data(uring::user_data(
            conn_idx,
            conn.generation,
            OP_RECV,
        ));
        match submitter.register_sync_cancel(Some(CLOSE_GRACE.into()), cancel) {
            Ok(()) => {}
            // A terminal CQE may already be queued but not yet reaped.
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
            Err(e) => return Err(e).context("cancel retired UDP receive failed"),
        }
    }
    conn.close(conn_idx, retired);
    if stop || !budget.may_start(*started) {
        submitter
            .register_files_update(conn_idx as u32, &[-1])
            .context("unregister retired UDP socket failed")?;
        return Ok(());
    }
    conn.fd = uring::make_udp_socket(&target.addr)?;
    submitter
        .register_files_update(conn_idx as u32, &[conn.fd])
        .context("register_files_update failed")?;
    let now = Instant::now();
    conn.quic = Some(
        Connection::connect(
            tls_config.clone(),
            &target.host,
            local_params(connect_timeout, timeout),
        )?
        .with_request(target.h3_request.get().cloned()),
    );
    conn.arm_recv(submitter, sq, conn_idx, recv_msg)?;
    pump_transmits(
        submitter,
        sq,
        conn_idx,
        conn,
        now,
        transmit_buf,
        gso,
        narrate,
    )?;
    Ok(())
}

#[cfg(test)]
mod critical_tests;

#[cfg(test)]
mod finalization_tests;

#[cfg(test)]
mod budget_tests;

#[cfg(test)]
mod init_tests;

#[cfg(test)]
mod timeout_tests;

#[cfg(test)]
mod unsent_tests;

#[cfg(test)]
mod gso_tests;

#[cfg(test)]
mod send_accounting_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gro_worker_preserves_every_request_status_and_latency_sample() {
        let addr = test_server::h3_server_addr();
        let target =
            crate::target::parse_target(&format!("https://{addr}/"), "GET", &[], None, false)
                .unwrap();
        let stats = run_worker(
            &target,
            2,
            Budget::Requests(257),
            crate::uring::BatchConfig::default(),
            false,
            Duration::from_secs(5),
            Some(Duration::from_secs(2)),
            64,
            false,
        )
        .unwrap();
        assert_eq!(
            (stats.completed, stats.errors, stats.connect_errors),
            (257, 0, 0)
        );
        assert_eq!(stats.status_counts[200], 257);
        assert_eq!(stats.status_counts.iter().sum::<u64>(), 257);
        assert_eq!(stats.latencies_ns.len(), 257);
        assert!(stats.latencies_ns.iter().all(|&n| n > 0));
        assert!(stats.bytes_received > 0 && stats.bytes_sent > 0);
    }

    #[test]
    fn gro_worker_reconnects_after_timeouts_without_success_samples_for_errors() {
        let addr = test_server::h3_server_addr();
        let target =
            crate::target::parse_target(&format!("https://{addr}/slow"), "GET", &[], None, false)
                .unwrap();
        let stats = run_worker(
            &target,
            1,
            Budget::Requests(12),
            crate::uring::BatchConfig::default(),
            false,
            Duration::from_secs(5),
            Some(Duration::from_millis(20)),
            2,
            false,
        )
        .unwrap();
        assert_eq!(
            (stats.completed, stats.errors, stats.connect_errors),
            (0, 12, 0)
        );
        assert_eq!(stats.status_counts.iter().sum::<u64>(), 0);
        assert!(stats.latencies_ns.is_empty());
    }

    /// nginx past keepalive_requests: it answers some of a connection's
    /// requests and turns the rest away, so the rest go out again
    #[test]
    fn a_connection_that_answered_something_sends_its_give_backs_again() {
        let mut stats = Stats::default();
        let mut started = 100;
        let mut g = GiveBacks {
            completed: 10,
            ..Default::default()
        };
        for _ in 0..90 {
            g.give_back(100, &mut stats, &mut started);
        }
        assert_eq!((started, stats.errors), (10, 0));
    }

    /// A server that turns everything away: once nothing is left in flight
    /// on a connection that answered nothing, what it turned away is an
    /// error, which is what ends a counted run
    #[test]
    fn a_connection_that_answered_nothing_counts_its_give_backs_as_errors() {
        let mut stats = Stats::default();
        let mut started = 8;
        let mut g = GiveBacks::default();
        for _ in 0..8 {
            g.give_back(8, &mut stats, &mut started);
        }
        assert_eq!((started, stats.errors), (8, 0), "not decided yet");
        stats.finish_requests(started, g.unjudged).unwrap();
        assert_eq!((stats.budget_used, stats.unresolved), (8, 8));
        g.judge(false, 8, &mut stats, &mut started);
        assert_eq!(stats.errors, 0, "something is still in flight");
        g.judge(true, 8, &mut stats, &mut started);
        assert_eq!((started, stats.errors), (8, 8));
        stats.finish_requests(started, g.unjudged).unwrap();
        assert_eq!((stats.budget_used, stats.unresolved), (8, 0));
    }

    /// A GOAWAY can arrive a datagram ahead of the responses it lets
    /// through, so the verdict waits for them
    #[test]
    fn a_give_back_waits_for_the_first_answer() {
        let mut stats = Stats::default();
        let mut started = 100;
        let mut g = GiveBacks::default();
        for _ in 0..90 {
            g.give_back(100, &mut stats, &mut started);
        }
        g.judge(false, 100, &mut stats, &mut started);
        assert_eq!((started, stats.errors, g.unjudged), (100, 0, 90));
        stats.finish_requests(started, 10 + g.unjudged).unwrap();
        assert_eq!((stats.budget_used, stats.unresolved), (100, 100));
        g.completed = 10;
        stats.completed = 10;
        g.judge(false, 100, &mut stats, &mut started);
        assert_eq!((started, stats.errors, g.unjudged), (10, 0, 0));
        stats.finish_requests(started, g.unjudged).unwrap();
        assert_eq!((stats.budget_used, stats.unresolved), (10, 0));
    }

    /// A server that keeps a connection open only to turn away many times
    /// more than it answers is asked no further
    #[test]
    fn give_backs_on_one_connection_are_bounded_by_what_it_answered() {
        let mut stats = Stats::default();
        let mut started = 1000;
        let mut g = GiveBacks {
            completed: 1,
            ..Default::default()
        };
        for _ in 0..40 {
            g.give_back(8, &mut stats, &mut started);
        }
        assert_eq!((started, stats.errors), (992, 32));
    }
}

#[cfg(test)]
mod lifetime_tests;
