pub mod wait;

use std::net::SocketAddr;
use std::os::fd::{AsRawFd, IntoRawFd, RawFd};
use std::time::Duration;

use anyhow::{Context, Result};
use io_uring::{IoUring, Submitter, opcode, squeue, types};

use crate::buf_ring::BufRing;

/// Buffer group ID of the provided buffer ring (one per worker)
pub const BUF_GROUP: u16 = 0;
pub const TIMEOUT_USER_DATA: u64 = u64::MAX;

// user_data layout: low 2 bits are the operation kind, the next CONN_IDX_BITS
// bits are the connection index, and the rest is the reconnect generation
pub const OP_SEND: u64 = 0;
pub const OP_RECV: u64 = 1;
pub const OP_CONNECT: u64 = 2;
pub const OP_CONNECT_TIMEOUT: u64 = 3;
pub const CONN_IDX_BITS: u64 = 20;

/// The generation has the bits the operation kind and the connection index
/// leave over. Running past that would not overflow - the shift drops the top
/// bits quietly - and the stored generation would then stop matching what came
/// back, so every completion would read as stale and the connection would
/// stall for good. Callers keep it in range with [`GENERATION_MASK`]; the
/// assertion is what says they still do.
pub const GENERATION_BITS: u64 = 64 - 2 - CONN_IDX_BITS;

/// Keep a generation inside that budget. It is only ever compared for
/// equality, never ordered, so it may wrap: two live connections cannot hold
/// generations 2^42 apart, because a closed connection's completions are
/// drained in the same pass that closed it.
pub const GENERATION_MASK: u64 = (1 << GENERATION_BITS) - 1;

pub fn user_data(conn_idx: usize, generation: u64, op: u64) -> u64 {
    debug_assert!(
        (conn_idx as u64) < 1 << CONN_IDX_BITS,
        "connection index outgrew its {CONN_IDX_BITS} bits"
    );
    debug_assert!(
        generation < 1 << GENERATION_BITS,
        "generation outgrew its {GENERATION_BITS} bits"
    );
    (generation << (2 + CONN_IDX_BITS)) | ((conn_idx as u64) << 2) | op
}

/// Decode a user_data value into (op, conn_idx, generation)
pub fn decode_user_data(ud: u64) -> (u64, usize, u64) {
    let op = ud & 0b11;
    let conn_idx = ((ud >> 2) & ((1 << CONN_IDX_BITS) - 1)) as usize;
    let generation = ud >> (2 + CONN_IDX_BITS);
    (op, conn_idx, generation)
}

/// Create an unconnected TCP socket with TCP_NODELAY set
fn make_socket(addr: &SocketAddr) -> Result<socket2::Socket> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(*addr),
        socket2::Type::STREAM,
        None,
    )
    .context("socket() failed")?;
    socket
        .set_tcp_nodelay(true)
        .context("setsockopt(TCP_NODELAY) failed")?;
    Ok(socket)
}

/// Existing unpaced wait bound, retained to avoid changing its kernel wait path.
/// Paced workers use deadline CQEs and shutdown notifications instead.
pub const WAIT_TIMEOUT: Duration = Duration::from_millis(100);

/// Largest batch of completions a single wait will hold out for
///
/// Measured on loopback: 8 captures nearly all of the syscall saving, while 16
/// and 32 start giving it back.
const MAX_BATCH: usize = 8;

/// The ceiling for HTTP/2, where waiting pays off for longer. See
/// [`BatchConfig::for_streams`].
const MAX_BATCH_MULTIPLEXED: usize = 32;

/// How long the kernel may linger collecting a batch before returning with
/// whatever has arrived
///
/// This is a throughput governor as much as a batching trick. The wait is a
/// floor, not a deadline: one pass of the loop takes at least this long, so a
/// run's throughput is what it has in flight divided by it, plus whatever the
/// server takes. Against a server that is itself the bottleneck that is free -
/// the wait fits inside the server's own latency and saves the wakeups it
/// batched away. Against one that answers instantly it is the whole limit:
/// measured against a server costing 0.05us a request, 500us held a run to
/// 1.7M requests a second where 10us reached 10M, for 6% more CPU a request.
/// Which of those a run is in is not something a worker can tell, so
/// [`BatchConfig::linger`] is configurable; the default suits a real server.
///
/// It only bites where the batch cannot be filled at once, so what decides
/// whether it is felt is the batch selected by [`BatchConfig::for_streams`]
/// or [`BatchConfig::for_connections`], rather than the protocol. Measured against the same fast server at 32 connections
/// over 16 workers: at a batch of 2 the range from 500us to 10us moves
/// throughput 14%, at 16 it moves it 5.8x, at 32 it moves it 2.4x. HTTP/1.1
/// and HTTP/3 never hold out for more than eight, and eight arrive together.
pub const DEFAULT_BATCH_LINGER: u32 = 500;

/// Immutable CLI batching settings, copied into each worker.
#[derive(Clone, Copy, Debug)]
pub struct BatchConfig {
    /// Zero selects the protocol's automatic completion count.
    pub size: usize,
    /// Maximum time spent collecting a batch, in microseconds.
    pub linger: u32,
}

impl Default for BatchConfig {
    fn default() -> Self {
        Self {
            size: 0,
            linger: DEFAULT_BATCH_LINGER,
        }
    }
}

/// A worker's resolved wait settings. A batch is always at least one CQE;
/// larger batches are only selected when this ring supports min_wait_usec.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Batch {
    completions: usize,
    linger: u32,
}

impl Batch {
    /// Control/cleanup waits need one completion and no batching delay.
    pub const SINGLE: Self = Self {
        completions: 1,
        linger: 0,
    };
}

/// Share of a worker's connections one wait may hold out for
///
/// A completion is what lets its connection issue the next request, so waiting
/// on a batch stalls that fraction of the worker's pipeline. Waiting for a
/// quarter of the connections amortises the syscall without the batch ever
/// needing a full round trip to fill. Re-measured against a server costing
/// 0.05us a request: a quarter is 60% ahead of waiting for all of them at 3
/// connections a worker and 10% ahead at 6, and within noise from 12 up, where
/// the cap of 8 applies either way. It was 7-14% against nginx, so the rule
/// holds either side of the trade below - this is what a run gets when it says
/// nothing, and [`BatchConfig::size`] is how it says otherwise.
const BATCH_SHARE: usize = 4;

impl BatchConfig {
    /// How many CQEs one io_uring_enter should wait for
    ///
    /// Without `min_wait_usec` support, an unfilled batch waits for the unpaced
    /// polling bound or a paced deadline. Fall back to the first completion.
    pub fn for_connections(self, connections: usize, min_timeout: bool) -> Batch {
        self.resolve((connections / BATCH_SHARE).clamp(1, MAX_BATCH), min_timeout)
    }

    /// How many completions one wait should collect for HTTP/2
    ///
    /// HTTP/2 puts every stream on one socket, so several requests share a segment
    /// only if their completions are handled in one pass and the connection is
    /// flushed once afterwards. The more streams a connection carries, the more
    /// completions land together and the more there is to join up: at 32 streams
    /// and a server that is itself the bottleneck this cuts kernel time per
    /// request from 9.5 to 2.8 microseconds and adds nothing to the median
    /// latency.
    ///
    /// The sign flips where the server is not the bottleneck, for the same reason
    /// the wait above does. A `min_complete` of 1 does not mean one completion an
    /// `io_uring_enter`; it means not waiting for a second, and the kernel still
    /// returns everything ready. Where completions are plentiful there is nothing
    /// left to batch and the holding out is all cost: against a server costing
    /// 0.05us a request, at 32 streams, a batch of 16 spends 0.588us of kernel
    /// time a request against 1's 0.353 and reaches 8.6M requests a second against
    /// 15.3M - measured with the wait held short, so that only the batching is.
    ///
    /// The other protocols use [`BatchConfig::for_connections`]. HTTP/1.1 has
    /// one request per connection and so nothing to join; HTTP/3 joins datagrams inside
    /// its own transmit pass, where waiting for more completions only delays them.
    /// Re-measured against a server costing 0.05us a request rather than the nginx
    /// the first measurement used, that is worse than it looked: at 32 workers and
    /// one connection each, holding out for 16 completions instead of 1 leaves
    /// 1.66M requests a second against 6.31M. Where a worker has connections to
    /// spare - 32 of them each - the number stops mattering, which is why the
    /// quarter-of-the-connections rule is safe: it only reaches for more where
    /// there is more to reach for.
    pub fn for_streams(self, parallel: usize, min_timeout: bool) -> Batch {
        self.resolve((parallel / 2).clamp(1, MAX_BATCH_MULTIPLEXED), min_timeout)
    }

    fn resolve(self, automatic: usize, min_timeout: bool) -> Batch {
        if !min_timeout {
            return Batch::SINGLE;
        }
        let completions = if self.size == 0 { automatic } else { self.size };
        if completions == 1 {
            Batch::SINGLE
        } else {
            Batch {
                completions,
                linger: self.linger,
            }
        }
    }
}

/// Submit queued operations and run deferred completions without sleeping.
/// `submit()` alone is insufficient with DEFER_TASKRUN: GETEVENTS must be
/// set even when no completions are required before returning.
pub fn submit_nonblocking(
    submitter: &Submitter<'_>,
    sq: &mut squeue::SubmissionQueue<'_>,
) -> Result<()> {
    sq.sync();
    // SAFETY: the synced queue's length is the number of pending SQEs; its
    // storage and operation buffers remain owned by this worker. No signal
    // mask or extended argument is supplied. GETEVENTS with min_complete=0
    // processes task work but does not enter the completion wait loop.
    match unsafe {
        submitter.enter::<libc::sigset_t>(
            sq.len() as u32,
            0,
            io_uring::EnterFlags::GETEVENTS.bits(),
            None,
        )
    } {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => Ok(()),
        Err(e) => Err(e).context("nonblocking io_uring_enter failed"),
    }
}

/// Submit pending SQEs and wait for the resolved batch, bounded by
/// `max_wait`
///
/// A timeout (ETIME) and a signal interruption (EINTR) both return Ok with no
/// completions; the caller's loop then re-checks its stop conditions.
pub fn submit_and_wait_timeout(
    submitter: &Submitter<'_>,
    max_wait: std::time::Duration,
    batch: Batch,
) -> Result<()> {
    let ts = types::Timespec::from(max_wait);
    let mut args = types::SubmitArgs::new().timespec(&ts);
    let want = batch.completions;
    if want > 1 {
        // Hold out for `want` completions, but give up the batching after
        // the configured linger time and return with whatever arrived (still
        // at least one, bounded by max_wait). BatchConfig only selects > 1
        // when the kernel supports this.
        args = args.min_wait_usec(batch.linger);
    }
    match submitter.submit_with_args(want, &args) {
        Ok(_) => Ok(()),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ETIME) | Some(libc::EINTR)) => Ok(()),
        Err(e) => Err(e).context("submit_and_wait failed"),
    }
}

/// Create a UDP socket connected to `addr` (for QUIC)
///
/// UDP connect just sets the default peer, so doing it synchronously here is
/// fine; no io_uring Connect round-trip is needed.
pub fn make_udp_socket(addr: &SocketAddr) -> Result<RawFd> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(*addr),
        socket2::Type::DGRAM,
        None,
    )
    .context("socket() failed")?;
    // Large socket buffers absorb bursts (silently clamped to
    // net.core.{r,w}mem_max); best effort
    let _ = socket.set_recv_buffer_size(4 * 1024 * 1024);
    let _ = socket.set_send_buffer_size(4 * 1024 * 1024);
    // Optional: the H3 recvmsg path also understands ordinary UDP delivery
    // when the kernel or socket does not support receive coalescing.
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            std::os::fd::AsRawFd::as_raw_fd(&socket),
            libc::IPPROTO_UDP,
            libc::UDP_GRO,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of_val(&one) as libc::socklen_t,
        );
    }
    socket
        .connect(&socket2::SockAddr::from(*addr))
        .context("UDP connect failed")?;
    Ok(socket.into_raw_fd())
}

/// Create the io_uring for a worker
///
/// SINGLE_ISSUER: promise the kernel that only this thread touches the ring
/// COOP_TASKRUN / DEFER_TASKRUN: run socket-completion task work in batches
/// at io_uring_enter instead of interrupting at arbitrary times (kernel 6.1+)
/// NO_SQARRAY: drop the SQ indirection array (kernel 6.6+)
/// CQSIZE: a multishot recv breaks the assumption the default completion
/// queue is sized on - that one submission yields one completion - because a
/// single SQE arms a receive that then produces completions for as long as the
/// peer keeps sending. Overflowing is not fatal (IORING_FEAT_NODROP moves the
/// spill to a backlog rather than dropping it) but it is expensive: forced by
/// shrinking the ring, it costs 28 % of HTTP/1.1's throughput and 39 % of
/// HTTP/2's. It has never been seen at the sizes actually used - zero
/// overflows even with the queue no larger than the submission ring, since the
/// floor of 256 entries already dwarfs the connections one worker holds. The
/// headroom is not free: it costs about 1.7 % on HTTP/1.1 at 1000 connections,
/// reproducibly and in both orders of testing. Kept as insurance against
/// traffic shapes that have not been measured. Measured 2026-08.
///
/// Not SQPOLL, which cannot be combined with DEFER_TASKRUN, so the two are a
/// straight choice. There is nothing for it to save: batching already gets
/// io_uring_enter down to 0.0015 calls per request on HTTP/2 and 0.025 on
/// HTTP/3. What it costs is a kernel thread per ring - at 16 threads that is
/// 16 of them burning ten cores - and it measured slower everywhere, by 29 %
/// on HTTP/2 and 21 % on HTTP/3 at 16 threads. Giving it cores to spare only
/// narrows the gap: still 2.6 % down at 4 threads and 10 % at 1. Measured
/// 2026-08.
pub fn build_ring(entries: u32) -> Result<IoUring> {
    build_ring_inner(entries)
}

fn build_ring_inner(entries: u32) -> Result<IoUring> {
    IoUring::builder()
        .setup_single_issuer()
        .setup_coop_taskrun()
        .setup_defer_taskrun()
        .setup_no_sqarray()
        .setup_cqsize(entries * 4)
        .build(entries)
        .or_else(|_| {
            // Fallback for older kernels
            IoUring::new(entries)
        })
        .map_err(|e| {
            // A container is the usual reason: Docker's default seccomp
            // profile denies io_uring_setup, and EPERM is the only thing the
            // kernel gets to say about it. Worth naming, because the fix is
            // not something anyone guesses.
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                anyhow::anyhow!(
                    "failed to create io_uring: {e}\n\
                     In a container this is usually the seccomp profile \
                     denying io_uring_setup; run with \
                     --security-opt seccomp=unconfined"
                )
            } else {
                anyhow::Error::new(e).context("failed to create io_uring")
            }
        })
}

/// Build the ring a worker runs on
///
/// Two entries per connection covers a send and a receive in flight at once,
/// and the floor keeps a run with few connections from submitting in dribs.
pub fn build_worker_ring(connections: usize) -> Result<IoUring> {
    let entries = (connections * 2).next_power_of_two().max(256) as u32;
    build_ring(entries)
}

/// Own the thread's registered ring reference. Submitter itself does not
/// unregister it on drop, so closing IoUring alone can leave the kernel ring
/// and its operations alive after the worker has freed their buffers.
pub struct WorkerSubmitter<'ring>(Submitter<'ring>);

impl<'ring> std::ops::Deref for WorkerSubmitter<'ring> {
    type Target = Submitter<'ring>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for WorkerSubmitter<'_> {
    fn drop(&mut self) {
        // Registration is optional; EINVAL means it was never registered.
        while self
            .0
            .unregister_ring_fd()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::Interrupted)
        {}
    }
}

/// Register what a worker's ring needs, once it has been split
///
/// The ring fd, so each enter skips an fdget and fput (5.18+; behaviour is
/// identical if it fails). A fixed file slot per connection, so an SQE names
/// its fd as `types::Fixed(conn_idx)` and skips per-operation refcounting. And
/// the provided buffer ring the multishot receives fill from (5.19+, and
/// RecvMulti itself needs 6.0+).
pub fn register_worker<'ring>(
    submitter: Submitter<'ring>,
    connections: usize,
    buf_ring: &BufRing,
) -> Result<WorkerSubmitter<'ring>> {
    let mut submitter = WorkerSubmitter(submitter);
    let _ = submitter.0.register_ring_fd();
    submitter
        .register_files_sparse(connections as u32)
        .context("register_files_sparse failed")?;
    // SAFETY: the caller declares the buffer ring before the io_uring, so
    // reverse drop order takes the ring down first - and taking it down waits
    // for the operations that would otherwise write into freed buffers
    unsafe {
        submitter
            .register_buf_ring_with_flags(buf_ring.ring_ptr as u64, buf_ring.entries, BUF_GROUP, 0)
            .context("register_buf_ring failed")?;
    }
    Ok(submitter)
}

/// Arm the timeout that tells an unpaced duration-mode worker to stop.
///
/// The SQE points at the returned Timespec, so keep it alive until the request
/// has been submitted. Callers retain it for the worker's scope for simplicity.
pub fn arm_deadline(
    submitter: &Submitter<'_>,
    sq: &mut squeue::SubmissionQueue<'_>,
    after: Duration,
) -> Result<Box<types::Timespec>> {
    let ts = Box::new(types::Timespec::from(after));
    let entry = opcode::Timeout::new(&*ts as *const types::Timespec)
        .build()
        .user_data(TIMEOUT_USER_DATA);
    push_sqe(submitter, sq, entry)?;
    Ok(ts)
}

pub fn push_sqe(
    submitter: &Submitter<'_>,
    sq: &mut squeue::SubmissionQueue<'_>,
    entry: squeue::Entry,
) -> Result<()> {
    unsafe {
        if sq.push(&entry).is_err() {
            // Publish the tail, let the kernel consume, refresh the head, retry
            sq.sync();
            submitter.submit().context("io_uring submit failed")?;
            sq.sync();
            sq.push(&entry)
                .map_err(|_| anyhow::anyhow!("submission queue full after submit"))?;
        }
    }
    Ok(())
}

/// Start an async connect (a Connect SQE + a LinkTimeout as the connect timeout)
/// and return the created socket fd
///
/// The created fd is registered into the fixed file slot of the connection
/// index; all subsequent SQEs refer to it as `types::Fixed(conn_idx)`.
pub fn start_connect(
    submitter: &Submitter<'_>,
    sq: &mut squeue::SubmissionQueue<'_>,
    conn_idx: usize,
    generation: u64,
    addr: &SocketAddr,
    raw_addr: &socket2::SockAddr,
    timeout: &types::Timespec,
) -> Result<RawFd> {
    // Retain ownership until both registration and queueing have succeeded.
    let socket = make_socket(addr)?;
    let connect = opcode::Connect::new(
        types::Fixed(conn_idx as u32),
        raw_addr.as_ptr().cast::<libc::sockaddr>(),
        raw_addr.len(),
    )
    .build()
    .flags(squeue::Flags::IO_LINK)
    .user_data(user_data(conn_idx, generation, OP_CONNECT));
    let link_timeout = opcode::LinkTimeout::new(timeout as *const types::Timespec)
        .build()
        .user_data(user_data(conn_idx, generation, OP_CONNECT_TIMEOUT));
    // Reserve the entire linked pair before installing a fixed-file reference.
    // Submission may fail or consume fewer entries than expected; on either
    // error the socket drops without leaving a slot or a queued Connect behind.
    if sq.capacity() - sq.len() < 2 {
        sq.sync();
        submitter.submit().context("io_uring submit failed")?;
        sq.sync();
    }
    anyhow::ensure!(sq.capacity() - sq.len() >= 2, "submission queue full");
    submitter
        .register_files_update(conn_idx as u32, &[socket.as_raw_fd()])
        .context("register_files_update failed")?;
    // We hold the only mutable queue borrow, so the reserved space cannot be
    // consumed between the check and this push. Both entries enter together;
    // their sockaddr/timeout storage belongs to the caller as on success before.
    unsafe {
        sq.push_multiple(&[connect, link_timeout])
            .expect("reserved space for the connect pair");
    }
    Ok(socket.into_raw_fd())
}

/// Send a byte slice
///
/// The slice must stay valid and at a stable address until the CQE arrives.
///
/// Note: WriteFixed + a registered buffer was also tried, but the socket write
/// path is slower than the send path and fixed buffers gain nothing for ~100B
/// sends, measuring about 4% worse (2026-08). Keep using Send.
/// Submit a send from a plain slice
///
/// The socket is a registered file but the buffer is not registered, and it
/// does not need to be: a plain send copies out of user memory, so there are
/// no pages to pin and nothing for `register_buffers` to save. Registration
/// would only matter for a zero-copy send, and these are far too small for
/// one to pay - measured 40 bytes on HTTP/1.1, where every request is its own
/// send, and 663 to 766 on HTTP/2, where one send carries a couple of dozen.
/// Zero copy adds a second completion per send and starts winning in the tens
/// of kilobytes.
pub fn push_send_slice(
    submitter: &Submitter<'_>,
    sq: &mut squeue::SubmissionQueue<'_>,
    conn_idx: usize,
    generation: u64,
    data: &[u8],
) -> Result<()> {
    let entry = opcode::Send::new(
        types::Fixed(conn_idx as u32),
        data.as_ptr(),
        data.len() as u32,
    )
    .build()
    .user_data(user_data(conn_idx, generation, OP_SEND));
    push_sqe(submitter, sq, entry)
}

/// Receive once into a provided buffer. Every CQE is terminal, including
/// ENOBUFS; the caller must recycle any selected buffer and rearm as needed.
pub fn push_recv_single(
    submitter: &Submitter<'_>,
    sq: &mut squeue::SubmissionQueue<'_>,
    conn_idx: usize,
    generation: u64,
) -> Result<()> {
    let entry = opcode::Recv::new(
        types::Fixed(conn_idx as u32),
        std::ptr::null_mut(),
        crate::buf_ring::RECV_BUF_SIZE as u32,
    )
    .buf_group(BUF_GROUP)
    .build()
    .flags(squeue::Flags::BUFFER_SELECT)
    .user_data(user_data(conn_idx, generation, OP_RECV));
    push_sqe(submitter, sq, entry)
}

/// Arm a multishot recv
///
/// A single submission keeps delivering a CQE per receive while the MORE flag
/// stays set, so no per-response Recv SQE is needed. The kernel picks receive
/// buffers from the provided buffer ring and reports the buffer ID in the CQE
/// flags. The caller is responsible for tracking the armed state.
pub fn push_recv_multi(
    submitter: &Submitter<'_>,
    sq: &mut squeue::SubmissionQueue<'_>,
    conn_idx: usize,
    generation: u64,
) -> Result<()> {
    let entry = opcode::RecvMulti::new(types::Fixed(conn_idx as u32), BUF_GROUP)
        .build()
        .user_data(user_data(conn_idx, generation, OP_RECV));
    push_sqe(submitter, sq, entry)
}

/// Arm a UDP multishot receive including ancillary data. The immutable
/// template must stay at a stable address until the SQE is submitted; the H3
/// worker keeps it until its ring is destroyed, including across reconnects.
pub fn push_recvmsg_multi(
    submitter: &Submitter<'_>,
    sq: &mut squeue::SubmissionQueue<'_>,
    conn_idx: usize,
    generation: u64,
    msg: &libc::msghdr,
) -> Result<()> {
    let entry = opcode::RecvMsgMulti::new(types::Fixed(conn_idx as u32), msg, BUF_GROUP)
        .build()
        .user_data(user_data(conn_idx, generation, OP_RECV));
    push_sqe(submitter, sq, entry)
}

#[cfg(test)]
mod connect_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_batches_preserve_protocol_limits() {
        let config = BatchConfig::default();
        for (connections, completions) in [(0, 1), (1, 1), (4, 1), (8, 2), (32, 8), (1000, 8)] {
            let batch = config.for_connections(connections, true);
            assert_eq!(batch.completions, completions);
            assert_eq!(
                batch.linger,
                if completions == 1 {
                    0
                } else {
                    DEFAULT_BATCH_LINGER
                }
            );
        }
        for (streams, completions) in [(0, 1), (1, 1), (2, 1), (4, 2), (64, 32), (1000, 32)] {
            assert_eq!(config.for_streams(streams, true).completions, completions);
        }
    }

    #[test]
    fn unsupported_rings_use_single_completion_even_with_an_override() {
        for size in [0, 1, 8, 4096] {
            let config = BatchConfig { size, linger: 123 };
            assert_eq!(config.for_connections(1000, false), Batch::SINGLE);
            assert_eq!(config.for_streams(1000, false), Batch::SINGLE);
        }
    }

    #[test]
    fn workers_resolve_independent_batch_settings_and_capabilities() {
        let fast = BatchConfig {
            size: 2,
            linger: 10,
        };
        let large = BatchConfig {
            size: 4096,
            linger: 900,
        };
        let resolved = fast.for_connections(1000, true);
        assert_eq!(
            resolved,
            Batch {
                completions: 2,
                linger: 10
            }
        );
        assert_eq!(
            large.for_streams(1, true),
            Batch {
                completions: 4096,
                linger: 900
            }
        );
        assert_eq!(fast.for_streams(1000, false), Batch::SINGLE);
        assert_eq!(fast.for_connections(1000, true), resolved);
        assert_eq!(
            BatchConfig {
                size: 1,
                linger: 900
            }
            .for_connections(1000, true),
            Batch::SINGLE
        );
    }

    #[test]
    fn worker_ring_registration_drops_on_error_before_its_buffers() {
        use std::io::Read;
        use std::net::{TcpListener, TcpStream};
        use std::os::fd::AsRawFd;

        // Keep the thread alive after every return. Thread exit would release
        // a leaked registered ring and hide the missing teardown.
        for _ in 0..32 {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let buffers = BufRing::new(8).unwrap();
            let result: Result<()> = (|| {
                let mut ring = build_worker_ring(1)?;
                let (submitter, mut sq, _) = ring.split();
                let mut submitter = register_worker(submitter, 1, &buffers)?;
                // Registration must remain available through all iterations.
                // A missing guard fills the thread's small registered-ring table.
                assert_eq!(
                    submitter.0.register_ring_fd().unwrap_err().raw_os_error(),
                    Some(libc::EEXIST),
                );
                submitter.register_files_update(0, &[client.as_raw_fd()])?;
                push_recv_multi(&submitter, &mut sq, 0, 0)?;
                sq.sync();
                submitter.submit()?;
                drop(client);
                anyhow::bail!("injected worker error")
            })();
            assert_eq!(result.unwrap_err().to_string(), "injected worker error");
            let mut byte = [0];
            loop {
                match peer.read(&mut byte) {
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    result => {
                        assert_eq!(result.unwrap(), 0, "ring retained the socket");
                        break;
                    }
                }
            }
        }
    }

    /// The three fields share one u64, so each has to come back out of it
    /// unchanged at the far end of its budget
    #[test]
    fn user_data_round_trips_at_the_edges() {
        let last_idx = (1 << CONN_IDX_BITS) - 1;
        let last_gen = (1 << GENERATION_BITS) - 1;
        for (idx, generation, op) in [
            (0usize, 0u64, OP_SEND),
            (1, 1, OP_RECV),
            (last_idx as usize, last_gen, OP_CONNECT),
            (last_idx as usize, 0, OP_CONNECT_TIMEOUT),
            (0, last_gen, OP_RECV),
        ] {
            let ud = user_data(idx, generation, op);
            assert_eq!(
                decode_user_data(ud),
                (op, idx, generation),
                "{idx} {generation} {op}"
            );
        }
    }

    /// What the budgets are for: one more of either would land on another
    /// connection's completions rather than being caught
    #[test]
    fn the_fields_fill_the_word_exactly() {
        assert_eq!(2 + CONN_IDX_BITS + GENERATION_BITS, 64);
    }

    /// A generation kept in range with the mask survives the round trip
    /// however many times it has wrapped, which is what lets the workers
    /// compare it for equality and never order it
    #[test]
    fn a_wrapped_generation_still_matches_itself() {
        let wrapped = (GENERATION_MASK + 1) & GENERATION_MASK;
        assert_eq!(wrapped, 0, "one past the end is the beginning");
        for generation in [0, 1, GENERATION_MASK - 1, GENERATION_MASK] {
            let ud = user_data(7, generation, OP_RECV);
            assert_eq!(decode_user_data(ud), (OP_RECV, 7, generation));
        }
    }
}
