mod driver;
pub mod wait;

use std::net::SocketAddr;
use std::os::fd::{AsRawFd, IntoRawFd, RawFd};
use std::time::Duration;

use anyhow::{Context, Result};
use io_uring::{IoUring, Submitter, opcode, squeue, types};

pub(crate) use crate::backend::{
    Batch, OP_CONNECT, OP_CONNECT_TIMEOUT, OP_RECV, OP_SEND, SHUTDOWN, TIMEOUT_USER_DATA, TIMER,
    UPDATE, make_socket, user_data,
};
#[cfg(test)]
pub(crate) use crate::backend::{
    BatchConfig, CONN_IDX_BITS, DEFAULT_BATCH_LINGER, GENERATION_BITS, GENERATION_MASK,
    decode_user_data, make_udp_socket,
};
use crate::buf_ring::BufRing;

/// Buffer group ID of the provided buffer ring (one per worker)
pub const BUF_GROUP: u16 = 0;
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

/// Submit pending SQEs and wait for the resolved batch, bounded by `max_wait`.
/// Treat ETIME and EINTR as normal wakeups. The caller checks the completion
/// queue and stop conditions after either one.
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
                     denying io_uring_setup. Try --backend epoll or run with \
                     --security-opt seccomp=unconfined"
                )
            } else {
                anyhow::Error::new(e).context("failed to create io_uring")
            }
        })
}

/// Reserve two SQ entries per connection for a connect and its linked
/// timeout. The SQ size limits pending submissions, not operations in flight.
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

/// Queue a send on a registered socket using an ordinary userspace buffer.
///
/// Keep the slice alive, unchanged and at a stable address until completion.
/// A successful CQE can report a partial write.
///
/// In August 2026, `WriteFixed` with registered buffers was about 4% slower
/// than `Send` for roughly 100-byte writes.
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

    fn resolve(options: &str, tls: bool) -> BatchConfig {
        use clap::Parser;
        crate::Args::parse_from(
            ["shb", "http://localhost/"]
                .into_iter()
                .chain(options.split_ascii_whitespace()),
        )
        .batch_config(tls)
    }

    #[test]
    fn automatic_h2_linger_for_one_connection() {
        let default = crate::backend::DEFAULT_BATCH_LINGER;
        for tls in [false, true] {
            for (options, expected) in [
                ("--http2 -c 1 -p 7", default),
                ("--http2 -c 1 -p 8", 50),
                ("--http2 -c 1 -p 32 -t 1", 50),
                ("--http2 -c 1 -p 33", default),
                ("--http2 -c 2 -p 16", default),
                ("--http2 -c 1 -p 16 --rate 100", default),
                ("--http2 -c 1 -p 16 --request-trace trace.parquet", default),
                ("--http2 -c 1 -p 16 --batch-size 4", default),
                ("--http2 -c 1 -p 16 --batch-linger 500", 500),
                ("--http2 -c 1 -p 16 --batch-linger 25", 25),
                ("--http3 -c 1 -p 16", default),
            ] {
                assert_eq!(resolve(options, tls).linger, expected, "{options}");
            }
        }
    }

    #[test]
    fn automatic_h2c_batches_only_cap_small_single_worker_runs() {
        for (connections, expected) in [(1, 16), (3, 16), (4, 1), (7, 1), (8, 2), (9, 16)] {
            let config = resolve(&format!("--http2 -t 1 -c {connections} -p 32"), false);
            assert_eq!(
                config.for_streams(32, true).completions,
                expected,
                "-c {connections}"
            );
        }
        for (streams, expected) in [(7, 3), (8, 1), (32, 1), (33, 16), (128, 32)] {
            let config = resolve(&format!("--http2 -t 1 -c 4 -p {streams}"), false);
            assert_eq!(
                config.for_streams(streams, true).completions,
                expected,
                "-p {streams}"
            );
        }
        for (options, tls) in [
            ("--http2 -t 1 -c 4 -p 32", true),
            ("--http2 -t 1 -c 4 -p 32 --rate 100", false),
            ("--http2 -t 2 -c 4 -p 32", false),
            ("-t 1 -c 4", false),
        ] {
            assert_eq!(resolve(options, tls).size, 0, "{options}");
        }
        let config = resolve(
            "--http2 -t 1 -c 4 -p 32 --batch-size 16 --batch-linger 25",
            false,
        );
        assert_eq!(
            config.for_streams(32, true),
            Batch {
                completions: 16,
                linger: 25
            }
        );
        assert_eq!(config.for_streams(32, false), Batch::SINGLE);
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
