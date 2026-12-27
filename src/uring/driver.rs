use super::*;
use crate::backend::{Completions, Io, Receive, Wait, Worker};

impl Worker for IoUring {
    type Timer = wait::Wait;
    type Driver<'a> = Submitter<'a>;
    type Guard<'a> = WorkerSubmitter<'a>;
    fn new(n: usize) -> Result<Self> {
        build_worker_ring(n)
    }
    fn batching(&self) -> bool {
        self.params().is_feature_min_timeout()
    }
    fn buffers(entries: u16, size: usize) -> Result<BufRing> {
        BufRing::with_buffer_size(entries, size)
    }
    fn split(&mut self, n: usize, buffers: &BufRing) -> Result<crate::backend::Parts<'_, Self>> {
        let (s, sq, cq) = self.split();
        Ok((register_worker(s, n, buffers)?, sq, cq))
    }
}

impl Completions for io_uring::cqueue::CompletionQueue<'_> {
    fn sync(&mut self) {
        self.sync()
    }
    fn next_event(&mut self) -> Option<(u64, i32, u32)> {
        self.next().map(|e| (e.user_data(), e.result(), e.flags()))
    }
}

// Fixed-file operations resolve their slot at submission. Flush before
// cancellation so even a rearm queued in this batch binds to the old fd.
fn flush(s: &Submitter<'_>, sq: &mut squeue::SubmissionQueue<'_>) -> Result<()> {
    sq.sync();
    while !sq.is_empty() {
        match s.submit() {
            Ok(0) => anyhow::bail!("io_uring made no progress before socket retirement"),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e).context("submit before socket retirement"),
        }
        sq.sync();
    }
    Ok(())
}
fn cancel(s: &Submitter<'_>, which: types::CancelBuilder) -> Result<()> {
    match s.register_sync_cancel(Some(Duration::from_secs(1).into()), which) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
        Err(e) => Err(e).context("cancel socket I/O"),
    }
}

impl<'a> Io for Submitter<'a> {
    type Sq = squeue::SubmissionQueue<'a>;
    type Cq = io_uring::cqueue::CompletionQueue<'a>;
    type Timeout = types::Timespec;
    type Timer = wait::Wait;
    fn subscribe(&self, sq: &mut Self::Sq, timer: &Self::Timer) -> Result<()> {
        timer.subscribe(self, sq)
    }
    fn deadline(&self, sq: &mut Self::Sq, after: Duration) -> Result<Box<Self::Timeout>> {
        arm_deadline(self, sq, after)
    }
    fn wait(
        &self,
        sq: &mut Self::Sq,
        _: &mut Self::Cq,
        _: &mut BufRing,
        mode: Wait,
        batch: Batch,
        timer: Option<&mut Self::Timer>,
    ) -> Result<()> {
        match mode {
            Wait::Poll => submit_nonblocking(self, sq),
            Wait::Timeout(d) => {
                sq.sync();
                submit_and_wait_timeout(self, d, batch)
            }
            Wait::Paced(deadline) => {
                timer.unwrap().arm(self, sq, deadline)?;
                sq.sync();
                wait::submit(self, batch)
            }
        }
    }
    fn control(&self, timer: &mut Self::Timer, tag: u64, result: i32) -> Result<()> {
        timer.completion(tag, result).map(drop)
    }
    fn connect(
        &self,
        sq: &mut Self::Sq,
        i: usize,
        g: u64,
        addr: &SocketAddr,
        raw: &socket2::SockAddr,
        t: &Self::Timeout,
    ) -> Result<RawFd> {
        start_connect(self, sq, i, g, addr, raw, t)
    }
    fn send(&self, sq: &mut Self::Sq, i: usize, g: u64, data: &[u8]) -> Result<()> {
        push_send_slice(self, sq, i, g, data)
    }
    fn send_msg(&self, sq: &mut Self::Sq, i: usize, g: u64, msg: &libc::msghdr) -> Result<()> {
        push_sqe(
            self,
            sq,
            opcode::SendMsg::new(types::Fixed(i as u32), msg)
                .build()
                .user_data(user_data(i, g, OP_SEND)),
        )
    }
    fn receive(
        &self,
        sq: &mut Self::Sq,
        i: usize,
        g: u64,
        kind: Receive,
        msg: Option<&libc::msghdr>,
    ) -> Result<()> {
        match kind {
            Receive::Once => push_recv_single(self, sq, i, g),
            Receive::Stream => push_recv_multi(self, sq, i, g),
            Receive::Datagram => push_recvmsg_multi(self, sq, i, g, msg.unwrap()),
        }
    }
    fn retire(&self, sq: &mut Self::Sq, i: usize, active: bool) -> Result<()> {
        if active {
            flush(self, sq)?;
            cancel(self, types::CancelBuilder::fd(types::Fixed(i as u32)).all())?;
        }
        self.register_files_update(i as u32, &[-1])
            .context("unregister TCP socket")?;
        Ok(())
    }
    fn udp_socket(&self, _: &mut Self::Sq, i: usize, fd: RawFd) -> Result<()> {
        self.register_files_update(i as u32, &[fd])
            .context("register UDP socket")?;
        Ok(())
    }
    fn retire_udp(&self, sq: &mut Self::Sq, i: usize, g: u64, armed: bool) -> Result<()> {
        flush(self, sq)?;
        if armed {
            cancel(
                self,
                types::CancelBuilder::user_data(user_data(i, g, OP_RECV)),
            )?;
        }
        Ok(())
    }
    fn cancel_all(&self, sq: &mut Self::Sq) -> Result<()> {
        flush(self, sq)?;
        cancel(self, types::CancelBuilder::any())
    }
}
