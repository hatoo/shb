//! Level-triggered readiness through polling (epoll, kqueue or IOCP).
//! Monitor writability only for pending connects and blocked sends.
#[cfg(target_os = "linux")]
use crate::backend::SHUTDOWN;
use crate::backend::{
    RawFd,
    socket::{into_raw, with_socket},
};
use crate::{
    backend::{self, Batch, OP_CONNECT, OP_RECV, OP_SEND, user_data},
    backend::{Completions, Io, Receive, Wait, Worker},
    buf_ring::BufRing,
    clock::Instant,
};
use anyhow::{Context, Result};
use polling::{Event as Interest, Events, PollMode, Poller};
use std::{
    collections::{BTreeSet, VecDeque},
    io,
    net::SocketAddr,
    time::Duration,
};
use std::{num::NonZeroUsize, sync::Arc};

pub struct Polling(Arc<Poller>);
type Event = (u64, i32, u32);
pub struct State {
    slots: Vec<Slot>,
    connecting: BTreeSet<(Instant, usize)>,
    deadline: Option<Instant>,
    pending: VecDeque<Event>,
    #[cfg(target_os = "linux")]
    datagrams_per_socket: usize,
    #[cfg(target_os = "linux")]
    datagram_batch: Option<Box<DatagramBatch>>,
    events: Events,
    poller: Arc<Poller>,
}
#[derive(Default)]
struct Slot {
    registered: bool,
    fd: RawFd,
    generation: u64,
    connect: Option<Instant>,
    receive: Option<Receive>,
    blocked: Option<Write>,
}

// Same lifetime as a submitted send in the worker contract. Retirement
// discards a blocked write before the connection reuses its storage.
#[derive(Clone, Copy)]
enum Write {
    Bytes(*const u8, usize),
    #[cfg(target_os = "linux")]
    Message(*const libc::msghdr),
}

#[cfg(target_os = "linux")]
fn result(n: isize) -> i32 {
    if n < 0 {
        -io::Error::last_os_error().raw_os_error().unwrap()
    } else {
        n as i32
    }
}
impl Write {
    fn attempt(self, fd: RawFd) -> i32 {
        loop {
            // The worker keeps the bytes and GSO metadata pinned until
            // OP_SEND or retirement, and only this thread accesses them.
            let n = match self {
                Self::Bytes(p, len) => {
                    let data = unsafe { std::slice::from_raw_parts(p, len) };
                    socket_result(with_socket(fd, |socket| socket.send(data)))
                }
                #[cfg(target_os = "linux")]
                Self::Message(msg) => result(unsafe {
                    libc::sendmsg(fd, msg, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL)
                }),
            };
            if n != -libc::EINTR {
                return n;
            }
        }
    }
}

fn socket_result(r: io::Result<usize>) -> i32 {
    match r {
        Ok(n) => n as i32,
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => -libc::EAGAIN,
        Err(e) if e.kind() == io::ErrorKind::Interrupted => -libc::EINTR,
        #[cfg(windows)]
        Err(e) if e.raw_os_error() == Some(10040) => -libc::EMSGSIZE, // WSAEMSGSIZE
        Err(e) => -e.raw_os_error().unwrap_or(libc::EIO),
    }
}

impl State {
    // A local send completion already makes this wait nonblocking. Probe
    // small TCP sets once, then let epoll sleep if no more work arrives.
    // Keep busy polling without local completions specific to UDP.
    fn can_probe(&self, mode: &Wait, pending: bool, buffers: usize) -> bool {
        cfg!(target_os = "linux")
            && self.slots.len() <= 8
            && self.slots.len() <= buffers
            && !matches!(mode, Wait::Paced(_))
            && (pending || matches!(mode, Wait::Poll))
            && self.slots.iter().all(|slot| {
                slot.connect.is_none()
                    && slot.blocked.is_none()
                    && match slot.receive {
                        Some(Receive::Datagram) => true,
                        // With fewer sockets a reply is often not ready yet.
                        Some(Receive::Stream) => pending && self.slots.len() >= 4,
                        _ => false,
                    }
            })
    }

    fn unregister(&mut self, i: usize) -> io::Result<()> {
        let slot = &mut self.slots[i];
        if slot.registered {
            with_socket(slot.fd, |socket| self.poller.delete(socket))?;
            slot.registered = false;
        }
        Ok(())
    }
}

impl Drop for State {
    fn drop(&mut self) {
        // On early return, state drops before the worker's connections.
        for i in 0..self.slots.len() {
            let _ = self.unregister(i);
        }
    }
}

impl Completions for VecDeque<Event> {
    fn sync(&mut self) {}
    fn next_event(&mut self) -> Option<Event> {
        self.pop_front()
    }
}
impl Worker for Polling {
    type Timer = ();
    type Driver<'a> = Self;
    type Guard<'a> = &'a Self;
    fn batching(&self) -> bool {
        false
    }
    fn new(_: usize) -> Result<Self> {
        Ok(Self(Arc::new(Poller::new()?)))
    }
    fn buffers(entries: u16, size: usize) -> Result<BufRing> {
        Ok(BufRing::local(entries, size))
    }
    fn split(&mut self, n: usize, buffers: &BufRing) -> Result<crate::backend::Parts<'_, Self>> {
        let count = n.min(buffers.entries as usize);
        Ok((
            self,
            State {
                slots: (0..n).map(|_| Slot::default()).collect(),
                connecting: BTreeSet::new(),
                deadline: None,
                pending: VecDeque::with_capacity(count),
                #[cfg(target_os = "linux")]
                datagrams_per_socket: (buffers.entries as usize / count).min(MAX_DATAGRAMS),
                #[cfg(target_os = "linux")]
                datagram_batch: None,
                events: Events::with_capacity(NonZeroUsize::new(count).unwrap()),
                poller: self.0.clone(),
            },
            VecDeque::with_capacity(count * 2),
        ))
    }
}
impl Polling {
    fn register(&self, fd: RawFd, key: usize, write: bool) -> Result<()> {
        // SAFETY: each registered socket is removed before the worker closes
        // it, including the error path via State::drop.
        with_socket(fd, |socket| unsafe {
            self.0
                .add_with_mode(socket, Interest::new(key, true, write), PollMode::Level)
        })
        .context("register socket")
    }
    fn modify(&self, fd: RawFd, key: usize, write: bool) -> Result<()> {
        with_socket(fd, |socket| {
            self.0
                .modify_with_mode(socket, Interest::new(key, true, write), PollMode::Level)
        })
        .context("modify socket interest")
    }
    fn write(&self, s: &mut State, i: usize, g: u64, w: Write) -> Result<()> {
        let slot = &mut s.slots[i];
        let n = w.attempt(slot.fd);
        if n == -libc::EAGAIN {
            self.modify(slot.fd, i, true)?;
            slot.blocked = Some(w);
        } else {
            s.pending.push_back((user_data(i, g, OP_SEND), n, 0));
        }
        Ok(())
    }
}

impl Io for Polling {
    type Sq = State;
    type Cq = VecDeque<Event>;
    type Timer = ();
    type Timeout = Duration;
    fn subscribe(&self, _: &mut State, _: &()) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            // The shared eventfd remains open for the process lifetime.
            unsafe {
                self.0.add_with_mode(
                    crate::shutdown::notification_fd()?,
                    Interest::readable(SHUTDOWN as usize),
                    PollMode::Level,
                )
            }?;
        }
        #[cfg(not(target_os = "linux"))]
        crate::shutdown::subscribe(&self.0)?;
        Ok(())
    }
    fn control(&self, _: &mut (), _: u64, _: i32) -> Result<()> {
        Ok(())
    }
    fn deadline(&self, s: &mut State, after: Duration) -> Result<Box<Duration>> {
        s.deadline = Some(Instant::now() + after);
        Ok(Box::new(after))
    }
    fn connect(
        &self,
        s: &mut State,
        i: usize,
        g: u64,
        addr: &SocketAddr,
        raw: &socket2::SockAddr,
        timeout: &Duration,
    ) -> Result<RawFd> {
        let socket = backend::make_socket(addr)?;
        socket.set_nonblocking(true)?;
        #[cfg(unix)]
        let fd = std::os::fd::AsRawFd::as_raw_fd(&socket);
        #[cfg(windows)]
        let fd = std::os::windows::io::AsRawSocket::as_raw_socket(&socket) as RawFd;
        let mut slot = Slot {
            fd,
            generation: g,
            ..Slot::default()
        };
        match socket.connect(raw) {
            Err(e)
                if e.raw_os_error() == Some(libc::EINPROGRESS)
                    || e.kind() == io::ErrorKind::WouldBlock =>
            {
                let until = Instant::now() + *timeout;
                self.register(fd, i, true)?;
                slot.registered = true;
                s.connecting.insert((until, i));
                slot.connect = Some(until);
            }
            r => {
                if r.is_ok() {
                    self.register(fd, i, false)?;
                    slot.registered = true;
                }
                s.pending.push_back((
                    user_data(i, g, OP_CONNECT),
                    r.err().map_or(0, |e| -e.raw_os_error().unwrap()),
                    0,
                ));
            }
        }
        s.slots[i] = slot;
        Ok(into_raw(socket))
    }
    fn send(&self, s: &mut State, i: usize, g: u64, data: &[u8]) -> Result<()> {
        self.write(s, i, g, Write::Bytes(data.as_ptr(), data.len()))
    }
    #[cfg(target_os = "linux")]
    fn send_msg(&self, s: &mut State, i: usize, g: u64, msg: &libc::msghdr) -> Result<()> {
        self.write(s, i, g, Write::Message(msg))
    }
    fn receive(
        &self,
        s: &mut State,
        i: usize,
        g: u64,
        kind: Receive,
        _: Option<&backend::MsgHdr>,
    ) -> Result<()> {
        let slot = &mut s.slots[i];
        slot.generation = g;
        slot.receive = Some(kind);
        Ok(())
    }
    fn retire(&self, s: &mut State, i: usize, _: bool) -> Result<()> {
        s.unregister(i)?;
        if let Some(t) = s.slots[i].connect {
            s.connecting.remove(&(t, i));
        }
        s.slots[i] = Slot::default();
        Ok(())
    }
    fn udp_socket(&self, s: &mut State, i: usize, fd: RawFd) -> Result<()> {
        if fd != -1 {
            with_socket(fd, |s| s.set_nonblocking(true))?;
            self.register(fd, i, false)?;
            s.slots[i].registered = true;
            s.slots[i].fd = fd;
        }
        Ok(())
    }
    fn retire_udp(&self, s: &mut State, i: usize, _: u64, _: bool) -> Result<()> {
        self.retire(s, i, true)
    }
    fn cancel_all(&self, s: &mut State) -> Result<()> {
        for i in 0..s.slots.len() {
            s.unregister(i)?;
            let slot = &mut s.slots[i];
            slot.receive = None;
            if slot.blocked.take().is_some() {
                s.pending
                    .push_back((user_data(i, slot.generation, OP_SEND), -libc::ECANCELED, 0));
            }
        }
        Ok(())
    }
    fn wait(
        &self,
        s: &mut State,
        cq: &mut Self::Cq,
        buffers: &mut BufRing,
        mode: Wait,
        _: Batch,
        _: Option<&mut ()>,
    ) -> Result<()> {
        // Shutdown may have left part of the last batch unread. Do not
        // overwrite its buffers. Pending sends still need to be accounted.
        if !cq.is_empty() {
            cq.append(&mut s.pending);
            return Ok(());
        }
        std::mem::swap(cq, &mut s.pending);
        let mut until = backend::earlier(s.deadline, s.connecting.first().map(|e| e.0));
        let mut timeout = match mode {
            Wait::Poll => Some(Duration::ZERO),
            Wait::Timeout(d) => Some(d),
            Wait::Paced(t) => {
                until = backend::earlier(until, t);
                None
            }
        };
        if !cq.is_empty() {
            timeout = Some(Duration::ZERO);
        } else if let Some(t) = until {
            let remaining = t.saturating_duration_since(Instant::now());
            timeout = Some(timeout.map_or(remaining, |d| d.min(remaining)));
        }
        let probe = s.can_probe(&mode, !cq.is_empty(), buffers.entries as usize);
        s.events.clear();
        if !probe {
            self.0.wait(&mut s.events, timeout)?;
        }
        let direct = if probe { s.slots.len() } else { 0 };
        let mut bid = 0;
        for event in (0..direct).map(Interest::readable).chain(s.events.iter()) {
            #[cfg(target_os = "linux")]
            if event.key == SHUTDOWN as usize {
                cq.push_back((SHUTDOWN, 0, 0));
                continue;
            }
            let i = event.key;
            let slot = &mut s.slots[i];
            let g = slot.generation;
            let fd = slot.fd;
            if let Some(t) = slot.connect.take() {
                s.connecting.remove(&(t, i));
                let error = with_socket(fd, |socket| socket.take_error())?
                    .map_or(0, |e| e.raw_os_error().unwrap_or(libc::EIO));
                if error == 0 {
                    self.modify(fd, i, false)?;
                }
                cq.push_back((user_data(i, g, OP_CONNECT), -error, 0));
                continue;
            }
            let closed = event.is_interrupt() || event.is_err() == Some(true);
            if let Some(w) = slot.blocked
                && (event.writable || closed)
            {
                let n = w.attempt(fd);
                if n != -libc::EAGAIN {
                    self.modify(fd, i, false)?;
                    slot.blocked = None;
                    cq.push_back((user_data(i, g, OP_SEND), n, 0));
                }
            }
            if let Some(kind) = &slot.receive
                && (event.readable || closed)
            {
                #[cfg(target_os = "linux")]
                if matches!(kind, Receive::Datagram) {
                    // Limit each socket to its share of this batch so a burst
                    // cannot starve other sockets or overwrite unread buffers.
                    let batch = s
                        .datagram_batch
                        .get_or_insert_with(|| Box::new(DatagramBatch::new()));
                    let n = recv_datagrams(
                        fd,
                        buffers,
                        bid,
                        s.datagrams_per_socket,
                        cq,
                        user_data(i, g, OP_RECV),
                        batch,
                    );
                    if n < 0 {
                        slot.receive = None;
                        cq.push_back((user_data(i, g, OP_RECV), n, 0));
                    } else {
                        bid += n as u16;
                    }
                    continue;
                }
                let buf = buffers.slot(bid);
                let n = socket_result(with_socket(fd, |mut socket| {
                    std::io::Read::read(&mut socket, buf)
                }));
                if n == -libc::EAGAIN || n == -libc::EINTR {
                    continue;
                }
                // Shared completion encoding: selected buffer in the upper
                // half, bit 0 for buffer presence and bit 1 for MORE.
                let mut flags = 0;
                if n > 0 {
                    flags = 1 | ((bid as u32) << 16);
                    bid += 1;
                }
                if n > 0 && !matches!(kind, Receive::Once) {
                    flags |= 2;
                } else {
                    slot.receive = None;
                }
                cq.push_back((user_data(i, g, OP_RECV), n, flags));
            }
        }
        if s.deadline.is_some() || !s.connecting.is_empty() {
            let now = Instant::now();
            if s.deadline.is_some_and(|t| t <= now) {
                s.deadline = None;
                cq.push_back((backend::TIMEOUT_USER_DATA, -libc::ETIME, 0));
            }
            while let Some(&(t, i)) = s.connecting.first()
                && t <= now
            {
                s.connecting.pop_first();
                let slot = &mut s.slots[i];
                slot.connect = None;
                cq.push_back((
                    user_data(i, slot.generation, OP_CONNECT),
                    -libc::ETIMEDOUT,
                    0,
                ));
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
const MAX_DATAGRAMS: usize = 8;

/// Reuse the descriptor storage across nonblocking receive attempts. The
/// payload/control pointers and iovecs are set again for each actual call;
/// no buffer pointer is valid beyond that call.
#[cfg(target_os = "linux")]
struct DatagramBatch {
    msgs: [libc::mmsghdr; MAX_DATAGRAMS],
    iovs: [libc::iovec; MAX_DATAGRAMS],
}

#[cfg(target_os = "linux")]
impl DatagramBatch {
    fn new() -> Self {
        // SAFETY: null pointers and zero scalar fields are valid empty
        // descriptors. The IO vector count is constant for these calls.
        let mut batch: Self = unsafe { std::mem::zeroed() };
        for msg in &mut batch.msgs {
            msg.msg_hdr.msg_iovlen = 1;
        }
        batch
    }
}

/// Each recvmmsg entry owns a distinct buffer. Keep the same native prefix
/// as the multishot recvmsg decoder, including GRO control data and flags.
#[cfg(target_os = "linux")]
fn recv_datagrams(
    fd: RawFd,
    buffers: &mut BufRing,
    first: u16,
    count: usize,
    cq: &mut VecDeque<Event>,
    tag: u64,
    batch: &mut DatagramBatch,
) -> i32 {
    const PREFIX: usize = 16;
    const CONTROL: usize = unsafe { libc::CMSG_SPACE(4) } as usize;
    const OFFSET: usize = PREFIX + CONTROL;
    for ((msg, iov), buf) in batch.msgs[..count]
        .iter_mut()
        .zip(&mut batch.iovs)
        .zip(buffers.slots(first, count))
    {
        let (_, rest) = buf.split_at_mut(PREFIX);
        let (control, payload) = rest.split_at_mut(CONTROL);
        iov.iov_base = payload.as_mut_ptr().cast();
        iov.iov_len = payload.len();
        msg.msg_hdr.msg_iov = iov;
        msg.msg_hdr.msg_control = control.as_mut_ptr().cast();
        // The kernel updates these output fields. Restore the full
        // ancillary capacity for every attempt, even after EAGAIN.
        msg.msg_hdr.msg_controllen = CONTROL as _;
        msg.msg_hdr.msg_namelen = 0;
        // msg_flags and msg_len are outputs. Only the returned prefix of
        // the array is read, after the kernel has written both fields.
    }
    // SAFETY: all iovecs, control regions and payloads above are live and
    // disjoint until this nonblocking syscall returns.
    let n = result(unsafe {
        libc::recvmmsg(
            fd,
            batch.msgs.as_mut_ptr(),
            count as _,
            libc::MSG_DONTWAIT as _,
            std::ptr::null_mut(),
        )
    } as isize);
    if n == -libc::EAGAIN || n == -libc::EINTR {
        return 0;
    }
    if n < 0 {
        return n;
    }
    for (idx, msg) in batch.msgs[..n as usize].iter().enumerate() {
        let bid = first + idx as u16;
        let fields = [
            0,
            msg.msg_hdr.msg_controllen as u32,
            msg.msg_len,
            msg.msg_hdr.msg_flags as u32,
        ];
        for (dst, v) in buffers.slot(bid)[..PREFIX]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(fields)
        {
            *dst = v.to_ne_bytes();
        }
        cq.push_back((
            tag,
            OFFSET as i32 + msg.msg_len as i32,
            3 | ((bid as u32) << 16),
        ));
    }
    n
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn blocked_send_resumes_once_and_retirement_drops_the_next_retry() {
        let mut driver = Polling::new(1).unwrap();
        let mut buffers = Polling::buffers(1, 64).unwrap();
        let (io, mut state, mut cq) = driver.split(1, &buffers).unwrap();
        let (mut socket, mut peer) = UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        io.udp_socket(&mut state, 0, socket.as_raw_fd()).unwrap();
        io.receive(&mut state, 0, 7, Receive::Stream, None).unwrap();
        for retire in [false, true] {
            let mut filled = 0;
            loop {
                match socket.write(&[0; 4096]) {
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("{e}"),
                }
            }
            io.send(&mut state, 0, 7, b"retry").unwrap();
            assert!(state.slots[0].blocked.is_some());
            if retire {
                io.retire(&mut state, 0, true).unwrap();
                drop(socket);
                let mut bytes = Vec::new();
                peer.read_to_end(&mut bytes).unwrap();
                assert_eq!(bytes.len(), filled);
                assert!(state.slots[0].blocked.is_none());
                break;
            }
            peer.read_exact(&mut vec![0; filled]).unwrap();
            io.wait(
                &mut state,
                &mut cq,
                &mut buffers,
                Wait::Timeout(Duration::from_secs(1)),
                Batch::SINGLE,
                None,
            )
            .unwrap();
            assert_eq!(cq.next_event(), Some((user_data(0, 7, OP_SEND), 5, 0)));
            assert!(state.slots[0].blocked.is_none());
            let mut received = [0; 5];
            peer.read_exact(&mut received).unwrap();
            assert_eq!(&received, b"retry");
            io.wait(
                &mut state,
                &mut cq,
                &mut buffers,
                Wait::Poll,
                Batch::SINGLE,
                None,
            )
            .unwrap();
            assert!(cq.is_empty());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stream_probes_require_a_small_ready_set_and_local_work() {
        let mut worker = Polling::new(9).unwrap();
        let buffers = Polling::buffers(16, 256).unwrap();
        let (_, mut state, _) = worker.split(9, &buffers).unwrap();
        let wait = Wait::Timeout(Duration::from_secs(1));
        for slot in &mut state.slots {
            slot.receive = Some(Receive::Stream);
        }
        assert!(!state.can_probe(&wait, true, 16));
        state.slots.pop();
        assert!(state.can_probe(&wait, true, 8));
        assert!(!state.can_probe(&wait, true, 7));
        assert!(!state.can_probe(&wait, false, 8));
        assert!(!state.can_probe(&Wait::Poll, false, 8));
        assert!(!state.can_probe(&Wait::Paced(None), true, 8));
        state.slots[1].connect = Some(Instant::now());
        assert!(!state.can_probe(&wait, true, 8));
        state.slots[1].connect = None;
        state.slots[1].receive = Some(Receive::Once);
        assert!(!state.can_probe(&wait, true, 8));
        state.slots[1].receive = None;
        assert!(!state.can_probe(&wait, true, 8));
        state.slots[1].receive = Some(Receive::Stream);
        state.slots[1].blocked = Some(super::Write::Bytes(b"retry".as_ptr(), 5));
        assert!(!state.can_probe(&wait, true, 8));
        state.slots[1].blocked = None;
        state.slots.truncate(4);
        assert!(state.can_probe(&wait, true, 8));
        state.slots.pop();
        assert!(!state.can_probe(&wait, true, 8));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stream_probe_preserves_send_order_and_keeps_empty_sockets_armed() {
        let mut worker = Polling::new(4).unwrap();
        let mut buffers = Polling::buffers(4, 256).unwrap();
        let mut pairs = [(); 4].map(|_| UnixStream::pair().unwrap());
        let (io, mut state, mut cq) = worker.split(4, &buffers).unwrap();
        for (i, (socket, _)) in pairs.iter().enumerate() {
            io.udp_socket(&mut state, i, socket.as_raw_fd()).unwrap();
            io.receive(&mut state, i, 7, Receive::Stream, None).unwrap();
        }
        io.send(&mut state, 0, 7, b"get").unwrap();
        pairs[0].1.write_all(b"one").unwrap();
        for (i, payload) in [b"one", b"two"].into_iter().enumerate() {
            if i == 1 {
                pairs[1].1.write_all(payload).unwrap();
            }
            io.wait(
                &mut state,
                &mut cq,
                &mut buffers,
                Wait::Timeout(Duration::from_secs(1)),
                Batch::SINGLE,
                None,
            )
            .unwrap();
            if i == 0 {
                assert_eq!(cq.next_event(), Some((user_data(0, 7, OP_SEND), 3, 0)));
            }
            let (tag, n, flags) = cq.next_event().unwrap();
            assert_eq!(tag, user_data(i, 7, OP_RECV));
            assert!(backend::cqueue::more(flags));
            let bid = backend::cqueue::buffer_select(flags).unwrap();
            assert_eq!(buffers.data(bid, n as usize), payload);
            assert!(cq.is_empty());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn datagram_batches_keep_boundaries_and_leave_room_for_other_sockets() {
        use std::net::UdpSocket;
        let mut worker = Polling::new(2).unwrap();
        let mut buffers = Polling::buffers(8, 256).unwrap();
        let sockets = [
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            UdpSocket::bind("127.0.0.1:0").unwrap(),
        ];
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (io, mut state, mut cq) = worker.split(2, &buffers).unwrap();
        for (idx, socket) in sockets.iter().enumerate() {
            io.udp_socket(&mut state, idx, socket.as_raw_fd()).unwrap();
            io.receive(&mut state, idx, 9, Receive::Datagram, None)
                .unwrap();
            for seq in 0..6 {
                let payload = [idx as u8, seq];
                sender
                    .send_to(
                        &payload[..if seq == 0 { 0 } else { 2 }],
                        socket.local_addr().unwrap(),
                    )
                    .unwrap();
            }
        }
        let mut next = [0, 0];
        for expected in [4, 6] {
            let mode = if expected == 4 {
                Wait::Timeout(Duration::from_secs(1))
            } else {
                Wait::Poll
            };
            io.wait(&mut state, &mut cq, &mut buffers, mode, Batch::SINGLE, None)
                .unwrap();
            let mut seen = [false; 8];
            while let Some((tag, n, flags)) = cq.next_event() {
                let (op, i, g) = backend::decode_user_data(tag);
                assert_eq!((op, g), (OP_RECV, 9));
                assert!(backend::cqueue::more(flags));
                let bid = backend::cqueue::buffer_select(flags).unwrap();
                assert!(!std::mem::replace(&mut seen[bid as usize], true));
                let offset = 16 + unsafe { libc::CMSG_SPACE(4) } as usize;
                let data = buffers.data(bid, n as usize);
                let payload = [i as u8, next[i]];
                assert_eq!(
                    &data[offset..],
                    &payload[..if next[i] == 0 { 0 } else { 2 }]
                );
                next[i] += 1;
            }
            assert_eq!(next, [expected, expected]);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reused_datagram_descriptors_restore_control_room_and_output_metadata() {
        use std::net::UdpSocket;
        const PREFIX: usize = 16;
        const CONTROL: usize = unsafe { libc::CMSG_SPACE(4) } as usize;
        const OFFSET: usize = PREFIX + CONTROL;
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver.set_nonblocking(true).unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(receiver.local_addr().unwrap()).unwrap();
        let mut buffers = BufRing::local(8, OFFSET + 128);
        let mut cq = VecDeque::new();
        let mut batch = DatagramBatch::new();
        let receive = |buffers: &mut BufRing,
                       first: u16,
                       count: usize,
                       cq: &mut VecDeque<Event>,
                       batch: &mut DatagramBatch| {
            let until = Instant::now() + Duration::from_secs(2);
            loop {
                let n = recv_datagrams(receiver.as_raw_fd(), buffers, first, count, cq, 71, batch);
                if n != 0 {
                    assert_eq!(n, 1);
                    break;
                }
                assert!(Instant::now() < until);
                std::thread::yield_now();
            }
            let (tag, n, flags) = cq.pop_front().unwrap();
            assert_eq!(tag, 71);
            assert_eq!(backend::cqueue::buffer_select(flags), Some(first));
            assert!(backend::cqueue::more(flags));
            assert!(cq.is_empty());
            n as usize
        };
        let field =
            |data: &[u8], at: usize| u32::from_ne_bytes(data[at..at + 4].try_into().unwrap());

        // No ancillary message: the kernel changes msg_controllen to zero.
        sender.send(b"plain").unwrap();
        let n = receive(&mut buffers, 0, 4, &mut cq, &mut batch);
        let data = buffers.data(0, n);
        assert_eq!(field(data, 4), 0);
        assert_eq!(field(data, 8), 5);
        assert_eq!(&data[OFFSET..], b"plain");
        assert_eq!(
            recv_datagrams(
                receiver.as_raw_fd(),
                &mut buffers,
                4,
                4,
                &mut cq,
                71,
                &mut batch
            ),
            0
        );
        assert!(cq.is_empty());

        // The same descriptors now need their full ancillary capacity and
        // fresh payload pointers. IP_RECVTTL supplies one native int just
        // like UDP_GRO, without requiring segmentation offload support.
        let one: libc::c_int = 1;
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    receiver.as_raw_fd(),
                    libc::IPPROTO_IP,
                    libc::IP_RECVTTL,
                    (&one as *const libc::c_int).cast(),
                    std::mem::size_of_val(&one) as _,
                )
            },
            0
        );
        sender.send(b"control").unwrap();
        let n = receive(&mut buffers, 4, 4, &mut cq, &mut batch);
        let data = buffers.data(4, n);
        assert!(
            (unsafe { libc::CMSG_LEN(4) } as usize..=CONTROL).contains(&(field(data, 4) as usize))
        );
        assert_eq!(field(data, 8), 7);
        assert_eq!(field(data, 12), 0);
        let header = unsafe {
            data[PREFIX..]
                .as_ptr()
                .cast::<libc::cmsghdr>()
                .read_unaligned()
        };
        assert_eq!(header.cmsg_level, libc::IPPROTO_IP);
        assert_eq!(header.cmsg_type, libc::IP_TTL);
        // The cmsghdr ABI uses different integer types on glibc and musl.
        let header_len: usize = header.cmsg_len as _;
        assert_eq!(header_len, unsafe { libc::CMSG_LEN(4) } as usize);
        assert_eq!(&data[OFFSET..], b"control");

        // A truncated datagram must not lend its length or flags to the
        // following small receive, even when count and first slot change.
        sender.send(&[42; 300]).unwrap();
        let n = receive(&mut buffers, 1, 1, &mut cq, &mut batch);
        let data = buffers.data(1, n);
        assert_ne!(field(data, 12) & libc::MSG_TRUNC as u32, 0);
        assert_eq!(field(data, 8), 128);
        assert_eq!(&data[OFFSET..], &[42; 128]);

        sender.send(b"ok").unwrap();
        let n = receive(&mut buffers, 7, 1, &mut cq, &mut batch);
        let data = buffers.data(7, n);
        assert_eq!(field(data, 8), 2);
        assert_eq!(field(data, 12), 0);
        assert_eq!(&data[OFFSET..], b"ok");
    }
}
