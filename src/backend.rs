//! Worker I/O contract. Select a backend once, before specializing the protocol loop.
//! Both implementations deliver the same generation-tagged completions. A send
//! borrows stable storage until its completion or synchronous retirement.
mod batch;
pub(crate) mod socket;
use crate::{buf_ring::BufRing, clock::Instant};
use anyhow::Result;
pub use batch::{Batch, BatchConfig, DEFAULT_BATCH_LINGER, WAIT_TIMEOUT};
pub(crate) use socket::{make_socket, make_udp_socket};
use std::{net::SocketAddr, ops::Deref, time::Duration};

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Backend {
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    #[value(name = "io-uring", alias = "io_uring")]
    IoUring,
    #[cfg_attr(target_os = "linux", value(alias = "epoll"))]
    Polling,
}

pub trait Worker: Sized + 'static {
    type Timer: Default;
    type Driver<'a>: Io<Timer = Self::Timer>;
    type Guard<'a>: Deref<Target = Self::Driver<'a>>;
    fn new(connections: usize) -> Result<Self>;
    fn batching(&self) -> bool;
    fn split(&mut self, connections: usize, buffers: &BufRing) -> Result<Parts<'_, Self>>;
    fn buffers(entries: u16, size: usize) -> Result<BufRing>;
}
pub type Parts<'a, W> = (
    <W as Worker>::Guard<'a>,
    <<W as Worker>::Driver<'a> as Io>::Sq,
    <<W as Worker>::Driver<'a> as Io>::Cq,
);

pub trait Completions {
    fn sync(&mut self);
    fn next_event(&mut self) -> Option<(u64, i32, u32)>;
}

pub enum Receive {
    Once,
    Stream,
    Datagram,
}
pub enum Wait {
    Poll,
    Timeout(Duration),
    Paced(Option<Instant>),
}

pub trait Io {
    type Sq;
    type Cq: Completions;
    type Timeout: From<Duration>;
    type Timer: Default;
    fn subscribe(&self, sq: &mut Self::Sq, timer: &Self::Timer) -> Result<()>;
    fn deadline(&self, sq: &mut Self::Sq, after: Duration) -> Result<Box<Self::Timeout>>;
    fn wait(
        &self,
        sq: &mut Self::Sq,
        cq: &mut Self::Cq,
        buffers: &mut BufRing,
        mode: Wait,
        batch: Batch,
        timer: Option<&mut Self::Timer>,
    ) -> Result<()>;
    fn control(&self, timer: &mut Self::Timer, tag: u64, result: i32) -> Result<()>;
    fn connect(
        &self,
        sq: &mut Self::Sq,
        i: usize,
        generation: u64,
        addr: &SocketAddr,
        raw: &socket2::SockAddr,
        timeout: &Self::Timeout,
    ) -> Result<RawFd>;
    fn send(&self, sq: &mut Self::Sq, i: usize, generation: u64, data: &[u8]) -> Result<()>;
    #[cfg(target_os = "linux")]
    fn send_msg(
        &self,
        sq: &mut Self::Sq,
        i: usize,
        generation: u64,
        msg: &libc::msghdr,
    ) -> Result<()>;
    fn receive(
        &self,
        sq: &mut Self::Sq,
        i: usize,
        generation: u64,
        kind: Receive,
        msg: Option<&MsgHdr>,
    ) -> Result<()>;
    fn retire(&self, sq: &mut Self::Sq, i: usize, active: bool) -> Result<()>;
    fn udp_socket(&self, sq: &mut Self::Sq, i: usize, fd: RawFd) -> Result<()>;
    fn retire_udp(&self, sq: &mut Self::Sq, i: usize, generation: u64, armed: bool) -> Result<()>;
    fn cancel_all(&self, sq: &mut Self::Sq) -> Result<()>;
}

pub const TIMEOUT_USER_DATA: u64 = u64::MAX;

// Connection operations pack the kind into the low two bits of user_data,
// followed by the connection index and generation. Timers and shutdown
// notifications have separate tags.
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

/// Compare generations for equality to detect late CQEs after slot reuse.
/// Wrapping assumes no operation survives 2^42 reuses of its slot.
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

pub const TIMER: u64 = u64::MAX - 1;
pub const UPDATE: u64 = u64::MAX - 2;
pub const SHUTDOWN: u64 = u64::MAX - 3;

pub fn is_control(ud: u64) -> bool {
    matches!(ud, TIMEOUT_USER_DATA | TIMER | UPDATE | SHUTDOWN)
}

pub fn earlier(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
pub const DEFAULT_BACKEND: &str = "io-uring";
#[cfg(not(all(target_os = "linux", feature = "io-uring")))]
pub const DEFAULT_BACKEND: &str = "polling";

#[cfg(target_os = "linux")]
pub type MsgHdr = libc::msghdr;
#[cfg(not(target_os = "linux"))]
pub type MsgHdr = ();

#[cfg(unix)]
pub use std::os::fd::RawFd;
// Keep the full SOCKET width and the existing -1 closed-slot sentinel.
#[cfg(windows)]
pub type RawFd = isize;

pub mod cqueue {
    // Match the io_uring completion ABI so either driver can deliver
    // buffer IDs and multishot state without an io-uring dependency.
    pub fn buffer_select(flags: u32) -> Option<u16> {
        (flags & 1 != 0).then_some((flags >> 16) as u16)
    }
    pub fn more(flags: u32) -> bool {
        flags & 2 != 0
    }
}
