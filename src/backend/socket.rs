use super::RawFd;
use anyhow::{Context, Result};
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
#[cfg(windows)]
use std::os::windows::io::{FromRawSocket, IntoRawSocket, OwnedSocket};

pub fn into_raw(socket: socket2::Socket) -> RawFd {
    #[cfg(unix)]
    {
        socket.into_raw_fd()
    }
    #[cfg(windows)]
    {
        socket.into_raw_socket() as RawFd
    }
}

/// SAFETY: the caller transfers ownership of a live socket.
pub unsafe fn close(fd: RawFd) {
    #[cfg(unix)]
    drop(unsafe { OwnedFd::from_raw_fd(fd) });
    #[cfg(windows)]
    drop(unsafe { OwnedSocket::from_raw_socket(fd as _) });
}

// The worker owns the socket across this call. The temporary view neither
// duplicates nor closes it.
pub fn with_socket<T>(fd: RawFd, f: impl FnOnce(&socket2::Socket) -> T) -> T {
    #[cfg(unix)]
    let raw = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) };
    #[cfg(windows)]
    let raw = unsafe { std::os::windows::io::BorrowedSocket::borrow_raw(fd as _) };
    f(&socket2::SockRef::from(&raw))
}

pub fn send_best_effort(fd: RawFd, bytes: &[u8]) {
    if fd == -1 {
        return;
    }
    #[cfg(target_os = "linux")]
    unsafe {
        libc::send(
            fd,
            bytes.as_ptr().cast(),
            bytes.len(),
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        );
    }
    #[cfg(not(target_os = "linux"))]
    let _ = with_socket(fd, |s| s.send(bytes));
}

/// Create an unconnected TCP socket with TCP_NODELAY set
pub(crate) fn make_socket(addr: &SocketAddr) -> Result<socket2::Socket> {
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
    #[cfg(target_os = "linux")]
    unsafe {
        let one: libc::c_int = 1;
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
    #[cfg(not(target_os = "linux"))]
    socket.set_nonblocking(true)?;
    Ok(into_raw(socket))
}
