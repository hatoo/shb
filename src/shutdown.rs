//! Ctrl-C wakes every worker through a shared, latched eventfd. Each ring polls
//! it independently; nobody consumes its value, so all workers observe shutdown.

use std::sync::atomic::{AtomicBool, Ordering};

static NOTIFICATION_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

static REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_sigint(_: libc::c_int) {
    let saved_errno = unsafe { *libc::__errno_location() };
    REQUESTED.store(true, Ordering::SeqCst);
    let fd = NOTIFICATION_FD.load(Ordering::SeqCst);
    if fd >= 0 {
        let one = 1u64;
        // write is async-signal-safe; nonblocking EAGAIN means already latched.
        unsafe {
            libc::write(fd, (&one as *const u64).cast(), std::mem::size_of::<u64>());
        }
    }
    // A second Ctrl-C falls back to the default handler and kills the process
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_DFL);
        *libc::__errno_location() = saved_errno;
    }
}

/// Install the SIGINT handler (call once at startup)
pub fn install() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_sigint as extern "C" fn(libc::c_int) as usize;
        // No SA_RESTART: a blocking io_uring_enter on the signaled thread
        // returns EINTR immediately instead of resuming the wait
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

/// Whether a shutdown was requested via Ctrl-C
pub fn requested() -> bool {
    REQUESTED.load(Ordering::SeqCst)
}

/// Initialized before workers subscribe. The process owns this descriptor for
/// its lifetime, including while the signal handler may be running.
pub fn notification_fd() -> std::io::Result<std::os::fd::RawFd> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    static FD: std::sync::OnceLock<Result<OwnedFd, i32>> = std::sync::OnceLock::new();
    match FD.get_or_init(|| {
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        NOTIFICATION_FD.store(fd, Ordering::SeqCst);
        // A signal may have arrived before the descriptor was published.
        if requested() {
            let one = 1u64;
            unsafe {
                libc::write(fd, (&one as *const u64).cast(), std::mem::size_of::<u64>());
            }
        }
        Ok(owned)
    }) {
        Ok(fd) => Ok(fd.as_raw_fd()),
        Err(error) => Err(std::io::Error::from_raw_os_error(*error)),
    }
}
