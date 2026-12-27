#[cfg(all(target_os = "linux", feature = "io-uring"))]
use std::mem;
#[cfg(all(target_os = "linux", feature = "io-uring"))]
use std::sync::atomic::{AtomicU16, Ordering};

#[cfg(all(target_os = "linux", feature = "io-uring"))]
use anyhow::{Context, Result, bail};
#[cfg(all(target_os = "linux", feature = "io-uring"))]
use io_uring::types;

/// Default TCP receive buffer size. HTTP/2 can use larger buffers at high parallelism.
pub const RECV_BUF_SIZE: usize = 16 * 1024;

/// Provided buffer ring for one-shot and multishot receives.
///
/// If the CQE flags identify a selected buffer, return it exactly once with
/// `recycle`, even for a retired connection.
///
/// The kernel keeps referencing the ring area and the data buffers
/// until the buffer group is unregistered (= the io_uring is dropped), so this
/// struct must be declared before the ring so that reverse drop order destroys
/// it after the ring.
///
/// Callers size the ring from the connection count alone, which ignores that
/// one HTTP/2 connection can carry a hundred responses arriving at once: at
/// 100 x 100 the ring runs dry about 18,000 times in nine million requests,
/// and each time the multishot recv ends and has to be re-armed. Raising the
/// count to 256 removes every one of those and does not make it faster - the
/// buffer area goes from 1 MB to 4 MB per worker and loses more to cache than
/// the re-arms cost, and larger is worse again. Measured 2026-08; the sizing
/// is deliberate.
pub struct BufRing {
    /// io_uring_buf entry array (page-aligned, shared with the kernel)
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    pub ring_ptr: *mut types::BufRingEntry,
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    layout: std::alloc::Layout,
    pub entries: u16,
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    mask: u16,
    /// Local shadow of the tail; publish stores it to the shared area with Release
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    tail: u16,
    buffer_size: usize,
    /// Contiguous data buffer of entries * buffer_size bytes (must never reallocate)
    data: Vec<u8>,
}

impl BufRing {
    #[cfg(all(test, target_os = "linux", feature = "io-uring"))]
    pub fn new(entries: u16) -> Result<Self> {
        Self::with_buffer_size(entries, RECV_BUF_SIZE)
    }

    // The polling backend reads directly into consecutive slots, reused after the worker
    // drains the batch. It needs no descriptors or kernel-visible tail.
    pub fn local(entries: u16, buffer_size: usize) -> Self {
        Self {
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            ring_ptr: std::ptr::null_mut(),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            layout: std::alloc::Layout::new::<()>(),
            entries,
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            mask: 0,
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            tail: 0,
            buffer_size,
            data: vec![0; entries as usize * buffer_size],
        }
    }

    pub fn slot(&mut self, bid: u16) -> &mut [u8] {
        self.data_mut(bid, self.buffer_size)
    }

    /// Borrow disjoint receive buffers for one recvmmsg call.
    #[cfg(target_os = "linux")]
    pub fn slots(&mut self, first: u16, count: usize) -> impl Iterator<Item = &mut [u8]> {
        let start = first as usize * self.buffer_size;
        self.data[start..start + count * self.buffer_size].chunks_exact_mut(self.buffer_size)
    }

    /// Borrow the data of the buffer reported by a CQE
    pub fn data(&self, bid: u16, len: usize) -> &[u8] {
        assert!(bid < self.entries && len <= self.buffer_size);
        let off = bid as usize * self.buffer_size;
        &self.data[off..off + len]
    }

    /// Mutably borrow a completed receive buffer before returning it to the
    /// kernel. Useful for protocols such as QUIC which decrypt in place.
    pub fn data_mut(&mut self, bid: u16, len: usize) -> &mut [u8] {
        assert!(bid < self.entries && len <= self.buffer_size);
        let off = bid as usize * self.buffer_size;
        &mut self.data[off..off + len]
    }

    /// Return a processed buffer to the ring
    #[cfg(not(all(target_os = "linux", feature = "io-uring")))]
    pub fn recycle(&mut self, _: u16) {}
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
impl BufRing {
    /// Set the capacity of each buffer independently of the ring entry count.
    pub fn with_buffer_size(entries: u16, buffer_size: usize) -> Result<Self> {
        assert!(entries.is_power_of_two());
        assert!(buffer_size > 0 && buffer_size <= u32::MAX as usize);
        let layout = std::alloc::Layout::from_size_align(
            entries as usize * mem::size_of::<types::BufRingEntry>(),
            4096,
        )
        .context("invalid buffer ring layout")?;
        let ring_ptr = unsafe { std::alloc::alloc_zeroed(layout) } as *mut types::BufRingEntry;
        if ring_ptr.is_null() {
            bail!("failed to allocate buffer ring");
        }
        let mut this = BufRing {
            ring_ptr,
            layout,
            entries,
            mask: entries - 1,
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            tail: 0,
            buffer_size,
            data: vec![0u8; entries as usize * buffer_size],
        };
        // Seed the ring with every buffer
        for bid in 0..entries {
            this.push_entry(bid);
        }
        this.publish();
        Ok(this)
    }

    fn push_entry(&mut self, bid: u16) {
        let idx = (self.tail & self.mask) as usize;
        unsafe {
            let entry = &mut *self.ring_ptr.add(idx);
            entry.set_addr(self.data.as_ptr() as u64 + bid as u64 * self.buffer_size as u64);
            entry.set_len(self.buffer_size as u32);
            entry.set_bid(bid);
        }
        self.tail = self.tail.wrapping_add(1);
    }

    /// Publish the tail to the kernel
    fn publish(&self) {
        unsafe {
            let tail_ptr = types::BufRingEntry::tail(self.ring_ptr) as *const AtomicU16;
            (*tail_ptr).store(self.tail, Ordering::Release);
        }
    }

    pub fn recycle(&mut self, bid: u16) {
        if self.ring_ptr.is_null() {
            return;
        }
        self.push_entry(bid);
        self.publish();
    }
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
impl Drop for BufRing {
    fn drop(&mut self) {
        if self.ring_ptr.is_null() {
            return;
        }
        unsafe { std::alloc::dealloc(self.ring_ptr as *mut u8, self.layout) };
    }
}
