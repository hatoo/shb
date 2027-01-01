//! Standalone measurement of weighted report group materialization, selection and sorting.
//! rustc --edition=2024 -O -C lto=fat -C codegen-units=1 benchmarks/weighted-latency-summary.rs
use std::{
    hint::black_box,
    time::{Duration, Instant},
};
mod clock {
    pub use std::time::Instant;
}
#[allow(dead_code)]
#[path = "../src"]
mod production {
    pub mod stats;
}
use production::stats::{LatencySummary, Stats};

#[cfg(not(feature = "mimalloc"))]
use std::alloc::System;
use std::alloc::{GlobalAlloc, Layout};
#[cfg(feature = "mimalloc")]
static INNER: mimalloc::MiMalloc = mimalloc::MiMalloc;
#[cfg(not(feature = "mimalloc"))]
static INNER: System = System;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
struct CountAllocator;
static COUNT: AtomicBool = AtomicBool::new(false);
static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
#[global_allocator]
static ALLOCATOR: CountAllocator = CountAllocator;
fn allocated(size: usize) {
    if COUNT.load(Relaxed) {
        ALLOCS.fetch_add(1, Relaxed);
        BYTES.fetch_add(size as u64, Relaxed);
    }
}
unsafe impl GlobalAlloc for CountAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        allocated(layout.size());
        unsafe { INNER.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        allocated(layout.size());
        unsafe { INNER.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        allocated(size);
        unsafe { INNER.realloc(ptr, layout, size) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { INNER.dealloc(ptr, layout) }
    }
}

#[repr(C)]
struct Timespec {
    seconds: std::ffi::c_long,
    nanoseconds: std::ffi::c_long,
}
unsafe extern "C" {
    fn clock_gettime(id: std::ffi::c_int, time: *mut Timespec) -> std::ffi::c_int;
}
fn cpu_ns() -> u64 {
    let mut t = Timespec {
        seconds: 0,
        nanoseconds: 0,
    };
    assert_eq!(unsafe { clock_gettime(2, &mut t) }, 0);
    t.seconds as u64 * 1_000_000_000 + t.nanoseconds as u64
}
fn bits(s: &LatencySummary) -> [u64; 12] {
    let mut out = [0; 12];
    for (dst, value) in out
        .iter_mut()
        .zip([s.min, s.mean, s.max].into_iter().chain(s.percentiles))
    {
        *dst = value.to_bits();
    }
    out
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(args.len(), 5, "pattern groups repeats seed");
    let pattern = &args[1];
    let (distribution, weights) = pattern.split_once('-').unwrap();
    let n: usize = args[2].parse().unwrap();
    let repeats: usize = args[3].parse().unwrap();
    let mut rng: u64 = args[4].parse().unwrap();
    assert!(n >= 16 && rng != 0);
    let mut combined = Stats::default();
    let start = Instant::now();
    let mut expanded = Vec::new();
    for worker in 0..3 {
        let mut stats = Stats::default();
        for i in n * worker / 3..n * (worker + 1) / 3 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let value = match distribution {
                "random" => rng % 1_000_000_000,
                "duplicates" => rng % 32 * 1000,
                "sorted" => i as u64,
                "reverse" => (n - i) as u64,
                "equal" => 123_456,
                "skewed" => rng % if rng % 1000 == 0 { 1_000_000_000 } else { 1000 },
                "runs" => (i % ((n / 16).max(1))) as u64,
                _ => panic!("unknown pattern"),
            };
            // Variable weights and periodic singleton observations, with a
            // bounded expanded oracle. Every distribution stays compressed.
            let count = match weights {
                "periodic" => {
                    if i % 7 == 0 {
                        1
                    } else {
                        4 + (rng >> 32) as usize % 13
                    }
                }
                "all" => 4 + (rng >> 32) as usize % 13,
                "cohort" => 128,
                "sparse" => {
                    if i % 64 == 0 {
                        128
                    } else {
                        1
                    }
                }
                "boundary" => {
                    if i % 3 == 0 {
                        5
                    } else {
                        1
                    }
                }
                "alternating" => {
                    if i % 2 == 0 {
                        4
                    } else {
                        1
                    }
                }
                _ => panic!("unknown weight pattern"),
            };
            stats.record_successes_at(200, start, start + Duration::from_nanos(value), count);
            expanded.extend(std::iter::repeat_n(value, count));
        }
        combined.merge(stats);
    }
    let mut stats = combined;
    assert_eq!(stats.latencies_ns.len(), expanded.len());
    assert!(
        stats
            .latencies_ns
            .iter()
            .copied()
            .eq(expanded.iter().copied())
    );
    let mut sorted = expanded.clone();
    sorted.sort_unstable();
    let len = sorted.len();
    let expected = LatencySummary {
        min: sorted[0] as f64 / 1e9,
        max: sorted[len - 1] as f64 / 1e9,
        mean: sorted.iter().map(|&v| u128::from(v)).sum::<u128>() as f64 / len as f64 / 1e9,
        percentiles: [10.0, 25.0, 50.0, 75.0, 90.0, 95.0, 99.0, 99.9, 99.99]
            .map(|p: f64| sorted[((p / 100.0 * len as f64) as usize).min(len - 1)] as f64 / 1e9),
    };
    let expected = bits(&expected);
    for trial in 0..repeats + 3 {
        ALLOCS.store(0, Relaxed);
        BYTES.store(0, Relaxed);
        let wall = Instant::now();
        let cpu = cpu_ns();
        COUNT.store(true, Relaxed);
        let actual = black_box(black_box(&mut stats.latencies_ns).summary().unwrap());
        COUNT.store(false, Relaxed);
        let cpu = cpu_ns() - cpu;
        let wall = wall.elapsed().as_nanos();
        assert_eq!(bits(&actual), expected);
        assert_eq!(ALLOCS.load(Relaxed), 1);
        assert_eq!(
            BYTES.load(Relaxed),
            (n * std::mem::size_of::<(u64, usize)>()) as u64
        );
        assert!(
            stats
                .latencies_ns
                .iter()
                .copied()
                .eq(expanded.iter().copied())
        );
        if trial >= 3 {
            println!(
                "{{\"pattern\":\"{pattern}\",\"groups\":{n},\"samples\":{len},\"cpu_ns\":{cpu},\"wall_ns\":{wall},\"allocations\":1,\"allocated_bytes\":{},\"summary_bits\":{:?}}}",
                BYTES.load(Relaxed),
                expected
            );
        }
    }
}
