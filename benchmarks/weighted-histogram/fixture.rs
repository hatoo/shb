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
    let n: usize = args[2].parse().unwrap();
    let repeats: usize = args[3].parse().unwrap();
    let mut rng: u64 = args[4].parse().unwrap();
    assert!(n >= 16 && rng != 0);
    let groups: Vec<(u64, usize)> = if let Some(path) = std::env::var_os("WEIGHTED_GROUP_INPUT") {
        let data = std::fs::read(path).unwrap();
        assert_eq!(data.len(), n * 16);
        data.chunks_exact(16).map(|c| {
            let ns = u64::from_le_bytes(c[..8].try_into().unwrap());
            let count = usize::try_from(u64::from_le_bytes(c[8..].try_into().unwrap())).unwrap();
            assert!(count == 1 || count >= 4);
            (ns, count)
        }).collect()
    } else {
        let (distribution, weights) = pattern.rsplit_once('-').unwrap();
        (0..n).map(|i| {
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
                "longtail" => if rng % 5 == 0 { 1_000_000 + rng % 1_000_000 } else { 100_000 + rng % 20_000 },
                "narrow" => 100_000 + rng % 4096,
                "narrow-outlier" => if rng % 64 == 0 { rng % 1_000_000_000 } else { 100_000 + rng % 128 * 8 },
                "wide" => rng,
                _ => panic!("unknown distribution {distribution}"),
            };
            let count = match weights {
                "periodic" => if i % 7 == 0 { 1 } else { 4 + (rng >> 32) as usize % 13 },
                "all" => 4 + (rng >> 32) as usize % 13,
                "cohort" => 128,
                "sparse" => if i % 64 == 0 { 128 } else { 1 },
                "boundary" => if i % 3 == 0 { 5 } else { 1 },
                "alternating" => if i % 2 == 0 { 4 } else { 1 },
                _ => panic!("unknown weight pattern"),
            };
            (value,count)
        }).collect()
    };
    let len = groups.iter().map(|g| g.1).sum::<usize>();
    assert!(len > 2 * groups.len());
    let mut stats = Stats::default();
    let start = Instant::now();
    for worker in 0..3 {
        let mut part = Stats::default();
        for &(ns, count) in &groups[n * worker / 3..n * (worker + 1) / 3] {
            part.record_successes_at(200, start, start + Duration::from_nanos(ns), count);
        }
        stats.merge(part);
    }
    assert_eq!(stats.latencies_ns.len(), len);
    let original = || groups.iter().flat_map(|&(ns, count)| std::iter::repeat_n(ns, count));
    assert!(stats.latencies_ns.iter().copied().eq(original()));
    // Independent sorted weighted oracle; it does not expand a long actual corpus.
    let mut sorted = groups.clone();
    sorted.sort_unstable_by_key(|g| g.0);
    let mut idx = 0;
    let mut end = sorted[0].1;
    let expected = LatencySummary {
        min: sorted[0].0 as f64 / 1e9,
        max: sorted.last().unwrap().0 as f64 / 1e9,
        mean: sorted.iter().map(|&(v, weight)| u128::from(v) * weight as u128).sum::<u128>() as f64 / len as f64 / 1e9,
        percentiles: [10.0, 25.0, 50.0, 75.0, 90.0, 95.0, 99.0, 99.9, 99.99].map(|p: f64| {
            let rank = ((p / 100.0 * len as f64) as usize).min(len - 1);
            while rank >= end {
                idx += 1;
                end += sorted[idx].1;
            }
            sorted[idx].0 as f64 / 1e9
        }),
    };
    let expected = bits(&expected);
    let batch = std::env::var("SUMMARY_BATCH").ok().map(|x| x.parse::<usize>().unwrap()).unwrap_or(1);
    assert!(batch > 0);
    for trial in 0..repeats + 3 {
        ALLOCS.store(0, Relaxed);
        BYTES.store(0, Relaxed);
        let wall = Instant::now();
        let cpu = cpu_ns();
        COUNT.store(true, Relaxed);
        let mut actual = None;
        for _ in 0..batch {
            let value = black_box(black_box(&mut stats.latencies_ns).summary().unwrap());
            assert_eq!(bits(&value), expected);
            actual = Some(value);
        }
        COUNT.store(false, Relaxed);
        let actual = actual.unwrap();
        let cpu = cpu_ns() - cpu;
        let wall = wall.elapsed().as_nanos();
        assert_eq!(bits(&actual), expected);
        assert_eq!(ALLOCS.load(Relaxed), batch as u64);
        assert_eq!(
            BYTES.load(Relaxed),
            (batch * n * std::mem::size_of::<(u64, usize)>()) as u64
        );
        assert!(stats.latencies_ns.iter().copied().eq(original()));
        if trial >= 3 {
            println!(
                "{{\"pattern\":\"{pattern}\",\"groups\":{n},\"samples\":{len},\"cpu_ns\":{cpu},\"wall_ns\":{wall},\"batch\":{batch},\"allocations\":{},\"allocated_bytes\":{},\"summary_bits\":{:?}}}",
                ALLOCS.load(Relaxed),
                BYTES.load(Relaxed),
                expected
            );
        }
    }
}
