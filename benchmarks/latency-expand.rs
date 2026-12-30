//! Measure production latency materialization and complete summary.
//! Use identical source in both checkouts; see latency-expand.md.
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
use std::alloc::{GlobalAlloc, Layout, System};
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
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        allocated(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        allocated(size);
        unsafe { System.realloc(ptr, layout, size) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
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
    assert_eq!(args.len(), 5, "pattern stored_samples repeats seed");
    let pattern = &args[1];
    let (distribution, mode) = pattern.split_once('-').unwrap();
    let n: usize = args[2].parse().unwrap();
    let repeats: usize = args[3].parse().unwrap();
    let mut rng: u64 = args[4].parse().unwrap();
    assert!(n >= 16 && rng != 0);
    let mut combined = Stats::default();
    let start = Instant::now();
    let mut expected = Vec::new();
    for worker in 0..3 {
        let mut stats = Stats::default();
        for i in n * worker / 3..n * (worker + 1) / 3 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let ns = rng % 1_000_000_000;
            let count = match distribution {
                "dense" => 1,
                "sparse" => {
                    if i % 64 == 0 {
                        8
                    } else {
                        1
                    }
                }
                "mixed" => {
                    if i % 8 == 0 {
                        4
                    } else {
                        1
                    }
                }
                "boundary" => {
                    if i % 3 == 0 {
                        4
                    } else {
                        1
                    }
                }
                "heavy" => 8,
                _ => panic!("unknown distribution"),
            };
            stats.record_successes_at(200, start, start + Duration::from_nanos(ns), count);
            expected.extend(std::iter::repeat_n(ns, count));
        }
        combined.merge(stats);
    }
    let len = expected.len();
    assert_eq!(combined.completed as usize, len);
    assert!(
        combined
            .latencies_ns
            .iter()
            .copied()
            .eq(expected.iter().copied())
    );
    let mut sorted = expected.clone();
    sorted.sort_unstable();
    let oracle = bits(&LatencySummary {
        min: sorted[0] as f64 / 1e9,
        max: sorted[len - 1] as f64 / 1e9,
        mean: sorted.iter().map(|&v| u128::from(v)).sum::<u128>() as f64 / len as f64 / 1e9,
        percentiles: [10.0, 25.0, 50.0, 75.0, 90.0, 95.0, 99.0, 99.9, 99.99]
            .map(|p| sorted[((p / 100.0 * len as f64) as usize).min(len - 1)] as f64 / 1e9),
    });
    for trial in 0..repeats + 3 {
        let mut samples = combined.latencies_ns.clone();
        ALLOCS.store(0, Relaxed);
        BYTES.store(0, Relaxed);
        let wall = Instant::now();
        let cpu = cpu_ns();
        COUNT.store(true, Relaxed);
        let actual = match mode {
            "expand" => {
                black_box(black_box(&mut samples).make_contiguous());
                None
            }
            "summary" => Some(black_box(black_box(&mut samples).summary().unwrap())),
            _ => panic!("unknown mode"),
        };
        COUNT.store(false, Relaxed);
        let cpu = cpu_ns() - cpu;
        let wall = wall.elapsed().as_nanos();
        assert_eq!(samples.len(), len);
        if let Some(actual) = actual {
            assert_eq!(bits(&actual), oracle);
            let mut actual_samples: Vec<_> = samples.iter().copied().collect();
            actual_samples.sort_unstable();
            assert_eq!(actual_samples, sorted);
        } else {
            assert_eq!(samples.make_contiguous(), &expected);
            assert_eq!(ALLOCS.load(Relaxed), 1);
            assert_eq!(BYTES.load(Relaxed), len as u64 * 8);
        }
        if trial >= 3 {
            println!(
                "{{\"pattern\":\"{pattern}\",\"groups\":{n},\"samples\":{len},\"cpu_ns\":{cpu},\"wall_ns\":{wall},\"allocations\":{},\"allocated_bytes\":{},\"summary_bits\":{:?}}}",
                ALLOCS.load(Relaxed),
                BYTES.load(Relaxed),
                oracle
            );
        }
    }
}
