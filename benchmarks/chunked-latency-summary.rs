//! Benchmark production LatencySamples::summary over actual dense traces or
//! generated corpora. Build both revisions with compare-chunked-summary.py.
//! Each measured call includes summary allocation and deallocation, but
//! sample recording, construction, the full-sort oracle and validation are
//! outside the timing interval. Peak bytes are relative live requested bytes
//! above entry, not allocator-resident memory or peak process RSS.

use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Instant;

mod clock {
    pub use std::time::Instant;
}
// Load stats through its normal module path so its children resolve normally.
#[allow(dead_code)]
mod stats;

struct Allocator;
static COUNT: AtomicBool = AtomicBool::new(false);
static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
static LIVE: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
static PEAK: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
fn live(delta: i64) {
    let now = LIVE.fetch_add(delta, Relaxed) + delta;
    PEAK.fetch_max(now, Relaxed);
}
#[global_allocator]
static ALLOCATOR: Allocator = Allocator;

unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNT.load(Relaxed) {
            ALLOCATIONS.fetch_add(1, Relaxed);
            BYTES.fetch_add(layout.size() as u64, Relaxed);
            live(layout.size() as i64);
        }
        unsafe { mimalloc::MiMalloc.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if COUNT.load(Relaxed) {
            ALLOCATIONS.fetch_add(1, Relaxed);
            BYTES.fetch_add(layout.size() as u64, Relaxed);
            live(layout.size() as i64);
        }
        unsafe { mimalloc::MiMalloc.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        if COUNT.load(Relaxed) {
            ALLOCATIONS.fetch_add(1, Relaxed);
            BYTES.fetch_add(size as u64, Relaxed);
            live(size as i64 - layout.size() as i64);
        }
        unsafe { mimalloc::MiMalloc.realloc(ptr, layout, size) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if COUNT.load(Relaxed) {
            live(-(layout.size() as i64));
        }
        unsafe { mimalloc::MiMalloc.dealloc(ptr, layout) }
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
    let mut time = Timespec {
        seconds: 0,
        nanoseconds: 0,
    };
    // Linux CLOCK_PROCESS_CPUTIME_ID.
    assert_eq!(unsafe { clock_gettime(2, &mut time) }, 0);
    time.seconds as u64 * 1_000_000_000 + time.nanoseconds as u64
}

// A stable boundary for Callgrind, not a production compiler hint.
#[inline(never)]
#[unsafe(no_mangle)]
fn measured_summary(samples: &mut stats::Stats) -> Option<stats::LatencySummary> {
    black_box(black_box(samples).latencies_ns.summary())
}

fn bits(summary: &Option<stats::LatencySummary>) -> Vec<u64> {
    match summary {
        None => Vec::new(),
        Some(s) => [s.min, s.mean, s.max]
            .into_iter()
            .chain(s.percentiles)
            .map(f64::to_bits)
            .collect(),
    }
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(args.len(), 5, "pattern length repeats seed");
    let pattern = &args[1];
    let len: usize = args[2].parse().unwrap();
    let repeats: usize = args[3].parse().unwrap();
    let seed: u64 = args[4].parse().unwrap();
    let warmups: usize = std::env::var("SUMMARY_WARMUPS").map_or(3, |s| s.parse().unwrap());
    assert_ne!(seed, 0, "seed must be nonzero");
    // Validate even when the input is empty or supplied by a corpus. Keeping
    // pattern names restricted also makes the JSON string below unambiguous.
    assert!(
        matches!(
            pattern.as_str(),
            "random"
                | "duplicates"
                | "sorted"
                | "reverse"
                | "equal"
                | "skewed"
                | "runs"
                | "wide"
                | "wide-duplicates"
                | "wide-sorted"
                | "wide-reverse"
                | "wide-equal"
                | "boundaries"
                | "overfull"
                | "narrow-outliers"
                | "misleading-narrow"
        ),
        "unknown pattern"
    );
    let byte_len = len.checked_mul(8).expect("input byte length overflow");
    assert!(
        byte_len <= isize::MAX as usize,
        "input exceeds Vec capacity"
    );
    let iterations = repeats
        .checked_add(warmups)
        .expect("iteration count overflow");
    let input_path = std::env::var_os("SUMMARY_INPUT");
    let input = if input_path.is_some() {
        "replay"
    } else {
        "generated"
    };
    let original = if let Some(path) = input_path {
        let file = std::fs::File::open(path).expect("open input corpus");
        assert_eq!(
            file.metadata().unwrap().len(),
            byte_len as u64,
            "input byte length mismatch"
        );
        let mut bytes = Vec::new();
        // Bound the read even if a file grows after the metadata check. The
        // extra byte detects growth; the final check also catches truncation.
        file.take(byte_len as u64 + 1)
            .read_to_end(&mut bytes)
            .expect("read input corpus");
        assert_eq!(bytes.len(), byte_len, "input byte length mismatch");
        bytes
            .as_chunks::<8>()
            .0
            .iter()
            .map(|&b| u64::from_le_bytes(b))
            .collect::<Vec<_>>()
    } else {
        generate(pattern, len, seed)
    };
    if let Some(path) = std::env::var_os("SUMMARY_SAVE_INPUT") {
        let mut file = std::io::BufWriter::new(
            std::fs::File::create_new(path).expect("create new output corpus"),
        );
        for sample in &original {
            file.write_all(&sample.to_le_bytes())
                .expect("write output corpus");
        }
        file.flush().expect("flush output corpus");
    }
    // Full-sort oracle, kept outside all measured intervals. u128 can hold the
    // sum of any addressable slice of u64 samples, including full-width data.
    let mut sorted = original.clone();
    sorted.sort_unstable();
    let expected = if sorted.is_empty() {
        None
    } else {
        Some(stats::LatencySummary {
            min: sorted[0] as f64 / 1e9,
            mean: sorted.iter().map(|&ns| u128::from(ns)).sum::<u128>() as f64 / len as f64 / 1e9,
            max: sorted[len - 1] as f64 / 1e9,
            percentiles: stats::PERCENTILES
                .map(|p| sorted[((p / 100.0 * len as f64) as usize).min(len - 1)] as f64 / 1e9),
        })
    };
    let expected_bits = bits(&expected);
    let workers: usize = std::env::var("SUMMARY_WORKERS").map_or(3, |s| s.parse().unwrap());
    assert!(workers > 0);
    for iteration in 0..iterations {
        let mut samples = stats::Stats::default();
        for w in 0..workers {
            let mut part = stats::Stats::default();
            // Different reservation sizes and uneven final chunks model worker boundaries.
            part.latencies_ns
                .reserve_first_chunk((w * 67 + 17).min(len / workers));
            for &ns in &original[w * len / workers..(w + 1) * len / workers] {
                part.latencies_ns.push(ns);
            }
            samples.merge(part);
        }
        assert_eq!(samples.latencies_ns.len(), len);
        LIVE.store(0, Relaxed);
        PEAK.store(0, Relaxed);
        ALLOCATIONS.store(0, Relaxed);
        BYTES.store(0, Relaxed);
        let cpu = cpu_ns();
        let wall = Instant::now();
        COUNT.store(true, Relaxed);
        let summary = measured_summary(&mut samples);
        COUNT.store(false, Relaxed);
        let wall = wall.elapsed().as_nanos();
        let cpu = cpu_ns() - cpu;
        let allocations = ALLOCATIONS.load(Relaxed);
        let allocated_bytes = BYTES.load(Relaxed);
        let peak_bytes = PEAK.load(Relaxed);
        assert!(peak_bytes >= 0);
        let summary_bits = bits(&summary);
        assert_eq!(summary_bits, expected_bits, "summary bits changed");
        // Check every call, including warmups: the next reset would otherwise
        // conceal corruption in all but the last call. This is outside timing.
        let mut observed = samples.latencies_ns.iter().copied().collect::<Vec<_>>();
        observed.sort_unstable();
        assert_eq!(observed, sorted, "sample multiset changed");
        if iteration >= warmups {
            println!(
                "{{\"pattern\":\"{pattern}\",\"len\":{len},\"seed\":{seed},\"input\":\"{input}\",\"iteration\":{},\"wall_ns\":{wall},\"cpu_ns\":{cpu},\"allocations\":{allocations},\"allocated_bytes\":{allocated_bytes},\"peak_bytes\":{peak_bytes},\"workers\":{workers},\"summary_bits\":{summary_bits:?}}}",
                iteration - warmups,
            );
        }
    }
}

fn generate(pattern: &str, len: usize, seed: u64) -> Vec<u64> {
    const BOUNDARIES: [u64; 10] = [
        0,
        1,
        (1 << 32) - 1,
        1 << 32,
        (1 << 32) + 1,
        (1 << 53) - 1,
        1 << 53,
        (1 << 53) + 1,
        u64::MAX - 1,
        u64::MAX,
    ];
    let mut state = seed;
    let mut samples: Vec<_> = (0..len)
        .map(|i| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            match pattern {
                "random" => state % 1_000_000_000,
                "duplicates" => state % 32 * 1000,
                "sorted" => i as u64,
                "reverse" => (len - i) as u64,
                "equal" => 123_456,
                "wide" => state,
                "wide-duplicates" => u64::MAX - state % 32,
                "wide-sorted" => u64::MAX - (len - 1 - i) as u64,
                "wide-reverse" => u64::MAX - i as u64,
                "wide-equal" => u64::MAX,
                "boundaries" => BOUNDARIES[i % BOUNDARIES.len()],
                "skewed" => {
                    if state.is_multiple_of(1000) {
                        state % 1_000_000_000
                    } else {
                        state % 1000
                    }
                }
                "runs" => (i % (len / 16).max(1)) as u64,
                "overfull" => 100_000 + state % 127,
                "narrow-outliers" | "misleading-narrow" => {
                    if state % 4 == 0 {
                        u64::MAX
                    } else {
                        100_000 + state % 127
                    }
                }
                _ => unreachable!("pattern was validated before generation"),
            }
        })
        .collect();
    if len >= 32768
        && matches!(
            pattern,
            "overfull" | "narrow-outliers" | "misleading-narrow"
        )
    {
        // Explicitly drive both rejected-histogram branches. The probe is
        // never a correctness assumption: even adversarial placements
        // must preserve all bits and the original multiset.
        let stride = len / 32;
        for i in 0..32 {
            let at = if i == 31 {
                len - 1
            } else {
                i * stride + (i * 257 + i * i * 31) % stride
            };
            samples[at] = if pattern == "overfull" && i % 5 == 0 {
                1_000_000_000 + i as u64 * 100_000_000
            } else {
                100_000 + (i * 53 % 127) as u64
            };
        }
        if pattern == "misleading-narrow" {
            let stride = len / 128;
            for i in 0..128 {
                samples[i * stride + (i * 67 + i * i * 17) % stride] =
                    100_000 + (i * 41 % 127) as u64;
            }
        }
    }
    samples
}
