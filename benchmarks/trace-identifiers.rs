//! Deterministic production Parquet export CPU fixture.
//! Generate trace-identifiers-production.rs by concatenating src/trace.rs and
//! trace-identifiers-fixture.inc.rs; see trace-identifiers.md.
//! Arguments: rows seed mode new-output-path [repetitions].
#![allow(dead_code)]
#[path = "../src/budget.rs"]
mod budget;
#[path = "../src/clock.rs"]
mod clock;
#[path = "../src/rate.rs"]
mod rate;
#[path = "../src"]
mod production {
    pub mod stats;
}
use production::stats;
#[path = "trace-identifiers-production.rs"]
mod trace;
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum LatencyFrom {
    Send,
    Scheduled,
}
pub struct Args {
    http2: bool,
    http3: bool,
    rate: Option<u64>,
    latency_from: LatencyFrom,
}
mod backend {
    use crate::clock::Instant;
    pub const WAIT_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(100);
    pub fn earlier(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
        match (a, b) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            _ => None,
        }
    }
}
mod shutdown {
    pub fn requested() -> bool {
        false
    }
}
fn cpu_ns() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut t) },
        0
    );
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

fn main() {
    let a: Vec<_> = std::env::args().collect();
    let n = a[1].parse().unwrap();
    let seed = a[2].parse().unwrap();
    let mode = &a[3];
    let output = &a[4];
    let reps: usize = a.get(5).map_or(1, |x| x.parse().unwrap());
    if reps == 1 {
        trace::fixture(n, seed, mode, std::path::Path::new(output));
    } else {
        for i in 0..reps {
            let name = format!("{output}.{i}");
            trace::fixture(n, seed, mode, std::path::Path::new(&name));
        }
    }
}
