//! CPU time of production traced request callbacks with single-stream storage.
//! Arguments: connections parallel forward|reverse [requests]. See trace-active.md.
//! Only the unused CLI/backend/shutdown surfaces are stubbed; actual Traced,
//! Pacer, Stats, clock and sample storage are used, with mimalloc.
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
#[path = "../src/trace.rs"]
mod trace;
use rate::Pacer;
use std::hint::black_box;
use std::sync::{Arc, Mutex};
use std::time::Duration;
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
fn run<A: trace::Active>(
    conns: usize,
    parallel: usize,
    requests: usize,
    reverse: bool,
) -> (f64, f64) {
    let slot = Arc::new(Mutex::new(None));
    let epoch = clock::Instant::now();
    let mut paced = trace::Traced::<_, A>::new(rate::Unlimited, epoch, slot.clone(), conns);
    let mut stats = stats::Stats::default();
    let mut complete_cpu = 0;
    let total_start = cpu_ns();
    let batch = conns * parallel;
    for i in 0..requests / batch {
        let actual = epoch + Duration::from_nanos(i as u64);
        for c in 0..conns {
            for s in 0..parallel {
                let id = if parallel == 1 {
                    0
                } else {
                    (i * parallel + s) * 4
                };
                paced.claim(black_box(c), black_box(id as u64));
                paced.trace_start(c, id as u64, actual, 1);
                paced.trace_status(c, id as u64, 200);
            }
        }
        let start = cpu_ns();
        for c in 0..conns {
            for s in 0..parallel {
                let j = if reverse { parallel - s - 1 } else { s };
                let id = if parallel == 1 {
                    0
                } else {
                    (i * parallel + j) * 4
                };
                paced.record(
                    &mut stats,
                    black_box(200),
                    black_box(actual),
                    black_box(c),
                    black_box(id as u64),
                );
            }
        }
        complete_cpu += cpu_ns() - start;
    }
    let cpu = cpu_ns() - total_start;
    assert_eq!(stats.completed, requests as u64);
    assert_eq!(stats.latencies_ns.len(), requests);
    assert_eq!(stats.status_counts[200], requests as u64);
    paced.finish(&mut stats);
    drop(paced);
    assert!(slot.lock().unwrap().is_some());
    (
        complete_cpu as f64 / requests as f64,
        cpu as f64 / requests as f64,
    )
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    let conns = args[1].parse::<usize>().unwrap();
    let p = args[2].parse::<usize>().unwrap();
    let reverse = args[3] == "reverse";
    let requested = args.get(4).map_or(524288, |s| s.parse().unwrap());
    let n = conns * p * (requested / (conns * p));
    let run = if p == 1 {
        run::<trace::SingleActive>
    } else {
        run::<trace::MultiActive>
    };
    for _ in 0..3 {
        let _ = run(conns, p, n, reverse);
    }
    for _ in 0..5 {
        let (a, b) = run(conns, p, n, reverse);
        println!("{a:.5},{b:.5}");
    }
}
