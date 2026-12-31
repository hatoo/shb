//! Replay production receive reassembly with exact byte delivery and terminal size.
//! Arguments: case pending-fragments iterations.
#![allow(dead_code)]
#[path = "../src/quic/stream.rs"]
mod stream;
use std::hint::black_box;
use stream::RecvStream;
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;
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
fn run(case: &str, n: usize, iters: usize) -> (f64, f64) {
    let width = 64;
    let len = if case == "duplicate" {
        16 * width
    } else {
        (n + 1) * width
    };
    let body: Vec<u8> = (0..len).map(|i| (i * 31 + i / 7) as u8).collect();
    let mut spans: Vec<(usize, usize)> = (1..=n).map(|i| (i * width, (i + 1) * width)).collect();
    match case {
        "ordered" | "direct" | "gap" | "interleave" => {}
        "reverse" => spans.reverse(),
        "duplicate" => spans = vec![(width, body.len()); n],
        "overlap" => {
            spans = (1..=n)
                .map(|i| (i * width, ((i + 2) * width).min(body.len())))
                .collect();
            spans.reverse();
        }
        "staged" => {
            spans = (1..=n)
                .step_by(2)
                .map(|i| (i * width, (i + 1) * width))
                .collect();
        }
        _ => panic!("unknown case"),
    }
    let mut drain_cpu = 0;
    let start = cpu_ns();
    for _ in 0..iters {
        let mut r = RecvStream::new(body.len() as u64);
        let mut delivered = 0;
        if case == "ordered" || case == "direct" {
            for i in 0..=n {
                let data = &body[i * width..(i + 1) * width];
                if case == "direct" {
                    r.push_direct((i * width) as u64, black_box(data), i == n, u64::MAX, |b| {
                        assert_eq!(b, &body[delivered..delivered + b.len()]);
                        delivered += b.len();
                        true
                    })
                    .unwrap();
                } else {
                    r.push((i * width) as u64, black_box(data), i == n).unwrap();
                }
            }
        } else if case == "interleave" {
            assert_eq!((n + 1) % 8, 0);
            for base in (0..=n).step_by(8) {
                let t = cpu_ns();
                for off in [1, 3, 5, 0, 7, 2, 4, 6] {
                    let i = base + off;
                    r.push(
                        (i * width) as u64,
                        black_box(&body[i * width..(i + 1) * width]),
                        i == n,
                    )
                    .unwrap();
                }
                drain_cpu += cpu_ns() - t;
            }
        } else {
            for &(lo, hi) in &spans {
                r.push(lo as u64, black_box(&body[lo..hi]), hi == body.len())
                    .unwrap();
            }
            let t = cpu_ns();
            if case == "staged" {
                for i in (0..=n).step_by(2) {
                    r.push(
                        (i * width) as u64,
                        black_box(&body[i * width..(i + 1) * width]),
                        i == n,
                    )
                    .unwrap();
                }
            } else {
                assert_eq!(r.push(0, black_box(&body[..width]), false).unwrap(), 0);
            }
            drain_cpu += cpu_ns() - t;
        }
        r.consume(|data| {
            assert_eq!(black_box(data), &body[delivered..]);
            delivered += data.len();
            Ok(())
        })
        .unwrap();
        assert_eq!(delivered, body.len());
        assert!(r.is_finished());
        black_box(&r);
    }
    let total = cpu_ns() - start;
    (drain_cpu as f64 / iters as f64, total as f64 / iters as f64)
}
fn main() {
    let a: Vec<_> = std::env::args().collect();
    let n = a[2].parse().unwrap();
    let iters = a[3].parse().unwrap();
    for _ in 0..3 {
        black_box(run(&a[1], n, iters));
    }
    for _ in 0..5 {
        let (a, b) = run(&a[1], n, iters);
        println!("{a:.5},{b:.5}");
    }
}
