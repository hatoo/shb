//! Replay production QUIC frame decoding against an independent digest.
#![allow(dead_code)]
#[path = "../src/quic"]
mod quic {
    pub mod frame;
    pub mod packet;
    pub mod varint;
}
use quic::frame::{Frame, Iter};
use std::hint::black_box;
fn cpu() -> u64 {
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
fn digest(bytes: &[u8]) -> u64 {
    let mut out = 0u64;
    for frame in Iter::new(black_box(bytes)) {
        out = out.wrapping_mul(17).wrapping_add(match frame.unwrap() {
            Frame::Padding => 1,
            Frame::Ping => 2,
            Frame::Stream {
                id,
                offset,
                fin,
                data,
            } => {
                3 + id
                    + offset
                    + fin as u64
                    + data.len() as u64
                    + data.first().copied().unwrap_or(0) as u64
            }
            _ => panic!("unexpected"),
        });
    }
    out
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    let mode = &args[1];
    let rounds: usize = args[2].parse().unwrap();
    let mut seed: u64 = args[3].parse().unwrap();
    let mut corpus = Vec::new();
    let mut expected = 0u64;
    for i in 0..4096 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let n = match mode.as_str() {
            "none" => 0,
            "tiny" => 1 + (seed % 7) as usize,
            "long" => 1000 + (seed % 201) as usize,
            "mixed" => match i % 4 {
                0 => 0,
                1 => 1 + (seed % 7) as usize,
                2 => 8 + (seed % 64) as usize,
                _ => 1000 + (seed % 201) as usize,
            },
            _ => panic!(),
        };
        let id = (i % 16) * 4;
        let payload = (seed % 251 + 1) as u8;
        let mut b = vec![0x0b, id as u8, 1, payload];
        let mut d = 3 + id as u64 + 1 + 1 + payload as u64;
        b.resize(b.len() + n, 0);
        if n > 0 {
            d = d * 17 + 1;
        }
        if i % 2 == 0 {
            b.push(1);
            d = d * 17 + 2;
        }
        assert_eq!(digest(&b), d);
        expected = expected.wrapping_add(d);
        corpus.push(b);
    }
    for i in 0..8 {
        let rounds = if i < 3 { rounds / 4 + 1 } else { rounds };
        let start = cpu();
        let mut sum = 0u64;
        for _ in 0..rounds {
            for b in &corpus {
                sum = sum.wrapping_add(black_box(digest(b)));
            }
        }
        let elapsed = cpu() - start;
        assert_eq!(sum, expected.wrapping_mul(rounds as u64));
        if i >= 3 {
            println!(
                "{{\"cpu_ns\":{elapsed},\"packets\":{}}}",
                rounds * corpus.len()
            );
        }
    }
}
