//! Packet-number width selection and short-header assembly through production code.
#![allow(dead_code, unexpected_cfgs)]
#[path = "../src/quic"]
mod quic {
    pub mod header;
    pub mod packet;
    pub mod varint;
}
use quic::{header, packet};
use std::hint::black_box;
use std::time::Instant;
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
#[cfg(packet_number_baseline)]
fn build(out: &mut Vec<u8>, cid: &packet::ConnectionId, pn: u64, acked: Option<u64>, phase: bool) {
    let (truncated, len) = packet::encode_packet_number(pn, acked);
    header::put_short_header(out, cid, len, phase);
    out.extend_from_slice(&truncated.to_be_bytes()[8 - len..]);
}
#[cfg(not(packet_number_baseline))]
fn build(out: &mut Vec<u8>, cid: &packet::ConnectionId, pn: u64, acked: Option<u64>, phase: bool) {
    let len = packet::packet_number_len(pn, acked);
    header::put_short_header(out, cid, len, phase);
    header::put_packet_number(out, pn, len);
}
fn expected(cid: &packet::ConnectionId, pn: u64, acked: Option<u64>, phase: bool) -> Vec<u8> {
    let range = acked.map_or(pn + 1, |ack| 2 * (pn - ack));
    let width = (1..4).find(|n| range < 1u64 << (8 * n)).unwrap_or(4);
    let mut out = vec![0x40 | if phase { 4 } else { 0 } | (width - 1) as u8];
    out.extend_from_slice(cid.as_slice());
    out.extend((0..width).rev().map(|i| (pn >> (i * 8)) as u8));
    out
}
fn main() {
    let a: Vec<_> = std::env::args().collect();
    let mode = &a[1];
    let rounds = a[2].parse::<usize>().unwrap();
    let mut seed = a[3].parse::<u64>().unwrap();
    let cid = packet::ConnectionId::new(b"abcdefgh").unwrap();
    let n = 32768;
    let mut inputs = Vec::with_capacity(n);
    let mut oracle = Vec::with_capacity(n);
    let mut actual = Vec::with_capacity(n);
    for i in 0..n {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let width = match mode.as_str() {
            "pn1" => 1,
            "pn2" => 2,
            "pn3" => 3,
            "pn4" => 4,
            "mixed" | "initial" => i % 4 + 1,
            _ => panic!("mode"),
        };
        let gap = match width {
            1 => seed % 127 + 1,
            2 => 128 + seed % 32639,
            3 => 32768 + seed % 8355839,
            _ => 8388608 + seed % 1000000000,
        };
        let (pn, acked) = if mode == "initial" {
            (gap * 2 - 1, None)
        } else {
            (
                gap + (seed & 0x0fff_ffff_ffff_ffff),
                Some(seed & 0x0fff_ffff_ffff_ffff),
            )
        };
        let phase = i % 2 == 0;
        inputs.push((pn, acked, phase));
        oracle.push(expected(&cid, pn, acked, phase));
        actual.push(Vec::with_capacity(32));
    }
    for rep in 0..8 {
        let mut cpu = 0;
        let mut wall = 0;
        for _ in 0..if rep < 3 { rounds / 4 + 1 } else { rounds } {
            for out in &mut actual {
                out.clear()
            }
            let before = cpu_ns();
            let start = Instant::now();
            for (out, &(pn, acked, phase)) in actual.iter_mut().zip(&inputs) {
                build(
                    black_box(out),
                    black_box(&cid),
                    black_box(pn),
                    black_box(acked),
                    black_box(phase),
                );
            }
            cpu += cpu_ns() - before;
            wall += start.elapsed().as_nanos() as u64;
            assert_eq!(actual, oracle);
        }
        if rep >= 3 {
            println!(
                "{{\"cpu_ns\":{cpu},\"wall_ns\":{wall},\"packets\":{}}}",
                n * rounds
            );
        }
    }
}
