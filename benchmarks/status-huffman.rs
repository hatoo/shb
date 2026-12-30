//! Measures only literal status-value decoding from production HPACK/QPACK code.
#[path = "../src/status.rs"]
mod status;
use std::{hint::black_box, time::Instant};

fn encode(n: u16) -> ([u8; 3], usize) {
    let mut bits = 0u32;
    let mut len = 0u32;
    for d in [n / 100, n / 10 % 10, n % 10] {
        let (code, width) = if d <= 2 {
            (u32::from(d), 5)
        } else {
            (u32::from(d) + 22, 6)
        };
        bits = (bits << width) | code;
        len += width;
    }
    let padding = (8 - len % 8) % 8;
    bits = (bits << padding) | ((1 << padding) - 1);
    let bytes = bits.to_be_bytes();
    if len + padding == 16 {
        ([bytes[2], bytes[3], 0], 2)
    } else {
        ([bytes[1], bytes[2], bytes[3]], 3)
    }
}

fn run(samples: &[([u8; 3], usize)], huffman: bool) -> (f64, u64) {
    let started = Instant::now();
    let mut sum = 0u64;
    for _ in 0..1200 {
        for (bytes, len) in samples {
            sum += u64::from(black_box(
                status::status_value(black_box(&bytes[..*len]), black_box(huffman)).unwrap(),
            ));
        }
    }
    (
        started.elapsed().as_secs_f64() * 1e9 / (1200 * samples.len()) as f64,
        black_box(sum),
    )
}

fn main() {
    let mixed: Vec<_> = (0..4096).map(|i| ((i * 971 + 13) % 1000) as u16).collect();
    let codes = [
        200, 201, 202, 204, 206, 301, 302, 304, 400, 401, 403, 404, 418, 429, 500, 502, 503,
    ];
    let common: Vec<_> = (0..4096).map(|i| codes[(i * 13) % codes.len()]).collect();
    for (label, values, huffman) in [
        ("mixed-huffman", &mixed, true),
        ("common-huffman", &common, true),
        ("plain-control", &mixed, false),
    ] {
        let samples: Vec<_> = values
            .iter()
            .map(|&n| {
                if huffman {
                    encode(n)
                } else {
                    (
                        [
                            b'0' + (n / 100) as u8,
                            b'0' + (n / 10 % 10) as u8,
                            b'0' + (n % 10) as u8,
                        ],
                        3,
                    )
                }
            })
            .collect();
        let expected = values.iter().map(|&n| u64::from(n)).sum::<u64>() * 1200;
        for _ in 0..2 {
            assert_eq!(run(&samples, huffman).1, expected);
        }
        let (ns, sum) = run(&samples, huffman);
        assert_eq!(sum, expected);
        println!("{label},{ns:.4},{sum}");
    }
}
