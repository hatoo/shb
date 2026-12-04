//! Fixed HTTP/2 upload peer for repeated INITIAL_WINDOW_SIZE measurements.
//! Compile with rustc --edition=2024 -O -C lto=fat -C codegen-units=1.
//! Arguments: PORT STREAMS ROUNDS ENTRIES. See H2_SETTINGS_FOLD.md.
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;
fn frame(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes()[1..]);
    out.extend([kind, flags]);
    out.extend(stream.to_be_bytes());
    out.extend(data);
}
fn settings(out: &mut Vec<u8>, entries: &[(u16, u32)]) {
    let mut data = Vec::new();
    for (id, v) in entries {
        data.extend(id.to_be_bytes());
        data.extend(v.to_be_bytes());
    }
    frame(out, 4, 0, 0, &data);
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    let port: u16 = args[1].parse().unwrap();
    let count: usize = args[2].parse().unwrap();
    let rounds: usize = args[3].parse().unwrap();
    let entries: usize = args[4].parse().unwrap();
    assert!((101..=16384).contains(&count));
    assert!((1..=2048).contains(&entries));
    assert!(rounds > 0);
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    println!("listening");
    std::io::stdout().flush().unwrap();
    let (mut stream, _) = listener.accept().unwrap();
    stream.set_nodelay(true).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut out = Vec::new();
    settings(&mut out, &[(1, 0), (3, count as u32), (4, 0)]);
    frame(&mut out, 8, 0, 0, &(0x7fff_ffffu32 - 65535).to_be_bytes());
    stream.write_all(&out).unwrap();
    let mut preface = [0u8; 24];
    stream.read_exact(&mut preface).unwrap();
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    let changes: Vec<_> = (0..entries).map(|i| (4, 1 + (i % 2) as u32)).collect();
    let mut change_wire = Vec::new();
    settings(&mut change_wire, &changes);
    let mut pending = Vec::new();
    let mut buf = [0u8; 65536];
    let mut base = 1u32;
    let mut opened = 0;
    let mut bodies = vec![false; count];
    let mut ended = 0;
    let mut changed = false;
    let mut finished = 0;
    let mut acks = 0;
    let mut requests = 0;
    let mut body_bytes = 0;
    let mut responses = 0;
    let mut request_header_hash = 0xcbf29ce484222325u64;
    loop {
        let n = stream.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        pending.extend_from_slice(&buf[..n]);
        let mut offset = 0;
        while pending.len() - offset >= 9 {
            let h = &pending[offset..offset + 9];
            let len = ((h[0] as usize) << 16) | ((h[1] as usize) << 8) | h[2] as usize;
            assert!(len <= 16384);
            if pending.len() - offset < 9 + len {
                break;
            }
            let kind = h[3];
            let flags = h[4];
            let sid = u32::from_be_bytes(h[5..9].try_into().unwrap());
            let data = &pending[offset + 9..offset + 9 + len];
            match kind {
                4 => {
                    assert_eq!(sid, 0);
                    if flags & 1 != 0 {
                        assert!(data.is_empty());
                        acks += 1;
                    } else {
                        assert_eq!(data.len() % 6, 0);
                        let mut ack = Vec::new();
                        frame(&mut ack, 4, 1, 0, &[]);
                        stream.write_all(&ack).unwrap();
                    }
                }
                8 => {
                    assert_eq!(data.len(), 4);
                    assert_ne!(
                        u32::from_be_bytes(data.try_into().unwrap()) & 0x7fff_ffff,
                        0
                    );
                }
                1 => {
                    assert_eq!(flags, 4);
                    assert_eq!(sid, base + 2 * opened as u32);
                    assert!(opened < count);
                    assert!(!data.is_empty());
                    for &b in data {
                        request_header_hash =
                            (request_header_hash ^ u64::from(b)).wrapping_mul(0x100000001b3);
                    }
                    opened += 1;
                    requests += 1;
                }
                0 => {
                    assert_eq!(flags, 1);
                    assert_eq!(data, b"x");
                    assert!(sid >= base && (sid - base) % 2 == 0);
                    let index = ((sid - base) / 2) as usize;
                    assert!(index < opened);
                    assert!(!bodies[index]);
                    bodies[index] = true;
                    ended += 1;
                    body_bytes += 1;
                }
                7 => {
                    assert_eq!(sid, 0);
                    assert_eq!(data.len(), 8);
                    assert_eq!(&data[4..], &[0, 0, 0, 0]);
                    assert_eq!(finished, rounds);
                }
                _ => panic!("unexpected frame {kind}/{flags}/{sid}"),
            }
            offset += 9 + len;
        }
        pending.drain(..offset);
        if opened == count && !changed {
            stream.write_all(&change_wire).unwrap();
            changed = true;
        }
        if changed && ended == count {
            // Verify every byte and END_STREAM before returning any response.
            assert!(bodies.iter().all(|&v| v));
            out.clear();
            if finished + 1 < rounds {
                settings(&mut out, &[(4, 0)]);
                frame(&mut out, 8, 0, 0, &(count as u32).to_be_bytes());
            }
            for i in 0..count {
                let sid = base + 2 * i as u32;
                frame(&mut out, 1, 4, sid, &[0x88, 0x0f, 0x0d, 1, b'3']);
                frame(&mut out, 0, 1, sid, b"ok\n");
                responses += 1;
            }
            stream.write_all(&out).unwrap();
            finished += 1;
            base += 2 * count as u32;
            opened = 0;
            ended = 0;
            changed = false;
            bodies.fill(false);
        }
    }
    assert!(pending.is_empty());
    assert_eq!(finished, rounds);
    assert_eq!(opened, 0);
    assert_eq!(ended, 0);
    assert_eq!(requests, count * rounds);
    assert_eq!(responses, requests);
    assert_eq!(body_bytes, requests);
    // All change ACKs precede their body DATA; resets precede the next cohort.
    assert_eq!(acks, 2 * rounds);
    println!(
        "{{\"requests\":{requests},\"responses\":{responses},\"body_bytes\":{body_bytes},\"ends\":{body_bytes},\"settings_acks\":{acks},\"request_header_hash\":{request_header_hash},\"errors\":0}}"
    );
}
