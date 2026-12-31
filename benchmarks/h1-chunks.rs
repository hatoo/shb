//! Replay exact HTTP/1 framing fixtures through the production parser.
use std::{hint::black_box, time::Instant};
#[allow(dead_code)]
#[path = "../src/http1/parse.rs"]
mod parse;
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;
pub fn is_informational(status: u16) -> bool {
    (100..200).contains(&status)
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
fn fixture(name: &str) -> Vec<u8> {
    if let Some((sizes, extension, trailers)) = match name {
        "many" => Some((vec![13; 32], "", false)),
        "twohex" => Some((vec![31, 255, 66, 19, 17, 64, 128, 250], "", false)),
        "mixed" => Some((vec![1, 10, 31, 255, 5, 4096, 9, 64], ";a=xyz", true)),
        "big" => Some((vec![4096; 4], "", false)),
        "extensions" => Some((vec![1; 13], ";ext=abc", true)),
        "empty" => Some((vec![], "", false)),
        "line" => Some((
            vec![1],
            ";ext=abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz",
            true,
        )),
        _ => None,
    } {
        let mut wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for (i, size) in sizes.into_iter().enumerate() {
            let hex = if i % 2 == 0 {
                format!("{size:x}")
            } else {
                format!("{size:X}")
            };
            wire.extend_from_slice(hex.as_bytes());
            wire.extend_from_slice(extension.as_bytes());
            wire.extend_from_slice(b"\r\n");
            wire.extend(std::iter::repeat_n(b'x', size));
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n");
        if trailers {
            wire.extend_from_slice(b"X-Trailer: y\r\n");
        }
        wire.extend_from_slice(b"\r\n");
        return wire;
    }
    let wire=match name {
 "ordinary"=>b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nhello, world!".as_slice(),
 "nginx"=>b"HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: Wed, 30 Dec 2026 19:40:00 GMT\r\nContent-Type: text/plain\r\nContent-Length: 13\r\nConnection: keep-alive\r\n\r\nhello, world!",
 "chunked"=>b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\nd\r\nhello, world!\r\n0\r\n\r\n",
 "tokens"=>b"HTTP/1.1 200 OK\r\ncOnTeNt-TyPe: text/plain\r\nTrAnSfEr-EnCoDiNg: gzip; p=\"a,b\", \t ChUnKeD \t\r\nCoNnEcTiOn: Upgrade, \t KeEp-AlIvE, TE\r\n\r\nd\r\nhello, world!\r\n0\r\n\r\n",
 "ignored"=>b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Disposition: inline\r\nContent-Security-Policy: default-src 'self'\r\nCache-Control: no-cache\r\nConnection-Token: text\r\nTransfer-Encoding-Info: text\r\nTrailer: text\r\nContent-Length: 13\r\n\r\nhello, world!",
 "other"=>b"HTTP/1.1 200 OK\r\nX-Field: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\nContent-Length: 13\r\n\r\nhello, world!",
 _=>panic!("unknown fixture")};
    wire.to_vec()
}
#[inline(never)]
fn replay(p: &mut parse::Parser, wire: &[u8], receive: usize, n: usize) -> usize {
    let mut done = 0;
    for _ in 0..n {
        for chunk in wire.chunks(receive) {
            done += p.feed(black_box(chunk)).unwrap();
        }
    }
    black_box(done)
}
fn serve(addr: &str, name: &str) {
    use std::io::{BufRead, BufReader, Write};
    use std::{net::TcpListener, sync::Arc};
    let response = Arc::new(fixture(name));
    let listener = TcpListener::bind(addr).unwrap();
    println!(
        "{{\"port\":{},\"wire_bytes\":{}}}",
        listener.local_addr().unwrap().port(),
        response.len()
    );
    std::io::stdout().flush().unwrap();
    for stream in listener.incoming() {
        let stream = stream.unwrap();
        stream.set_nodelay(true).unwrap();
        let response = response.clone();
        std::thread::spawn(move || {
            let mut stream = BufReader::new(stream);
            let mut line = Vec::new();
            let mut requests = 0;
            loop {
                line.clear();
                match stream.read_until(b'\n', &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                };
                assert!(line.starts_with(b"GET / "));
                loop {
                    line.clear();
                    stream.read_until(b'\n', &mut line).unwrap();
                    if line == b"\r\n" {
                        break;
                    }
                    assert!(!line.is_empty());
                }
                if stream.get_mut().write_all(&response).is_err() {
                    break;
                }
                requests += 1;
            }
            eprintln!("{{\"served\":{requests}}}");
        });
    }
}
fn main() {
    let a: Vec<_> = std::env::args().collect();
    if a[1] == "serve" {
        serve(&a[2], &a[3]);
        return;
    }
    let name = &a[1];
    let receive = a[2].parse::<usize>().unwrap();
    let n = a[3].parse::<usize>().unwrap();
    let wire = fixture(name);
    let mut p = parse::Parser::new();
    for _ in 0..3 {
        assert_eq!(replay(&mut p, &wire, receive, n / 4), n / 4);
    }
    for _ in 0..5 {
        let cpu = cpu_ns();
        let wall = Instant::now();
        let done = replay(&mut p, &wire, receive, n);
        let wall = wall.elapsed().as_nanos();
        let cpu = cpu_ns() - cpu;
        assert_eq!(done, n);
        assert_eq!(p.status(), 200);
        assert!(p.keep_alive());
        assert!(!p.mark_eof());
        println!("{cpu},{wall},{done},{}", wire.len());
    }
}
