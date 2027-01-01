#![allow(dead_code)]
mod clock;
mod huffman;
mod inflight;
mod status;
mod http2 {
    pub mod conn;
    mod hpack;
    use super::clock::Instant;
    use conn::{Connection, Event, EventSink, RequestHeaders};
    use std::hint::black_box;
    #[derive(Default)]
    struct Sink {
        count: usize,
        digest: u64,
    }
    impl EventSink for Sink {
        fn push(&mut self, e: Event) {
            panic!("unexpected {e:?}")
        }
        fn end(&mut self, id: u32, status: u16, _: Instant) {
            assert_eq!(id, self.count as u32 * 2 + 1);
            assert_eq!(status, 200);
            self.count += 1;
            self.digest = self.digest.wrapping_add(id as u64 * status as u64);
        }
    }
    fn frame(out: &mut Vec<u8>, kind: u8, flags: u8, id: u32, payload: &[u8]) {
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
        out.extend_from_slice(&[kind, flags]);
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(payload);
    }
    fn tick() -> u64 {
        let mut t = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        assert_eq!(
            unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) },
            0
        );
        t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
    }
    pub fn replay(case: &str, frag: usize, cohorts: usize) -> (u64, usize, u64) {
        let mut c = Connection::<()>::with_table();
        c.set_status_events(false);
        c.initiate();
        c.take_output();
        c.feed(&[0, 0, 0, 4, 0, 0, 0, 0, 0], &mut Vec::new())
            .unwrap();
        c.take_output();
        let requests = 128usize;
        let headers = RequestHeaders::for_request(vec![0x82; 24], b"", requests);
        let mut sink = Sink::default();
        let mut payload = vec![0x88];
        let mut padded = vec![0u8; 8192];
        padded[0] = 7;
        if case == "long" || case == "mixed" {
            // Literal without indexing, indexed name content-type (31), non-Huffman length 8192.
            payload.extend_from_slice(&[0x0f, 16, 0x7f, 0x81, 0x3f]);
            payload.extend(std::iter::repeat_n(b'x', 8192));
        }
        let mut wire = Vec::new();
        let mut elapsed = 0;
        for cohort in 0..cohorts {
            c.start_batch(&headers, requests, requests as u64).unwrap();
            if let Some(out) = c.take_output() {
                c.recycle(out);
            }
            wire.clear();
            for req in 0..requests {
                let id = ((cohort * requests + req) * 2 + 1) as u32;
                match case {
                    "padded" => {
                        frame(&mut wire, 1, 4, id, &[0x88]);
                        frame(&mut wire, 0, 9, id, &padded);
                    }
                    "data" => {
                        frame(&mut wire, 1, 4, id, &[0x88]);
                        frame(&mut wire, 0, 1, id, &padded);
                    }
                    "long" => frame(&mut wire, 1, 5, id, &payload),
                    "mixed" if req % 16 == 0 => frame(&mut wire, 1, 5, id, &payload),
                    "pair" | "alternating" if case == "pair" || req & 1 == 0 => {
                        frame(&mut wire, 1, 4, id, &[0x88]);
                        frame(&mut wire, 0, 1, id, b"hello")
                    }
                    _ => frame(&mut wire, 1, 5, id, &[0x88]),
                }
            }
            let t = tick();
            for frag in black_box(&wire).chunks(frag) {
                c.feed(black_box(frag), &mut sink).unwrap();
            }
            elapsed += tick() - t;
        }
        assert_eq!(sink.count, cohorts * requests);
        (elapsed, sink.count, black_box(sink.digest))
    }
}
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;
fn main() {
    let a: Vec<_> = std::env::args().collect();
    let (ns, n, d) = http2::replay(&a[1], a[2].parse().unwrap(), a[3].parse().unwrap());
    println!("{ns} {n} {d}");
}
