pub fn fixture(n: usize, mut seed: u64, mode: &str, path: &Path) {
    let mut data = Data::default();
    if let Some(path) = std::env::var_os("TRACE_RECORDS") {
        // Fixed little-endian record fields, without Rust padding or derived
        // durations. Validate length and outcome/status domains before export.
        let bytes = std::fs::read(path).unwrap();
        assert_eq!(bytes.len(), n.checked_mul(75).unwrap());
        for row in bytes.as_chunks::<75>().0 {
            let word = |i: usize| u64::from_le_bytes(row[i * 8..i * 8 + 8].try_into().unwrap());
            let status = u16::from_le_bytes(row[72..74].try_into().unwrap());
            assert!(status <= 999);
            let outcomes = [
                Outcome::Success,
                Outcome::Error,
                Outcome::Timeout,
                Outcome::ConnectError,
                Outcome::Reset,
                Outcome::Rejected,
                Outcome::Unresolved,
                Outcome::Cancelled,
                Outcome::Aborted,
                Outcome::Queued,
            ];
            data.push(Record {
                id: word(0),
                connection: word(1),
                stream: word(2),
                generation: word(3),
                scheduled: word(4),
                admitted: word(5),
                start: word(6),
                end: word(7),
                observed: word(8),
                status,
                outcome: outcomes[usize::from(row[74])],
            });
        }
    } else {
        for i in 0..n as u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let scheduled = i * 1000;
            let admitted = scheduled + (seed % 100);
            let start = admitted + (seed % 1000);
            let end = start + 10000 + seed % 1000000;
            let mut record = Record {
                id: i,
                connection: i % 64,
                stream: i / 64 * 4,
                generation: (i / 8192) + 1,
                scheduled: if mode == "unpaced" || mode == "h1" {
                    MISSING
                } else {
                    scheduled
                },
                admitted,
                start,
                end,
                observed: end,
                status: 200,
                outcome: Outcome::Success,
            };
            if mode == "h1" {
                record.stream = 0;
                record.generation = 1;
            }
            if mode == "unique" {
                record.stream = i * 4;
                record.generation = i + 1;
            }
            if matches!(mode, "interleaved" | "mixed-reorder") {
                // IDs complete out of order among 64 connections and 4096
                // live streams. Generations vary but remain low-cardinality.
                record.connection = seed % 64;
                record.stream = ((i / 4096) * 4096 + seed.rotate_left(13) % 4096) * 4;
                record.generation = (seed >> 32) % 32;
            }
            if mode == "random-stream" {
                // Stress wide unsigned stream IDs and repeated random generations.
                record.stream = seed.rotate_left(7) & ((1 << 62) - 4);
                record.generation = seed.rotate_left(23) % 128;
            }
            if mode == "generation-random" {
                record.generation = seed % 64;
                record.stream = 0;
            }
            if mode == "mixed" || mode == "mixed-reorder" {
                match seed % 10 {
                    0 => {
                        record.outcome = Outcome::Queued;
                        record.connection = MISSING;
                        record.stream = MISSING;
                        record.generation = MISSING;
                        record.admitted = MISSING;
                        record.start = MISSING;
                        record.end = MISSING;
                        record.status = 0;
                    }
                    1 => {
                        record.outcome = Outcome::Unresolved;
                        record.end = MISSING;
                        record.status = 0;
                    }
                    2 => {
                        record.outcome = Outcome::ConnectError;
                        record.start = MISSING;
                        record.stream = MISSING;
                        record.status = 0;
                    }
                    3 => {
                        record.outcome = Outcome::Timeout;
                        record.status = 0;
                    }
                    4 => {
                        record.status = 503;
                    }
                    _ => {}
                }
            }
            if mode == "bursty" {
                // Batches with repeated clocks, IDs arriving in reverse order and
                // a small number of duration values spanning several orders.
                record.id = i / 64 * 64 + (63 - i % 64);
                let base = i / 64 * 10_000_000;
                record.scheduled = base;
                record.admitted = base + 100;
                record.start = base + [100, 1000, 1_000_000][seed as usize % 3];
                record.end = base + 2_000_000 + [100, 1000, 1_000_000][(seed >> 16) as usize % 3];
                record.observed = record.end;
            }
            if mode == "wide" {
                record.id = i;
                let a = seed & (u64::MAX - 1);
                let b = seed.rotate_left(29) & (u64::MAX - 1);
                record.scheduled = a.min(b);
                record.admitted = a.min(b);
                record.start = a.min(b);
                record.end = a.max(b);
                record.observed = record.end;
            }
            data.push(record);
        }
    }
    let output = Output::new(path, 1).unwrap();
    *output.slots[0].lock().unwrap() = Some(data);
    let args = Args {
        http2: mode != "h1" && mode != "h3-unpaced",
        http3: mode == "h3-unpaced",
        rate: if matches!(mode, "unpaced" | "h1" | "h3-unpaced") {
            None
        } else {
            Some(1000000)
        },
        latency_from: crate::LatencyFrom::Send,
    };
    let cpu = crate::cpu_ns();
    let wall = std::time::Instant::now();
    output
        .write(
            &args,
            UNIX_EPOCH + Duration::from_secs(1),
            Duration::from_secs(1),
            true,
        )
        .unwrap();
    let cpu = crate::cpu_ns() - cpu;
    let wall = wall.elapsed().as_nanos();
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) }, 0);
    println!(
        "{{\"cpu_ns\":{cpu},\"wall_ns\":{wall},\"rows\":{n},\"bytes\":{},\"rss_kib\":{}}}",
        std::fs::metadata(path).unwrap().len(),
        usage.ru_maxrss,
    );
}
