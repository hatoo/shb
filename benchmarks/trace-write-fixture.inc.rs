pub fn fixture(n: usize, mut seed: u64, mode: &str, path: &Path) {
    let mut data = Data::default();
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
            scheduled: if mode == "unpaced" {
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
        if mode == "mixed" {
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
    let output = Output::new(path, 1).unwrap();
    *output.slots[0].lock().unwrap() = Some(data);
    let args = Args {
        http2: true,
        http3: false,
        rate: if mode == "unpaced" {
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
    println!(
        "{{\"cpu_ns\":{},\"wall_ns\":{},\"rows\":{},\"bytes\":{}}}",
        crate::cpu_ns() - cpu,
        wall.elapsed().as_nanos(),
        n,
        std::fs::metadata(path).unwrap().len()
    );
}
