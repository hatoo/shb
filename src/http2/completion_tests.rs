//! Literal frame schedules and an independent request ledger exercise parser
//! notices together with worker accounting, without relying on event layout.

use super::*;
use std::collections::BTreeMap;

#[path = "goaway_tests.rs"]
mod goaway_tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Notice {
    Status(u32, u16),
    End(u32),
    Reset(u32),
    Retry(u32),
    Goaway,
}

struct Frame {
    bytes: Vec<u8>,
    notices: Vec<Notice>,
    fails: bool,
}

fn frame(kind: u8, flags: u8, id: u32, body: &[u8], notices: &[Notice]) -> Frame {
    let n = body.len();
    let mut bytes = vec![(n >> 16) as u8, (n >> 8) as u8, n as u8, kind, flags];
    bytes.extend_from_slice(&id.to_be_bytes());
    bytes.extend_from_slice(body);
    Frame {
        bytes,
        notices: notices.to_vec(),
        fails: false,
    }
}

fn notices(events: &[Event]) -> Vec<Notice> {
    let mut notices = Vec::new();
    for event in events {
        match *event {
            Event::Status { stream_id, status } => notices.push(Notice::Status(stream_id, status)),
            Event::End { stream_id, .. } => notices.push(Notice::End(stream_id)),
            Event::Reset { stream_id } => notices.push(Notice::Reset(stream_id)),
            Event::Unprocessed { stream_id } => notices.push(Notice::Retry(stream_id)),
            Event::Goaway => notices.push(Notice::Goaway),
        }
    }
    notices
}

/// A separate request ledger, driven by the fixture's semantic notices rather
/// than the parser's output or the worker's H2Ring representation.
struct Ledger {
    live: BTreeMap<u32, u16>,
    successes: Vec<(u32, u16)>,
    errors: u64,
    started: u64,
    held: u64,
    goaway: bool,
}

impl Ledger {
    fn apply(&mut self, notices: &[Notice]) {
        for &notice in notices {
            match notice {
                Notice::Status(id, status) => {
                    if let Some(old) = self.live.get_mut(&id) {
                        *old = status;
                    }
                }
                Notice::End(id) => match self.live.remove(&id) {
                    Some(0) => self.errors += 1,
                    Some(status) => {
                        self.successes.push((id, status));
                        self.started -= self.held;
                        self.held = 0;
                    }
                    None => {}
                },
                Notice::Reset(id) => self.errors += u64::from(self.live.remove(&id).is_some()),
                Notice::Retry(id) => {
                    if self.live.remove(&id).is_some() {
                        if self.successes.is_empty() {
                            self.held += 1;
                        } else {
                            self.started -= 1;
                        }
                    }
                }
                Notice::Goaway => self.goaway = true,
            }
        }
    }

    fn check(&self, conn: &mut Conn, stats: &Stats, started: u64) {
        assert_eq!(started, self.started);
        assert_eq!(conn.held, self.held);
        assert_eq!(conn.goaway, self.goaway);
        assert_eq!(conn.answered as usize, self.successes.len());
        assert_eq!(stats.completed as usize, self.successes.len());
        assert_eq!(stats.latencies_ns.len(), self.successes.len());
        assert_eq!(stats.errors, self.errors);
        assert_eq!(stats.connect_errors, 11);
        assert_eq!((stats.bytes_sent, stats.bytes_received), (37, 41));
        let mut counts = [0; 1000];
        for &(_, status) in &self.successes {
            counts[usize::from(status)] += 1;
        }
        assert_eq!(*stats.status_counts, counts);
        assert_eq!(conn.live(), self.live.len());
        for &id in self.live.keys() {
            assert!(conn.h2.as_mut().unwrap().open.get_mut(id.into()).is_some());
        }
    }
}

fn run_schedule(frames: &[Frame], cuts: &[usize]) {
    run_schedule_with_ids(frames, cuts, &[1, 3, 5, 7]);
}

fn run_schedule_with_ids(frames: &[Frame], cuts: &[usize], ids: &[u32]) {
    let mut conn = Conn::<Plaintext>::new();
    let mut protocol = Connection::new();
    protocol.initiate();
    protocol
        .feed(&frame(4, 0, 0, &[], &[]).bytes, &mut Vec::new())
        .unwrap();
    let mut starts = BTreeMap::new();
    for &id in ids {
        let start = Instant::now();
        assert_eq!(
            protocol.start_stream_with(&[0x82], b"", |_| start),
            Some(id)
        );
        starts.insert(id, start);
    }
    protocol.take_output();
    conn.h2 = Some(protocol);
    let mut stats = Stats {
        connect_errors: 11,
        bytes_sent: 37,
        bytes_received: 41,
        ..Stats::default()
    };
    let mut started = ids.len() as u64;
    let mut model = Ledger {
        live: ids.iter().map(|&id| (id, 0)).collect(),
        successes: Vec::new(),
        errors: 0,
        started,
        held: 0,
        goaway: false,
    };
    let wire: Vec<_> = frames.iter().flat_map(|f| &f.bytes).copied().collect();
    let mut frame_index = 0;
    let mut frame_end = frames[0].bytes.len();
    let mut events = Vec::new();
    let mut position = 0;
    for end in cuts.iter().copied().chain([wire.len()]) {
        events.clear();
        let fed = conn
            .h2
            .as_mut()
            .unwrap()
            .feed(&wire[position..end], &mut events);
        position = end;
        let mut expected = Vec::new();
        let mut failed = false;
        while frame_index < frames.len() && frame_end <= end {
            let f = &frames[frame_index];
            expected.extend_from_slice(&f.notices);
            failed = f.fails;
            frame_index += 1;
            if frame_index < frames.len() {
                frame_end += frames[frame_index].bytes.len();
            }
            if failed {
                break;
            }
        }
        assert_eq!(fed.is_err(), failed, "receive ending at {end}");
        assert_eq!(notices(&events), expected, "receive ending at {end}");
        let samples_before = model.successes.len();
        model.apply(&expected);
        let before = Instant::now();
        // Production processes parsed events even if a later frame failed.
        process_events_paced(
            &mut conn,
            &events,
            &mut stats,
            &mut started,
            true,
            &mut Unlimited,
            0,
        );
        let after = Instant::now();
        model.check(&mut conn, &stats, started);
        for &id in model.live.keys() {
            assert_eq!(
                conn.h2
                    .as_mut()
                    .unwrap()
                    .open
                    .get_mut(id.into())
                    .unwrap()
                    .start,
                starts[&id]
            );
        }
        for (index, &(id, _)) in model.successes.iter().enumerate().skip(samples_before) {
            let low = before.duration_since(starts[&id]).as_nanos() as u64;
            let high = after.duration_since(starts[&id]).as_nanos() as u64;
            assert!((low..=high).contains(stats.latencies_ns.iter().nth(index).unwrap()));
        }
        if failed {
            break;
        }
    }
    // A subsequent connection failure must count each still-owned request once.
    model.errors += model.live.len() as u64 + model.held;
    model.live.clear();
    model.held = 0;
    conn.fail_inflight(&mut stats);
    conn.fail_inflight(&mut stats);
    model.check(&mut conn, &stats, started);
}

#[test]
fn paced_completions_discard_only_failed_streams() {
    struct Discards(Vec<u64>);
    impl Pacer for Discards {
        const ENABLED: bool = true;

        fn discard(&mut self, _: usize, stream: u64) {
            self.0.push(stream);
        }
    }

    let mut pace = Discards(Vec::new());
    let mut stats = Stats::default();
    let mut started = 3;
    let events = [
        Event::End {
            stream_id: 1,
            status: 200,
            start: Instant::now(),
        },
        Event::Reset { stream_id: 3 },
        Event::Unprocessed { stream_id: 5 },
    ];
    process_events_paced(
        &mut Conn::<Plaintext>::new(),
        &events,
        &mut stats,
        &mut started,
        true,
        &mut pace,
        0,
    );
    assert_eq!(pace.0, [3, 5]);
    assert_eq!((stats.completed, stats.errors), (1, 2));
}

#[test]
fn completion_schedules_preserve_notices_accounting_and_samples_at_every_cut() {
    use Notice::*;
    let ok = || frame(1, 5, 1, &[0x88], &[Status(1, 200), End(1)]);
    let headers = || frame(1, 4, 1, &[0x88], &[Status(1, 200)]);
    let end = || frame(0, 1, 1, b"body", &[End(1)]);
    let trailer = || frame(1, 5, 1, &[0, 1, b'x', 1, b'y'], &[End(1)]);
    let interim = || frame(1, 4, 1, &[8, 3, b'1', b'0', b'3'], &[]);
    let mut bad_ping = frame(6, 0, 0, &[], &[]);
    bad_ping.fails = true;
    let mut bad_hpack = frame(1, 5, 3, &[0xff], &[]);
    bad_hpack.fails = true;
    let schedules = vec![
        vec![ok()],
        vec![headers(), frame(0, 0, 1, b"more", &[]), end()],
        vec![interim(), headers(), trailer()],
        vec![
            headers(),
            frame(1, 5, 3, &[0x8d], &[Status(3, 404), End(3)]),
            end(),
        ],
        vec![
            headers(),
            frame(1, 4, 3, &[0x8d], &[Status(3, 404)]),
            end(),
            frame(0, 1, 3, &[], &[End(3)]),
        ],
        vec![frame(0, 1, 1, b"body", &[Reset(1)])],
        vec![
            interim(),
            frame(1, 5, 1, &[0, 1, b'x', 1, b'y'], &[Reset(1)]),
        ],
        vec![
            headers(),
            frame(1, 4, 1, &[0x8d], &[Reset(1)]),
            frame(0, 1, 1, b"body", &[]),
        ],
        vec![
            ok(),
            frame(1, 5, 1, &[0x8d], &[]),
            frame(0, 1, 1, &[], &[]),
            frame(3, 0, 1, &[0; 4], &[]),
        ],
        vec![
            headers(),
            frame(3, 0, 1, &[0; 4], &[Reset(1)]),
            frame(0, 1, 1, &[], &[]),
        ],
        vec![
            frame(3, 0, 3, &[0, 0, 0, 7], &[Retry(3)]),
            ok(),
            frame(3, 0, 5, &[0, 0, 0, 7], &[Retry(5)]),
        ],
        vec![
            frame(
                7,
                0,
                0,
                &[0, 0, 0, 1, 0, 0, 0, 0],
                &[Retry(3), Retry(5), Retry(7), Goaway],
            ),
            ok(),
        ],
        vec![headers(), frame(6, 0, 0, b"12345678", &[]), end()],
        vec![
            frame(1, 1, 1, &[8, 3], &[]),
            frame(9, 0, 1, &[], &[]),
            frame(9, 4, 1, b"503", &[Status(1, 503), End(1)]),
        ],
        vec![
            ok(),
            bad_ping,
            frame(1, 5, 3, &[0x88], &[Status(3, 200), End(3)]),
        ],
        vec![ok(), bad_hpack],
    ];
    for (index, frames) in schedules.iter().enumerate() {
        let len: usize = frames.iter().map(|f| f.bytes.len()).sum();
        for cut in 0..=len {
            run_schedule(frames, &[cut]);
        }
        run_schedule(frames, &(0..=len).collect::<Vec<_>>());
        eprintln!(
            "completion schedule {index}: {} transport schedules",
            len + 2
        );
    }
}

#[test]
fn frame_completion_preserves_parallel_streams_refunds_and_latency_at_every_cut() {
    use Notice::*;
    let headers = || frame(1, 4, 1, b"\x88\x0f\x0d\x0213", &[Status(1, 200)]);
    let valid = || frame(1, 5, 3, &[0x88], &[Status(3, 200), End(3)]);
    let short = || frame(0, 1, 1, b"short", &[End(1)]);
    let schedules = [
        vec![headers(), short(), valid()],
        vec![frame(0, 1, 1, b"before headers", &[Reset(1)]), valid()],
        vec![
            headers(),
            frame(0, 0, 1, b"hello", &[]),
            valid(),
            frame(0, 1, 1, b" world!!", &[End(1)]),
        ],
        vec![
            headers(),
            frame(0, 1, 1, b"hello world!!!", &[End(1)]),
            valid(),
        ],
        vec![
            headers(),
            frame(3, 0, 5, &[0, 0, 0, 7], &[Retry(5)]),
            short(),
            valid(),
        ],
        vec![
            headers(),
            frame(3, 0, 1, &[0, 0, 0, 7], &[Retry(1)]),
            frame(0, 1, 1, b"short", &[]),
            valid(),
        ],
        vec![
            headers(),
            frame(3, 0, 1, &[0; 4], &[Reset(1)]),
            frame(0, 1, 1, b"short", &[]),
            valid(),
        ],
        vec![
            headers(),
            short(),
            frame(
                7,
                0,
                0,
                &[0, 0, 0, 3, 0, 0, 0, 0],
                &[Retry(5), Retry(7), Goaway],
            ),
            valid(),
        ],
        vec![
            headers(),
            short(),
            frame(3, 0, 1, &[0, 0, 0, 7], &[]),
            valid(),
        ],
        // No END_STREAM: exact content alone must not record a success.
        vec![headers(), frame(0, 0, 1, b"hello world!!", &[]), valid()],
    ];
    for frames in &schedules {
        let len = frames.iter().map(|f| f.bytes.len()).sum();
        for cut in 0..=len {
            run_schedule(frames, &[cut]);
        }
        run_schedule(frames, &(0..=len).collect::<Vec<_>>());
    }
}

#[test]
fn direct_completions_share_a_timestamp_and_survive_a_later_parse_error() {
    let mut h2 = Connection::new();
    h2.initiate();
    h2.set_status_events(false);
    let mut events = Vec::new();
    h2.feed(&frame(4, 0, 0, &[], &[]).bytes, &mut events)
        .unwrap();
    let start = Instant::now();
    for id in [1, 3, 5] {
        assert_eq!(h2.start_stream_with(&[0x82], b"", |_| start), Some(id));
    }
    let mut stats = Stats::default();
    let mut direct = Direct {
        stats: &mut stats,
        events: &mut events,
        batch: ResponseBatch::default(),
    };
    // A paired response, a refused stream, then headers with END_STREAM.
    let wire = [
        frame(1, 4, 1, &[0x88], &[]).bytes,
        frame(0, 1, 1, b"body", &[]).bytes,
        frame(3, 0, 3, &7u32.to_be_bytes(), &[]).bytes,
    ]
    .concat();
    h2.feed(&wire, &mut direct).unwrap();
    let first = direct.batch.completion_time();
    let tail = [
        frame(1, 5, 5, &[0x8d], &[]).bytes,
        frame(6, 0, 0, &[], &[]).bytes,
    ]
    .concat();
    // TLS can deliver several plaintext slices from a single receive.
    assert!(h2.feed(&tail, &mut direct).is_err());
    assert!(direct.batch.completion_time() == first);
    drop(direct);
    assert_eq!(events, [Event::Unprocessed { stream_id: 3 }]);
    assert_eq!(stats.completed, 2);
    assert_eq!((stats.status_counts[200], stats.status_counts[404]), (1, 1));
    let elapsed = first.duration_since(start).as_nanos() as u64;
    assert_eq!(
        stats.latencies_ns.iter().copied().collect::<Vec<_>>(),
        [elapsed; 2]
    );
}

#[test]
fn direct_completions_preserve_samples_across_start_time_changes() {
    use conn::EventSink;

    let mut stats = Stats::default();
    let mut events = Vec::new();
    let mut direct = Direct {
        stats: &mut stats,
        events: &mut events,
        batch: ResponseBatch::default(),
    };
    let a = Instant::now();
    let b = Instant::ZERO;
    let starts = [a, a, b, b, a];
    for (i, start) in starts.into_iter().enumerate() {
        direct.end(2 * i as u32 + 1, 200, start);
    }
    let end = direct.batch.completion_time();
    drop(direct);
    let expected = starts.map(|start| end.duration_since(start).as_nanos() as u64);
    assert_eq!(stats.completed, 5);
    assert_eq!(stats.status_counts[200], 5);
    assert!(stats.latencies_ns.iter().copied().eq(expected));
}
