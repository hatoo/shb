use super::*;
use parquet::file::reader::{FileReader, SerializedFileReader};
use parquet::record::Field;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

type Row = HashMap<String, Field>;
struct TraceFile(PathBuf);
impl TraceFile {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self(std::env::temp_dir().join(format!(
            "shb-trace-{}-{}.parquet",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )))
    }
    fn rows(&self) -> Vec<Row> {
        let reader = SerializedFileReader::new(std::fs::File::open(&self.0).unwrap()).unwrap();
        assert!(
            reader
                .metadata()
                .file_metadata()
                .key_value_metadata()
                .unwrap()
                .iter()
                .any(|m| m.key == "shb.trace.version" && m.value.as_deref() == Some("1"))
        );
        reader
            .get_row_iter(None)
            .unwrap()
            .map(|r| {
                r.unwrap()
                    .get_column_iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            })
            .collect()
    }
}
impl Drop for TraceFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
fn number(row: &Row, name: &str) -> Option<u64> {
    match &row[name] {
        Field::ULong(n) => Some(*n),
        Field::Null => None,
        other => panic!("{name}: {other:?}"),
    }
}
fn outcome(row: &Row) -> &str {
    match &row["outcome"] {
        Field::Str(s) => s,
        other => panic!("{other:?}"),
    }
}
fn targets() -> Vec<(Vec<&'static str>, String)> {
    let (tcp, _) = server_addrs();
    vec![
        (vec![], format!("http://{tcp}/")),
        (vec!["--http2"], format!("http://{tcp}/")),
        (vec!["--http3"], format!("https://{}/", h3_server_addr())),
    ]
}
fn run(proto: &[&str], url: &str, extra: &[&str]) -> (serde_json::Value, Vec<Row>) {
    let file = TraceFile::new();
    let mut args = proto.to_vec();
    let mut i = 0;
    while i < extra.len() {
        if proto.is_empty() && extra[i] == "-p" {
            i += 2;
            continue;
        }
        args.push(extra[i]);
        i += 1;
    }
    args.extend_from_slice(&["--request-trace", file.0.to_str().unwrap(), url]);
    let report = shb_json(&args);
    let rows = file.rows();
    let unique: HashSet<_> = rows
        .iter()
        .map(|r| (number(r, "worker_id"), number(r, "request_id")))
        .collect();
    assert_eq!(unique.len(), rows.len(), "duplicate request IDs");
    (report, rows)
}

#[test]
fn trace_successes_have_clocks_ids_and_derived_latencies_for_all_protocols() {
    for (proto, url) in targets() {
        for origin in [None, Some("send"), Some("scheduled")] {
            let paced = origin.is_some();
            let mut args = vec!["-n", "37", "-c", "5", "-t", "3", "-p", "2"];
            if let Some(origin) = origin {
                args.extend_from_slice(&["--rate", "1000", "--latency-from", origin]);
            }
            let (report, rows) = run(&proto, &url, &args);
            assert_all_ok(&report, 37, "200");
            assert_eq!(rows.len(), 37, "{proto:?} paced={paced}");
            let latency_column = if origin == Some("scheduled") {
                "scheduled_latency_ns"
            } else {
                "latency_ns"
            };
            let mean = rows
                .iter()
                .map(|r| number(r, latency_column).unwrap() as f64)
                .sum::<f64>()
                / 37.0
                / 1e9;
            assert!(
                (mean - report["latencySeconds"]["mean"].as_f64().unwrap()).abs() <= 2e-9,
                "trace and summary must share their completion clock: {proto:?} {origin:?}"
            );
            for r in &rows {
                assert_eq!(outcome(r), "success");
                assert_eq!(number(r, "status"), Some(200));
                assert!(number(r, "connection_slot").is_some());
                assert!(number(r, "connection_generation").is_some());
                let start = number(r, "start_ns").unwrap();
                let end = number(r, "end_ns").unwrap();
                assert!(number(r, "admitted_ns").unwrap() <= start);
                assert!(start <= end);
                assert_eq!(number(r, "latency_ns"), Some(end - start));
                assert_eq!(number(r, "observed_ns"), Some(end));
                if paced {
                    let scheduled = number(r, "scheduled_ns").unwrap();
                    assert!(scheduled <= start);
                    assert_eq!(number(r, "scheduled_latency_ns"), Some(end - scheduled));
                    assert_eq!(number(r, "queue_ns"), Some(start - scheduled));
                } else {
                    assert_eq!(number(r, "scheduled_ns"), None);
                    assert_eq!(number(r, "queue_ns"), None);
                }
            }
        }
    }
}

#[test]
fn trace_connection_failures_do_not_invent_send_timestamps() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    drop(listener);
    for proto in [&[][..], &["--http2"][..]] {
        for paced in [false, true] {
            let mut args = vec!["-n", "3", "-c", "5", "-t", "1"];
            if paced {
                args.extend_from_slice(&["--rate", "100"]);
            }
            let (report, rows) = run(proto, &url, &args);
            assert_eq!(report["requests"]["errors"], 3);
            assert_eq!(rows.len(), 3);
            for r in &rows {
                assert_eq!(outcome(r), "connect_error");
                assert_eq!(number(r, "start_ns"), None);
                assert_eq!(number(r, "latency_ns"), None);
                assert!(number(r, "end_ns").is_some());
            }
        }
    }
}

#[test]
fn trace_timeouts_are_terminal_failures_with_start_times() {
    for (proto, url) in targets() {
        let (report, rows) = run(
            &proto,
            &url,
            &[
                "-n",
                "3",
                "-c",
                "1",
                "-t",
                "1",
                "-p",
                "1",
                "--rate",
                "100",
                "--timeout",
                "30ms",
                "-H",
                "x-rate-test-delay-ms: 5000",
            ],
        );
        assert_eq!(report["requests"]["errors"], 3);
        assert_eq!(rows.len(), 3);
        for r in &rows {
            assert_eq!(outcome(r), "timeout", "{proto:?} {r:?}");
            assert!(number(r, "start_ns").is_some());
            assert!(number(r, "end_ns").unwrap() >= number(r, "start_ns").unwrap());
        }
    }
}

#[test]
fn trace_preserves_queued_and_unresolved_arrivals_at_the_drain_bound() {
    for (proto, url) in targets() {
        let (report, rows) = run(
            &proto,
            &url,
            &[
                "-z",
                "100ms",
                "--drain-timeout",
                "30ms",
                "--rate",
                "1000",
                "-c",
                "1",
                "-t",
                "1",
                "-p",
                "1",
                "-H",
                "x-rate-test-delay-ms: 5000",
            ],
        );
        assert_eq!(
            rows.len() as u64,
            report["rate"]["scheduled"].as_u64().unwrap()
        );
        let queued = rows.iter().filter(|r| outcome(r) == "queued").count();
        assert_eq!(
            queued as u64,
            report["rate"]["queuedAtExit"].as_u64().unwrap()
        );
        assert!(queued > 0);
        for r in &rows {
            assert!(matches!(outcome(r), "queued" | "unresolved"), "{r:?}");
            assert_eq!(number(r, "end_ns"), None);
            assert_eq!(number(r, "latency_ns"), None);
            if outcome(r) == "queued" {
                assert_eq!(number(r, "start_ns"), None);
                assert_eq!(number(r, "connection_slot"), None);
            }
        }
    }
}

#[test]
fn trace_never_overwrites_an_existing_destination() {
    let file = TraceFile::new();
    std::fs::write(&file.0, b"keep this data").unwrap();
    let error = shb_fail(&[
        "--request-trace",
        file.0.to_str().unwrap(),
        "http://127.0.0.1:9/",
    ]);
    assert!(error.contains("create request trace"), "{error}");
    assert_eq!(std::fs::read(&file.0).unwrap(), b"keep this data");
}

#[test]
fn trace_h1_keeps_partial_status_but_never_inherits_a_previous_response() {
    use std::io::{Read, Write};
    use std::time::Duration;
    for partial in [false, true] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            for request in 0..2 {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    socket.read_exact(&mut byte).unwrap();
                    head.push(byte[0]);
                }
                if request == 0 {
                    socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .unwrap();
                } else if partial {
                    socket
                        .write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 2\r\n\r\na")
                        .unwrap();
                }
            }
            // Keep the socket open until the client's response timeout.
            socket.read_to_end(&mut Vec::new()).unwrap();
        });
        let (report, rows) = run(
            &[],
            &format!("http://{addr}/"),
            &["-n", "2", "-c", "1", "-t", "1", "--timeout", "100ms"],
        );
        peer.join().unwrap();
        assert_eq!(report["requests"]["ok"], 1);
        assert_eq!(report["requests"]["errors"], 1);
        assert_eq!(rows.len(), 2);
        let failed = rows.iter().find(|r| outcome(r) == "timeout").unwrap();
        assert_eq!(number(failed, "status"), partial.then_some(503));
        assert!(number(failed, "start_ns").is_some());
    }
}

#[test]
fn trace_empty_runs_and_chunk_boundaries_make_readable_parquet() {
    for (proto, url) in targets() {
        let (_, rows) = run(&proto, &url, &["-n", "0", "-t", "1", "-c", "1"]);
        assert!(rows.is_empty());
    }
    let (tcp, _) = server_addrs();
    let (report, rows) = run(
        &["--http2"],
        &format!("http://{tcp}/"),
        &["-n", "8193", "-t", "1", "-c", "4", "-p", "16"],
    );
    assert_all_ok(&report, 8193, "200");
    assert_eq!(rows.len(), 8193);
    assert!(rows.iter().all(|r| outcome(r) == "success"));
}

#[test]
fn trace_sigint_flushes_pending_records_only_after_measurement() {
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    for (proto, url) in targets() {
        for paced in [false, true] {
            let file = TraceFile::new();
            let mut command = Command::new(env!("CARGO_BIN_EXE_shb"));
            command
                .args(&proto)
                .args([
                    "-j",
                    "-n",
                    "1000",
                    "-c",
                    "1",
                    "-t",
                    "1",
                    "-H",
                    "x-rate-test-delay-ms: 5000",
                    "--request-trace",
                ])
                .arg(&file.0)
                .arg(&url)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if paced {
                command.args(["--rate", "100"]);
            }
            let mut child = command.spawn().unwrap();
            std::thread::sleep(Duration::from_millis(300));
            assert!(child.try_wait().unwrap().is_none());
            // Reserving the destination is the only pre-run file operation.
            assert_eq!(std::fs::metadata(&file.0).unwrap().len(), 0);
            assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGINT) }, 0);
            let limit = Instant::now() + Duration::from_secs(5);
            while child.try_wait().unwrap().is_none() {
                if Instant::now() >= limit {
                    child.kill().unwrap();
                    panic!(
                        "trace shutdown stalled: {:?}",
                        child.wait_with_output().unwrap()
                    );
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let output = child.wait_with_output().unwrap();
            assert!(output.status.success(), "{output:?}");
            let rows = file.rows();
            assert!(!rows.is_empty());
            assert!(rows.iter().any(|r| outcome(r) == "cancelled"));
            for r in &rows {
                assert!(matches!(outcome(r), "cancelled" | "queued"), "{r:?}");
                assert_eq!(number(r, "end_ns"), None);
            }
        }
    }
}
