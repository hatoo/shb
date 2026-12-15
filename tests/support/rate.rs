use super::*;

fn targets() -> Vec<(Vec<&'static str>, String)> {
    let (tcp, _) = server_addrs();
    let udp = h3_server_addr();
    vec![
        (vec![], format!("http://{tcp}/")),
        (vec!["--http2"], format!("http://{tcp}/")),
        (vec!["--http3"], format!("https://{udp}/")),
    ]
}

fn run(proto: &[&str], url: &str, extra: &[&str]) -> serde_json::Value {
    let mut args = proto.to_vec();
    args.extend_from_slice(extra);
    args.push(url);
    shb_json(&args)
}

#[test]
fn duration_cutoff_and_drain_apply_to_every_protocol() {
    for (proto, url) in targets() {
        for rate in [false, true] {
            for drain in [false, true] {
                let mut args = vec![
                    "-z",
                    "250ms",
                    "-c",
                    "1",
                    "-t",
                    "1",
                    "-H",
                    "x-rate-test-delay-ms: 400",
                ];
                if rate {
                    args.extend(["-R", "20"]);
                } else if drain {
                    args.push("--busy-poll");
                }
                if drain {
                    args.push("--drain");
                }
                let report = run(&proto, &url, &args);
                assert_eq!(
                    report["requestBudget"]["used"], 1,
                    "{proto:?} {args:?} {report}"
                );
                assert_eq!(
                    report["requestBudget"]["unresolved"],
                    u64::from(!drain),
                    "{report}"
                );
                assert_eq!(report["requests"]["ok"], u64::from(drain), "{report}");
                assert_eq!(report["requests"]["errors"], 0, "{report}");
                assert_eq!(report["latencySamples"], u64::from(drain), "{report}");
                if rate {
                    assert_eq!(report["rate"]["queuedAtExit"], 4, "{report}");
                }
            }
        }
    }
}

#[test]
fn request_timeout_still_applies_during_drain_for_every_protocol() {
    for (proto, url) in targets() {
        let report = run(
            &proto,
            &url,
            &[
                "-z",
                "250ms",
                "--drain",
                "--timeout",
                "450ms",
                "-c",
                "1",
                "-H",
                "x-rate-test-delay-ms: 2000",
            ],
        );
        assert_eq!(report["requests"]["errors"], 1, "{proto:?} {report}");
        assert_eq!(report["requests"]["ok"], 0, "{report}");
        assert_eq!(report["requestBudget"]["unresolved"], 0, "{report}");
        assert_eq!(report["latencySamples"], 0, "{report}");
    }
}

#[test]
fn rate_counted_runs_preserve_uneven_worker_slots_for_every_protocol() {
    for (proto, url) in targets() {
        let report = run(
            &proto,
            &url,
            &["-R", "40", "-n", "11", "-c", "3", "-t", "2"],
        );
        assert_all_ok(&report, 11, "200");
        assert_eq!(report["rate"]["scheduled"], 11, "{report}");
        assert_eq!(report["rate"]["issued"], 11, "{report}");
        assert_eq!(report["rate"]["queuedAtExit"], 0, "{report}");
        assert_eq!(report["rate"]["latencyFrom"], "send");
        assert!(
            report["durationSeconds"].as_f64().unwrap() >= 0.24,
            "sent before the final slot: {report}"
        );
    }
}

#[test]
fn rate_scheduled_latency_includes_waiting_for_a_busy_stream() {
    for (proto, url) in targets() {
        for origin in ["send", "scheduled"] {
            let report = run(
                &proto,
                &url,
                &[
                    "-R",
                    "100",
                    "-n",
                    "6",
                    "-c",
                    "1",
                    "-t",
                    "1",
                    "--latency-from",
                    origin,
                    "-H",
                    "x-rate-test-delay-ms: 60",
                ],
            );
            assert_all_ok(&report, 6, "200");
            let latency = report["latencySeconds"]["mean"].as_f64().unwrap();
            let queue = report["rate"]["queueDelaySeconds"]["mean"]
                .as_f64()
                .unwrap();
            assert!(queue >= 0.1, "missing queue delay: {report}");
            if origin == "scheduled" {
                assert!(
                    latency >= queue + 0.05,
                    "missing scheduled latency: {report}"
                );
            } else {
                assert!(latency < queue, "send latency includes the queue: {report}");
            }
        }
    }
}

#[test]
fn rate_queue_time_does_not_expire_the_response_timeout() {
    // A real response deadline must tolerate concurrent CI traffic. Keep
    // responses at 40ms, but queue enough serial requests that the last ones
    // wait longer than the full 1s timeout. Including queue time in a response
    // deadline must still fail; scheduler jitter alone should not do so.
    for (proto, url) in targets() {
        let report = run(
            &proto,
            &url,
            &[
                "-R",
                "1000",
                "-n",
                "32",
                "-c",
                "1",
                "-t",
                "1",
                "--latency-from",
                "scheduled",
                "--timeout",
                "1s",
                "-H",
                "x-rate-test-delay-ms: 40",
            ],
        );
        assert_all_ok(&report, 32, "200");
        assert!(
            report["rate"]["queueDelaySeconds"]["max"].as_f64().unwrap() > 1.0,
            "{report}"
        );
    }
}

#[test]
fn rate_reconnects_do_not_reset_the_schedule() {
    let (tcp, _) = server_addrs();
    let report = run(
        &[],
        &format!("http://{tcp}/"),
        &[
            "-R",
            "100",
            "-n",
            "6",
            "-c",
            "1",
            "-t",
            "1",
            "--disable-keepalive",
            "--latency-from",
            "scheduled",
            "-H",
            "x-rate-test-delay-ms: 30",
        ],
    );
    assert_all_ok(&report, 6, "200");
    assert!(
        report["latencySeconds"]["max"].as_f64().unwrap() > 0.12,
        "{report}"
    );
}

#[test]
fn rate_refused_connections_consume_only_scheduled_slots() {
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", socket.local_addr().unwrap());
    drop(socket);
    for proto in [&[][..], &["--http2"][..]] {
        let report = run(proto, &url, &["-R", "20", "-n", "5", "-c", "4", "-t", "2"]);
        assert_eq!(report["requests"]["errors"], 5, "{report}");
        assert_eq!(report["rate"]["issued"], 5, "{report}");
        assert!(
            report["durationSeconds"].as_f64().unwrap() >= 0.19,
            "{report}"
        );
    }
}

#[test]
fn rate_invalid_arguments_are_rejected() {
    for value in ["0", "-1", "1.5", "1000000001"] {
        let error = shb_fail(&["--rate", value, "http://127.0.0.1:9/"]);
        assert!(
            error.contains("rate") || error.contains("unexpected argument"),
            "{error}"
        );
    }
    assert!(
        shb_fail(&["--latency-from", "scheduled", "http://127.0.0.1:9/"])
            .contains("requires --rate")
    );
}

#[test]
fn rate_tls_h1_reconnects_keep_scheduled_latency() {
    use std::io::{Read, Write};
    use std::time::Duration;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = std::sync::Arc::unwrap_or_clone(h2_peer::tls_config());
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let config = std::sync::Arc::new(config);
    let peer = std::thread::spawn(move || {
        for _ in 0..4 {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let tls = rustls::ServerConnection::new(config.clone()).unwrap();
            let mut stream = rustls::StreamOwned::new(tls, socket);
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            std::thread::sleep(Duration::from_millis(40));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
            stream.flush().unwrap();
            stream.conn.send_close_notify();
            stream.flush().unwrap();
        }
    });
    let report = run(
        &[],
        &format!("https://{addr}/"),
        &[
            "-R",
            "1000",
            "-n",
            "4",
            "-c",
            "1",
            "-t",
            "1",
            "--latency-from",
            "scheduled",
        ],
    );
    peer.join().unwrap();
    assert_all_ok(&report, 4, "200");
    assert!(
        report["latencySeconds"]["max"].as_f64().unwrap() >= 0.15,
        "{report}"
    );
}

#[test]
fn rate_tls_h2_goaway_settles_each_arrival_once() {
    let server = h2_peer::TlsServer::start(H2Script {
        streams_per_connection: Some(2),
        ..H2Script::default()
    });
    let report = run(
        &["--http2"],
        &format!("https://{}/", server.addr),
        &[
            "-R",
            "100000",
            "-n",
            "64",
            "-c",
            "1",
            "-t",
            "1",
            "-p",
            "8",
            "--timeout",
            "2s",
            "--latency-from",
            "scheduled",
        ],
    );
    let peers = server.finish();
    let answered = peers.iter().map(|p| p.responses as u64).sum::<u64>();
    assert_eq!(report["requests"]["ok"], answered, "{report}");
    assert_eq!(report["requests"]["total"], 64, "{report}");
    assert_eq!(report["rate"]["issued"], 64, "{report}");
    assert_eq!(report["requestBudget"]["unresolved"], 0, "{report}");
    assert!(
        report["requests"]["errors"].as_u64().unwrap() > 0,
        "{report}"
    );
}

#[test]
fn rate_zero_budget_reports_an_empty_schedule() {
    let (tcp, _) = server_addrs();
    let report = run(&[], &format!("http://{tcp}/"), &["-R", "10", "-n", "0"]);
    assert_eq!(report["rate"]["scheduled"], 0, "{report}");
    assert_eq!(report["rate"]["issued"], 0, "{report}");
}

#[test]
fn rate_low_arrival_rate_still_runs_for_the_requested_duration() {
    for (proto, url) in targets() {
        let report = run(
            &proto,
            &url,
            &["-R", "1", "-z", "200ms", "-c", "1", "-t", "1"],
        );
        assert_all_ok(&report, 1, "200");
        assert!(
            report["durationSeconds"].as_f64().unwrap() >= 0.19,
            "{report}"
        );
    }
}

#[test]
fn rate_body_flow_control_does_not_consume_extra_arrivals() {
    let body = "x".repeat(64 * 1024);
    for (proto, url) in targets() {
        let report = run(
            &proto,
            &url,
            &[
                "-R",
                "100",
                "-n",
                "5",
                "-c",
                "1",
                "-t",
                "1",
                "--latency-from",
                "scheduled",
                "-d",
                &body,
                "-H",
                "x-body-len: 65536",
            ],
        );
        assert_all_ok(&report, 5, "200");
        assert_eq!(report["rate"]["issued"], 5, "{report}");
    }
}

#[test]
fn rate_h2_peer_capacity_wait_is_not_a_response_timeout() {
    use std::io::{Read, Write};
    use std::time::Duration;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let settings = |limit: u32| {
            let mut payload = vec![0, 3];
            payload.extend_from_slice(&limit.to_be_bytes());
            h2_frame(4, 0, 0, &payload)
        };
        socket.write_all(&settings(1)).unwrap();
        let mut preface = [0; 24];
        socket.read_exact(&mut preface).unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        for request in 0..2 {
            let stream_id = loop {
                let mut header = [0; 9];
                socket.read_exact(&mut header).unwrap();
                let length = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
                let mut payload = vec![0; length];
                socket.read_exact(&mut payload).unwrap();
                if header[3] == 1 {
                    break u32::from_be_bytes(header[5..9].try_into().unwrap());
                }
            };
            let mut response = h2_frame(1, 5, stream_id, &[0x88]);
            if request == 0 {
                response.extend(settings(0));
            }
            socket.write_all(&response).unwrap();
            if request == 0 {
                std::thread::sleep(Duration::from_millis(300));
                socket.write_all(&settings(1)).unwrap();
            }
        }
        let mut tail = Vec::new();
        socket.read_to_end(&mut tail).unwrap();
    });
    let report = run(
        &["--http2"],
        &format!("http://{addr}/"),
        &[
            "-R",
            "10",
            "-n",
            "2",
            "-c",
            "1",
            "-t",
            "1",
            "--timeout",
            "100ms",
            "--latency-from",
            "scheduled",
        ],
    );
    peer.join().unwrap();
    assert_all_ok(&report, 2, "200");
    assert!(
        report["rate"]["queueDelaySeconds"]["max"].as_f64().unwrap() >= 0.15,
        "{report}"
    );
}

/// Fill more than one bitmap word, then repeatedly free and reuse slots.
/// The delayed response keeps admission blocked until receive completions.
#[test]
fn rate_reuses_slots_across_bitmap_words() {
    for (proto, url) in targets() {
        let mut args = vec![
            "-R",
            "100000",
            "-n",
            "260",
            "-c",
            "65",
            "-t",
            "1",
            "--timeout",
            "5s",
            "-H",
            "x-rate-test-delay-ms: 30",
        ];
        if !proto.is_empty() {
            args.extend(["-p", "1"]);
        }
        let report = run(&proto, &url, &args);
        assert_all_ok(&report, 260, "200");
        assert_eq!(report["latencySamples"], 260, "{report}");
        assert_eq!(report["rate"]["issued"], 260, "{report}");
        assert_eq!(report["rate"]["queuedAtExit"], 0, "{report}");
    }
}

/// Every timed-out slot must become eligible again, even when the whole
/// worker was occupied. Keep both admission and timeout clocks active.
#[test]
fn rate_h1_reuses_slots_after_request_timeouts() {
    let (tcp, _) = server_addrs();
    let report = run(
        &[],
        &format!("http://{tcp}/"),
        &[
            "-R",
            "1000",
            "-n",
            "9",
            "-c",
            "3",
            "-t",
            "1",
            "--timeout",
            "50ms",
            "-H",
            "x-rate-test-delay-ms: 300",
        ],
    );
    assert_eq!(report["requests"]["total"], 9, "{report}");
    assert_eq!(report["requests"]["errors"], 9, "{report}");
    assert_eq!(report["rate"]["issued"], 9, "{report}");
    assert_eq!(report["rate"]["queuedAtExit"], 0, "{report}");
}
