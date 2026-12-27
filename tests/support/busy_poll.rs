use super::*;
use std::process::Stdio;
use std::time::{Duration, Instant};

fn run(args: &[&str], interrupt: bool) -> serde_json::Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_shb"))
        .args(["-j", "--busy-poll"])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    #[cfg(windows)]
    assert!(!interrupt);
    #[cfg(unix)]
    if interrupt {
        std::thread::sleep(Duration::from_millis(200));
        assert!(child.try_wait().unwrap().is_none());
        assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGINT) }, 0);
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            child.kill().unwrap();
            panic!("busy-poll failed to finish: {:?}", child.wait_with_output());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = serde_json::from_slice(&output.stdout).unwrap();
    latency_accounting::assert_samples(&report);
    report
}

#[test]
fn busy_poll_rejects_pacing_and_explicit_wait_settings() {
    for protocol in [None, Some("--http2"), Some("--http3")] {
        for conflicting in [
            vec!["--rate", "1"],
            vec!["--batch-size", "1"],
            vec!["--batch-linger", "10"],
        ] {
            let output = Command::new(env!("CARGO_BIN_EXE_shb"))
                .arg("--busy-poll")
                .args(protocol)
                .args(conflicting)
                .arg("http://127.0.0.1:1/")
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(2));
            assert!(String::from_utf8_lossy(&output.stderr).contains("cannot be used with"));
        }
    }
}

#[test]
fn busy_poll_completes_delayed_keepalive_and_reconnect_requests() {
    let (addr, _) = server_addrs();
    let url = format!("http://{addr}/");
    for close in [false, true] {
        let mut args = vec![
            "-n",
            "20",
            "-c",
            "2",
            "-t",
            "2",
            "-H",
            "x-rate-test-delay-ms: 20",
        ];
        if close {
            args.push("--disable-keepalive");
        }
        args.push(&url);
        assert_all_ok(&run(&args, false), 20, "200");
    }
}

#[test]
fn busy_poll_drives_tls_handshakes_and_reconnects() {
    let addr = start_tls_server_without_h2();
    let url = format!("https://{addr}/");
    assert_all_ok(
        &run(
            &["-n", "6", "-c", "2", "-t", "2", "--disable-keepalive", &url],
            false,
        ),
        6,
        "400",
    );
}

#[test]
#[cfg(unix)]
fn busy_poll_honors_duration_timeout_and_sigint_without_responses() {
    let (tcp, _) = server_addrs();
    let quic = h3_server_addr();
    for (protocol, url) in [
        (None, format!("http://{tcp}/")),
        (Some("--http2"), format!("http://{tcp}/")),
        (Some("--http3"), format!("https://{quic}/")),
    ] {
        for (budget, interrupt) in [
            (vec!["-z", "100ms"], false),
            (vec!["-n", "4", "--timeout", "30ms"], false),
            (vec!["-n", "100"], true),
        ] {
            let mut args = vec!["-c", "2", "-t", "2", "-H", "x-rate-test-delay-ms: 10000"];
            if let Some(protocol) = protocol {
                args.extend([protocol, "-p", "2"]);
            }
            args.extend(budget);
            args.push(&url);
            let report = run(&args, interrupt);
            assert_eq!(report["requests"]["ok"], 0);
            if args.contains(&"--timeout") {
                assert_eq!(report["requests"]["errors"], 4);
            }
        }
    }
}

#[test]
fn busy_poll_multiplexed_protocols_complete_delayed_uploads() {
    let (tcp, _) = server_addrs();
    let quic = h3_server_addr();
    // Larger than the initial HTTP/2 connection window: sending must resume
    // after peer credit while multiple response streams are outstanding.
    let body = "x".repeat(70_000);
    for (protocol, url) in [
        ("--http2", format!("http://{tcp}/")),
        ("--http3", format!("https://{quic}/")),
    ] {
        let report = run(
            &[
                protocol,
                "-n",
                "24",
                "-c",
                "2",
                "-t",
                "2",
                "-p",
                "4",
                "-H",
                "x-rate-test-delay-ms: 20",
                "-H",
                "x-body-len: 70000",
                "-d",
                &body,
                &url,
            ],
            false,
        );
        assert_all_ok(&report, 24, "200");
    }
}

#[test]
fn busy_poll_http2_tls_drives_handshakes_and_goaway_reconnects() {
    let server = h2_peer::TlsServer::start(H2Script {
        streams_per_connection: Some(5),
        ..H2Script::default()
    });
    let url = format!("https://{}/", server.addr);
    let report = run(
        &[
            "--http2",
            "-n",
            "64",
            "-c",
            "2",
            "-t",
            "1",
            "-p",
            "8",
            "--timeout",
            "5s",
            &url,
        ],
        false,
    );
    let peers = server.finish();
    assert_eq!(peers.iter().map(|p| p.responses).sum::<usize>(), 64);
    assert!(peers.iter().map(|p| p.goaways).sum::<usize>() >= 2);
    assert_all_ok(&report, 64, "200");
}

#[test]
fn busy_poll_http3_drives_amplification_limited_handshake() {
    // Hold the server's Handshake packets until the client sends its own,
    // exercising QUIC probe/handshake progress through a gated relay.
    let addr = impaired_h3_addr(0, 0, 0, 42, true);
    let url = format!("https://{addr}/");
    let report = run(
        &[
            "--http3",
            "-n",
            "20",
            "-c",
            "1",
            "-t",
            "1",
            "-p",
            "4",
            "--connect-timeout",
            "3s",
            "--timeout",
            "3s",
            &url,
        ],
        false,
    );
    assert_all_ok(&report, 20, "200");
}
