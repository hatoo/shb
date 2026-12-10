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
fn busy_poll_rejects_pacing_other_protocols_and_explicit_wait_settings() {
    for conflicting in [
        vec!["--http2"],
        vec!["--http3"],
        vec!["--rate", "1"],
        vec!["--batch-size", "1"],
        vec!["--batch-linger", "10"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_shb"))
            .arg("--busy-poll")
            .args(conflicting)
            .arg("http://127.0.0.1:1/")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("cannot be used with"));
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
fn busy_poll_honors_duration_timeout_and_sigint_without_responses() {
    let (addr, _) = server_addrs();
    let url = format!("http://{addr}/");
    for (budget, interrupt) in [
        (vec!["-z", "100ms"], false),
        (vec!["-n", "4", "--timeout", "30ms"], false),
        (vec!["-n", "100"], true),
    ] {
        let mut args = vec!["-c", "2", "-t", "2", "-H", "x-rate-test-delay-ms: 10000"];
        args.extend(budget);
        args.push(&url);
        let report = run(&args, interrupt);
        assert_eq!(report["requests"]["ok"], 0);
        if args.contains(&"--timeout") {
            assert_eq!(report["requests"]["errors"], 4);
        }
    }
}
