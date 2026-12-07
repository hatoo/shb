//! Paced workers have no periodic polling to rescue an idle wait after SIGINT.
//! Also retain the existing shutdown behavior of unlimited workers.
use super::*;
use std::process::Stdio;
use std::time::{Duration, Instant};

#[test]
fn sigint_wakes_every_worker_waiting_for_io_or_a_future_rate_slot() {
    let (tcp, _) = server_addrs();
    let udp = h3_server_addr();
    for (proto, url) in [
        (None, format!("http://{tcp}/")),
        (Some("--http2"), format!("http://{tcp}/")),
        (Some("--http3"), format!("https://{udp}/")),
    ] {
        for paced in [false, true] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_shb"));
            command.args([
                "-j",
                "-t",
                "8",
                "-c",
                "8",
                "-n",
                "100",
                "-H",
                "x-rate-test-delay-ms: 10000",
            ]);
            if let Some(proto) = proto {
                command.arg(proto);
            }
            if paced {
                command.args(["--rate", "1"]);
            }
            let mut child = command
                .arg(&url)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            // All eight workers remain blocked: server replies take 10s and
            // most paced workers have not reached their first slot yet.
            std::thread::sleep(Duration::from_millis(300));
            assert!(child.try_wait().unwrap().is_none());
            assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGINT) }, 0);
            let deadline = Instant::now() + Duration::from_secs(3);
            while child.try_wait().unwrap().is_none() {
                if Instant::now() >= deadline {
                    child.kill().unwrap();
                    let output = child.wait_with_output().unwrap();
                    panic!("workers missed shutdown: {proto:?}, paced={paced}, {output:?}");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let output = child.wait_with_output().unwrap();
            assert!(output.status.success(), "{output:?}");
            let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["requests"]["ok"], 0);
        }
    }
}
