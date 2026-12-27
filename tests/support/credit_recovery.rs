//! A real Quinn/h3 peer behind a relay that loses the first request packet.
//! Its small connection window fills behind the missing stream prefix, so
//! recovery must retransmit bytes without waiting for fresh MAX_DATA credit.

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const BODY_LEN: usize = 8_007;

pub struct Server {
    pub addr: SocketAddr,
    pub completed: Arc<AtomicUsize>,
    completion: Arc<(Mutex<()>, Condvar)>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    /// The response FIN can reach the client before the serving task records
    /// its successful finish. Wait outside the client run, retaining an exact
    /// count and a deadline: missing or extra completions still fail the test.
    pub fn wait_completed(&self, expected: usize, timeout: Duration) -> Result<(), usize> {
        let (lock, changed) = &*self.completion;
        let guard = lock.lock().unwrap();
        let (_guard, _) = changed
            .wait_timeout_while(guard, timeout, |_| {
                self.completed.load(Ordering::SeqCst) < expected
            })
            .unwrap();
        let actual = self.completed.load(Ordering::SeqCst);
        if actual == expected {
            Ok(())
        } else {
            Err(actual)
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.stop.take().unwrap().send(());
        self.thread.take().unwrap().join().unwrap();
    }
}

pub fn server(body_len: usize, stream_window: u32, stop_body: bool) -> Server {
    server_with_body(vec![b'x'; body_len], stream_window, stop_body)
}

pub fn server_with_body(body: Vec<u8>, stream_window: u32, stop_body: bool) -> Server {
    server_with_windows(body, stream_window, 4096, stop_body)
}

pub fn server_with_windows(
    body: Vec<u8>,
    stream_window: u32,
    connection_window: u32,
    stop_body: bool,
) -> Server {
    server_with_completion_gate(body, stream_window, connection_window, stop_body, None)
}

// The optional gate lets the regression pause accounting after a real response
// FIN. It is never enabled by the ordinary recovery or benchmark fixtures.
fn server_with_completion_gate(
    body: Vec<u8>,
    stream_window: u32,
    connection_window: u32,
    stop_body: bool,
    completion_gate: Option<Arc<tokio::sync::Notify>>,
) -> Server {
    let (tx, rx) = std::sync::mpsc::channel();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let completed = Arc::new(AtomicUsize::new(0));
    let finished = completed.clone();
    let completion = Arc::new((Mutex::new(()), Condvar::new()));
    let progress = completion.clone();
    let expected = Arc::new(body);
    let thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let key =
                rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
            #[allow(
                deprecated,
                reason = "retain ring and the existing benchmark TLS algorithms"
            )]
            let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certified.cert.der().clone()], key.into())
            .unwrap();
            tls.alpn_protocols = vec![b"h3".to_vec()];
            let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).unwrap();
            let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
            let mut transport = quinn::TransportConfig::default();
            transport.receive_window(quinn::VarInt::from_u32(connection_window));
            transport.stream_receive_window(quinn::VarInt::from_u32(stream_window));
            config.transport_config(Arc::new(transport));
            let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
            tx.send(endpoint.local_addr().unwrap()).unwrap();
            let serve = async {
                while let Some(incoming) = endpoint.accept().await {
                    let finished = finished.clone();
                    let progress = progress.clone();
                    let expected = expected.clone();
                    let completion_gate = completion_gate.clone();
                    tokio::spawn(async move {
                        let Ok(conn) = incoming.await else { return };
                        let Ok(mut conn) = h3::server::Connection::<_, bytes::Bytes>::new(
                            h3_quinn::Connection::new(conn),
                        )
                        .await
                        else {
                            return;
                        };
                        while let Ok(Some(resolver)) = conn.accept().await {
                            let finished = finished.clone();
                            let progress = progress.clone();
                            let expected = expected.clone();
                            let completion_gate = completion_gate.clone();
                            tokio::spawn(async move {
                                let Ok((request, mut stream)) = resolver.resolve_request().await
                                else {
                                    return;
                                };
                                let mut received = Vec::new();
                                if stop_body {
                                    stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                                } else {
                                    loop {
                                        match stream.recv_data().await {
                                            Ok(Some(mut chunk)) => {
                                                use bytes::Buf;
                                                while chunk.has_remaining() {
                                                    let data = chunk.chunk();
                                                    received.extend_from_slice(data);
                                                    let len = data.len();
                                                    chunk.advance(len);
                                                }
                                            }
                                            Ok(None) => break,
                                            Err(_) => return,
                                        }
                                    }
                                }
                                let valid = request.method() == http::Method::POST
                                    && (stop_body || received == *expected);
                                let status = if valid { 200 } else { 400 };
                                if stream
                                    .send_response(
                                        http::Response::builder().status(status).body(()).unwrap(),
                                    )
                                    .await
                                    .is_ok()
                                    && stream.finish().await.is_ok()
                                    && valid
                                {
                                    if let Some(gate) = completion_gate {
                                        gate.notified().await;
                                    }
                                    let _guard = progress.0.lock().unwrap();
                                    finished.fetch_add(1, Ordering::SeqCst);
                                    progress.1.notify_all();
                                }
                            });
                        }
                    });
                }
            };
            tokio::select! { _ = serve => {}, _ = stopped => {} }
        });
    });
    Server {
        addr: rx.recv().unwrap(),
        completed,
        completion,
        stop: Some(stop),
        thread: Some(thread),
    }
}

struct Relay {
    addr: SocketAddr,
    dropped: Arc<AtomicUsize>,
    replayed: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap();
    }
}

fn relay(upstream: SocketAddr, late_duplicate: bool) -> Relay {
    let front = UdpSocket::bind("127.0.0.1:0").unwrap();
    let back = UdpSocket::bind("127.0.0.1:0").unwrap();
    back.connect(upstream).unwrap();
    front.set_nonblocking(true).unwrap();
    back.set_nonblocking(true).unwrap();
    let addr = front.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let done = stop.clone();
    let dropped = Arc::new(AtomicUsize::new(0));
    let losses = dropped.clone();
    let replayed = Arc::new(AtomicUsize::new(0));
    let duplicates = replayed.clone();
    let thread = std::thread::spawn(move || {
        let mut client = None;
        let mut buf = vec![0; 65535];
        let mut delayed = None;
        let mut release = None;
        let mut retry_after = None;
        let mut replies = Vec::new();
        while !done.load(Ordering::Relaxed) {
            while let Ok((n, from)) = front.recv_from(&mut buf) {
                client = Some(from);
                // The header form bit is not protected. Ignore ACK-only
                // packets: the first sizable short packet contains STREAMs.
                if n > 200 && buf[0] & 0x80 == 0 && losses.load(Ordering::Relaxed) == 0 {
                    losses.fetch_add(1, Ordering::SeqCst);
                    release = Some(Instant::now() + Duration::from_millis(50));
                    retry_after = release;
                    if late_duplicate {
                        delayed = Some(buf[..n].to_vec());
                    }
                    continue;
                }
                back.send(&buf[..n]).unwrap();
                // Deliver two copies of the original only after another
                // sizable packet arrives beyond the initial window's burst.
                // A client stuck emitting empty STREAMs cannot open this gate.
                if n > 200
                    && buf[0] & 0x80 == 0
                    && retry_after.is_some_and(|at| Instant::now() >= at)
                    && let Some(data) = delayed.take()
                {
                    back.send(&data).unwrap();
                    back.send(&data).unwrap();
                    duplicates.fetch_add(2, Ordering::SeqCst);
                }
            }
            while let Ok(n) = back.recv(&mut buf) {
                if release.is_some_and(|at| Instant::now() < at) {
                    replies.push(buf[..n].to_vec());
                } else if let Some(client) = client {
                    front.send_to(&buf[..n], client).unwrap();
                }
            }
            if release.is_some_and(|at| Instant::now() >= at) {
                if let Some(client) = client {
                    for reply in replies.drain(..) {
                        front.send_to(&reply, client).unwrap();
                    }
                }
                release = None;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    Relay {
        addr,
        dropped,
        replayed,
        stop,
        thread: Some(thread),
    }
}

#[cfg(test)]
fn exercise(late_duplicate: bool, body_len: usize, stream_window: u32, parallel: usize) {
    exercise_body(
        late_duplicate,
        vec![b'x'; body_len],
        stream_window,
        parallel,
    );
}

#[cfg(test)]
fn exercise_body(late_duplicate: bool, body: Vec<u8>, stream_window: u32, parallel: usize) {
    let server = server_with_body(body.clone(), stream_window, false);
    let relay = relay(server.addr, late_duplicate);
    let target = crate::target::parse_target(
        &format!("https://{}/", relay.addr),
        "POST",
        &[],
        Some(&body),
        false,
    )
    .unwrap();
    let timeout = Duration::from_secs(5);
    let stats = crate::http3::run_worker(
        &target,
        1,
        crate::budget::Budget::Requests(8),
        crate::backend::BatchConfig::default(),
        false,
        timeout,
        Some(timeout),
        parallel,
        false,
    )
    .unwrap();
    assert_eq!(relay.dropped.load(Ordering::SeqCst), 1);
    assert_eq!(
        relay.replayed.load(Ordering::SeqCst),
        if late_duplicate { 2 } else { 0 }
    );
    assert_eq!(
        (stats.completed, stats.errors, stats.connect_errors),
        (8, 0, 0)
    );
    assert_eq!(stats.latencies_ns.len(), 8);
    assert_eq!(stats.status_counts[200], 8);
    assert_eq!(stats.status_counts.iter().sum::<u64>(), 8);
    server.wait_completed(8, Duration::from_secs(5)).unwrap();
}

#[test]
fn h3_recovers_a_lost_prefix_with_a_small_connection_window() {
    exercise(false, BODY_LEN, 16 * 1024, 1);
}

#[test]
fn h3_recovers_before_a_late_duplicate_of_the_lost_prefix() {
    exercise(true, BODY_LEN, 16 * 1024, 1);
}

#[test]
fn h3_flushes_bodies_larger_than_both_windows_after_packet_loss() {
    exercise(false, 65_543, 2048, 4);
}

#[test]
fn h3_flushes_blocked_bodies_with_reordering_and_late_duplicates() {
    exercise(true, 65_543, 2048, 4);
}

/// Each suffix differs, so an incorrect cursor cannot hide behind repeated bytes.
pub fn patterned_body(len: usize) -> Vec<u8> {
    let mut state = 0xa73d_c91b_0e62_f845_u64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

#[test]
fn h3_preserves_patterned_body_offsets_after_loss_and_reordered_duplicates() {
    exercise_body(true, patterned_body(65_543), 2048, 8);
}

#[test]
fn h3_preserves_patterned_body_offsets_over_many_credit_updates() {
    exercise_body(false, patterned_body(262_151), 2048, 4);
}

#[test]
fn h3_preserves_a_large_send_buffer_after_loss_and_late_duplicates() {
    // The whole request fits the stream window, while connection credit
    // forces many partial sends/ACKs. Exercise the retransmission buffer's
    // released prefix independently of the HTTP/3 unsent-request buffer.
    exercise_body(true, patterned_body(262_151), 512 * 1024, 2);
}

#[test]
fn h3_shares_patterned_body_across_many_flow_controlled_streams() {
    let body = patterned_body(65_543);
    let server = server_with_windows(body.clone(), 2048, 1 << 24, false);
    let target = crate::target::parse_target(
        &format!("https://{}/", server.addr),
        "POST",
        &[],
        Some(&body),
        false,
    )
    .unwrap();
    let stats = crate::http3::run_worker(
        &target,
        1,
        crate::budget::Budget::Requests(128),
        crate::backend::BatchConfig::default(),
        false,
        Duration::from_secs(5),
        Some(Duration::from_secs(5)),
        64,
        false,
    )
    .unwrap();
    assert_eq!(
        (stats.completed, stats.errors, stats.connect_errors),
        (128, 0, 0)
    );
    assert_eq!(stats.latencies_ns.len(), 128);
    assert_eq!(stats.status_counts[200], 128);
    assert_eq!(stats.status_counts.iter().sum::<u64>(), 128);
    server.wait_completed(128, Duration::from_secs(5)).unwrap();
}

#[test]
fn h3_counts_early_responses_after_the_peer_stops_blocked_bodies() {
    let server = server(65_543, 2048, true);
    let target = crate::target::parse_target(
        &format!("https://{}/", server.addr),
        "POST",
        &[],
        Some(&vec![b'x'; 65_543]),
        false,
    )
    .unwrap();
    let stats = crate::http3::run_worker(
        &target,
        1,
        crate::budget::Budget::Requests(32),
        crate::backend::BatchConfig::default(),
        false,
        Duration::from_secs(5),
        Some(Duration::from_secs(5)),
        4,
        false,
    )
    .unwrap();
    assert_eq!(
        (stats.completed, stats.errors, stats.connect_errors),
        (32, 0, 0)
    );
    assert_eq!(stats.latencies_ns.len(), 32);
    assert_eq!(stats.status_counts[200], 32);
    assert_eq!(stats.status_counts.iter().sum::<u64>(), 32);
    server.wait_completed(32, Duration::from_secs(5)).unwrap();
}

#[test]
fn h3_response_fin_can_arrive_before_peer_accounting() {
    let gate = Arc::new(tokio::sync::Notify::new());
    let body = vec![b'x'; 65_543];
    let server = server_with_completion_gate(body.clone(), 2048, 4096, true, Some(gate.clone()));
    let target = crate::target::parse_target(
        &format!("https://{}/", server.addr),
        "POST",
        &[],
        Some(&body),
        false,
    )
    .unwrap();
    let stats = crate::http3::run_worker(
        &target,
        1,
        crate::budget::Budget::Requests(1),
        crate::backend::BatchConfig::default(),
        false,
        Duration::from_secs(5),
        Some(Duration::from_secs(5)),
        1,
        false,
    )
    .unwrap();
    assert_eq!(
        (stats.completed, stats.errors, stats.connect_errors),
        (1, 0, 0)
    );
    assert_eq!(stats.latencies_ns.len(), 1);
    assert_eq!(stats.status_counts[200], 1);
    assert_eq!(stats.status_counts.iter().sum::<u64>(), 1);
    // FIN is visible to the client, but deliberately hold back the server's
    // accounting. The previous immediate equality check failed here at 0/1.
    assert_eq!(server.completed.load(Ordering::SeqCst), 0);
    assert_eq!(server.wait_completed(1, Duration::ZERO), Err(0));
    gate.notify_one();
    server.wait_completed(1, Duration::from_secs(5)).unwrap();
    assert_eq!(server.completed.load(Ordering::SeqCst), 1);
    assert_eq!(server.wait_completed(2, Duration::ZERO), Err(1));
    assert_eq!(server.wait_completed(0, Duration::ZERO), Err(1));
}
