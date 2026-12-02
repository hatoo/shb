//! Independent peer ledgers for work that has no completed/error result yet.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(10);

fn check_report(report: &serde_json::Value, used: u64, ok: u64, unresolved: u64) {
    assert_eq!(
        report["requestBudget"],
        serde_json::json!({"used": used, "unresolved": unresolved})
    );
    assert_eq!(report["requests"]["ok"], ok);
    assert_eq!(report["requests"]["errors"], 0);
    assert_eq!(report["latencySamples"], ok);
}

fn tcp_peer(
    workers: usize,
    serve: impl Fn(TcpStream) -> u64 + Send + Copy + 'static,
) -> (std::net::SocketAddr, std::thread::JoinHandle<u64>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let thread = std::thread::spawn(move || {
        let end = Instant::now() + WAIT;
        let mut peers = Vec::new();
        while peers.len() < workers {
            match listener.accept() {
                Ok((socket, _)) => {
                    socket.set_read_timeout(Some(WAIT)).unwrap();
                    socket.set_write_timeout(Some(WAIT)).unwrap();
                    socket.set_nodelay(true).unwrap();
                    peers.push(std::thread::spawn(move || serve(socket)));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < end, "missing connection");
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) => panic!("{e}"),
            }
        }
        peers.into_iter().map(|peer| peer.join().unwrap()).sum()
    });
    (address, thread)
}

fn h1_exchange(mut peer: impl Read + Write) -> u64 {
    for index in 0..2 {
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            peer.read_exact(&mut byte).unwrap();
            request.push(byte[0]);
            assert!(request.len() < 4096);
        }
        assert!(request.starts_with(b"GET / HTTP/1.1\r\n"));
        if index == 0 {
            peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na")
                .unwrap();
        } else {
            // A fragmented header followed by all but one body byte. It must
            // remain unresolved, even though a valid status has arrived.
            peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Len").unwrap();
            peer.flush().unwrap();
            peer.write_all(b"gth: 2\r\n\r\na").unwrap();
        }
        peer.flush().unwrap();
    }
    let mut byte = [0];
    assert_eq!(peer.read(&mut byte).unwrap(), 0, "unexpected third request");
    2
}

#[test]
fn h1_cutoff_preserves_partial_responses_in_the_budget() {
    for tls in [false, true] {
        for workers in [1, 2] {
            let (address, peer) = tcp_peer(workers, move |socket| {
                if tls {
                    let mut config = (*super::h2_peer::tls_config()).clone();
                    config.alpn_protocols = vec![b"http/1.1".to_vec()];
                    h1_exchange(rustls::StreamOwned::new(
                        rustls::ServerConnection::new(Arc::new(config)).unwrap(),
                        socket,
                    ))
                } else {
                    h1_exchange(socket)
                }
            });
            let report = super::shb_json(&[
                "-z",
                "750ms",
                "-c",
                &workers.to_string(),
                "-t",
                &workers.to_string(),
                &format!("{}://{address}/", if tls { "https" } else { "http" }),
            ]);
            let seen = peer.join().unwrap();
            assert_eq!(seen, 2 * workers as u64);
            check_report(&report, seen, workers as u64, workers as u64);
        }
    }
}

#[test]
fn h2_cutoff_includes_refusals_still_waiting_for_a_verdict() {
    use super::h2_peer::h2_frame;
    let (address, peer) = tcp_peer(1, |mut socket| {
        let mut preface = [0; 24];
        socket.read_exact(&mut preface).unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        socket.write_all(&h2_frame(4, 0, 0, &[])).unwrap();
        let mut seen = 0;
        loop {
            let mut header = [0; 9];
            match socket.read_exact(&mut header) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => panic!("{e}"),
            }
            let len = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
            assert!(len <= 16384);
            let mut payload = vec![0; len];
            socket.read_exact(&mut payload).unwrap();
            if header[3] == 1 {
                seen += 1;
                assert!(seen <= 3);
                assert_eq!(
                    u32::from_be_bytes(header[5..].try_into().unwrap()),
                    seen * 2 - 1
                );
                if seen == 3 {
                    let mut response = h2_frame(1, 4, 1, &[0x88, 0x0f, 0x0d, 1, b'2']);
                    response.extend(h2_frame(0, 0, 1, b"a"));
                    let mut goaway = 1u32.to_be_bytes().to_vec();
                    goaway.extend(0u32.to_be_bytes());
                    response.extend(h2_frame(7, 0, 0, &goaway));
                    socket.write_all(&response).unwrap();
                }
            }
        }
        seen as u64
    });
    let report = super::shb_json(&[
        "--http2",
        "-z",
        "750ms",
        "-c",
        "1",
        "-t",
        "1",
        "-p",
        "3",
        &format!("http://{address}/"),
    ]);
    assert_eq!(peer.join().unwrap(), 3);
    check_report(&report, 3, 0, 3);
}

#[test]
fn h3_cutoff_keeps_partial_bodies_unresolved_across_workers() {
    for workers in [1, 2] {
        let (ready, address) = std::sync::mpsc::channel();
        let peer = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                tokio::time::timeout(WAIT, async move {
                    let mut tls = (*super::h2_peer::tls_config()).clone();
                    tls.alpn_protocols = vec![b"h3".to_vec()];
                    let crypto =
                        quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).unwrap();
                    let endpoint = quinn::Endpoint::server(
                        quinn::ServerConfig::with_crypto(Arc::new(crypto)),
                        "127.0.0.1:0".parse().unwrap(),
                    )
                    .unwrap();
                    ready.send(endpoint.local_addr().unwrap()).unwrap();
                    let mut peers = Vec::new();
                    for _ in 0..workers {
                        let incoming = endpoint.accept().await.unwrap();
                        peers.push(tokio::spawn(async move {
                            let conn = incoming.await.unwrap();
                            let mut server = h3::server::Connection::new(
                                h3_quinn::Connection::new(conn.clone()),
                            )
                            .await
                            .unwrap();
                            let mut held = Vec::new();
                            // All four streams reach the independent H3 decoder.
                            // Retain their handles so dropping a stream cannot reset it.
                            for _ in 0..4 {
                                let resolver = server.accept().await.unwrap().unwrap();
                                let (request, mut stream) =
                                    resolver.resolve_request().await.unwrap();
                                assert_eq!(request.method(), "GET");
                                assert!(stream.recv_data().await.unwrap().is_none());
                                stream
                                    .send_response(
                                        http::Response::builder()
                                            .status(200)
                                            .header("content-length", "2")
                                            .body(())
                                            .unwrap(),
                                    )
                                    .await
                                    .unwrap();
                                stream
                                    .send_data(bytes::Bytes::from_static(b"a"))
                                    .await
                                    .unwrap();
                                held.push(stream);
                            }
                            conn.closed().await;
                            held.len() as u64
                        }));
                    }
                    let mut seen = 0;
                    for peer in peers {
                        seen += peer.await.unwrap();
                    }
                    seen
                })
                .await
                .unwrap()
            })
        });
        let address = address.recv_timeout(WAIT).unwrap();
        let report = super::shb_json(&[
            "--http3",
            "-z",
            "750ms",
            "-c",
            &workers.to_string(),
            "-t",
            &workers.to_string(),
            "-p",
            "4",
            &format!("https://{address}/"),
        ]);
        let seen = peer.join().unwrap();
        assert_eq!(seen, 4 * workers as u64);
        check_report(&report, seen, 0, seen);
    }
}

#[test]
fn workers_with_no_budget_do_not_inflate_the_report() {
    for protocol in ["h1", "h2", "h3"] {
        let url = if protocol == "h3" {
            format!("https://{}/", super::h3_server_addr())
        } else {
            format!("http://{}/", super::server_addrs().0)
        };
        let mut args = vec!["-n", "1", "-c", "2", "-t", "2", &url];
        if protocol == "h2" {
            args.push("--http2");
        }
        if protocol == "h3" {
            args.push("--http3");
        }
        check_report(&super::shb_json(&args), 1, 1, 0);
    }
}

#[test]
fn failed_tcp_connections_are_budget_charges_without_wire_requests() {
    // Reserve the port without listening so a different test cannot take it.
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .unwrap();
    socket
        .bind(
            &"127.0.0.1:0"
                .parse::<std::net::SocketAddr>()
                .unwrap()
                .into(),
        )
        .unwrap();
    let address = socket.local_addr().unwrap().as_socket().unwrap();
    for h2 in [false, true] {
        for (requests, connections, workers) in [(1, 4, 2), (17, 3, 2)] {
            let url = format!("http://{address}/");
            let requests_arg = requests.to_string();
            let connections_arg = connections.to_string();
            let workers_arg = workers.to_string();
            let mut args = vec![
                "-n",
                &requests_arg,
                "-c",
                &connections_arg,
                "-t",
                &workers_arg,
                "--connect-timeout",
                "1s",
                &url,
            ];
            if h2 {
                args.push("--http2");
            }
            let report = super::shb_json(&args);
            assert_eq!(
                report["requestBudget"],
                serde_json::json!({"used": requests, "unresolved": 0})
            );
            assert_eq!(
                report["requests"],
                serde_json::json!({"total": requests, "ok": 0, "errors": requests, "connectErrors": requests})
            );
            assert_eq!(report["latencySamples"], 0);
        }
    }
}

#[test]
fn pending_tls_handshakes_only_own_the_h1_reserved_budget() {
    for h2 in [false, true] {
        let (address, peer) = tcp_peer(2, |mut socket| {
            // Consume ClientHello bytes without completing the handshake.
            // Exit on the client's cutoff, without injecting an error first.
            let mut received = 0;
            let mut buf = [0; 4096];
            loop {
                let n = socket.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                received += n;
            }
            assert!(received > 0);
            1
        });
        let url = format!("https://{address}/");
        let mut args = vec![
            "-z",
            "750ms",
            "-c",
            "2",
            "-t",
            "2",
            "--connect-timeout",
            "5s",
            &url,
        ];
        if h2 {
            args.push("--http2");
        }
        let report = super::shb_json(&args);
        assert_eq!(peer.join().unwrap(), 2);
        let used = if h2 { 0 } else { 2 };
        check_report(&report, used, 0, used);
    }
}
