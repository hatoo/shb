//! Adapted from hatoo/xdp-http 47e6921 (MIT).
//! Independent Quinn peer with a 128-byte connection window. The requests
//! exceed it many times; only real encrypted MAX_DATA grants resume sends.
use super::*;
use std::net::UdpSocket;

const STREAMS: usize = 8;
const BODY: usize = 4096;

fn body(id: u64) -> Vec<u8> {
    (0..BODY)
        .map(|i| (i ^ (i >> 8) ^ id as usize) as u8)
        .collect()
}

fn run(disrupt: bool) {
    let (address_tx, address_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                tokio::time::timeout(Duration::from_secs(20), async move {
                    let certified =
                        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
                    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(
                        certified.signing_key.serialize_der(),
                    );
                    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
                        rustls::crypto::ring::default_provider(),
                    ))
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(vec![certified.cert.der().clone()], key.into())
                    .unwrap();
                    tls.alpn_protocols = vec![b"send-credit".to_vec()];
                    let crypto =
                        quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).unwrap();
                    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
                    let mut transport = quinn::TransportConfig::default();
                    transport.receive_window(128u32.into());
                    transport.stream_receive_window((BODY as u32 * 2).into());
                    transport.max_concurrent_bidi_streams((STREAMS as u32).into());
                    config.transport_config(Arc::new(transport));
                    let endpoint =
                        quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
                    address_tx.send(endpoint.local_addr().unwrap()).unwrap();
                    let connection = endpoint.accept().await.unwrap().await.unwrap();
                    // Keep the initial connection window full until the client
                    // has attempted sends while no new credit is available.
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let mut tasks = tokio::task::JoinSet::new();
                    for _ in 0..STREAMS {
                        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                        tasks.spawn(async move {
                            let id = u64::from(send.id());
                            assert_eq!(recv.read_to_end(BODY).await.unwrap(), body(id));
                            send.write_all(&[id as u8]).await.unwrap();
                            send.finish().unwrap();
                            assert_eq!(send.stopped().await.unwrap(), None);
                        });
                    }
                    while let Some(result) = tasks.join_next().await {
                        result.unwrap();
                    }
                    done_tx.send(()).unwrap();
                    endpoint.close(0u32.into(), b"complete");
                })
                .await
                .expect("small-window Quinn peer timed out");
            });
    });
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(address_rx.recv().unwrap()).unwrap();
    socket.set_nonblocking(true).unwrap();
    let mut conn = Connection::connect(
        crate::tls::client_config(b"send-credit").unwrap(),
        "localhost",
        LocalParamsInput {
            initial_max_data: 1 << 20,
            initial_max_stream_data: 1 << 20,
            initial_max_streams_uni: 0,
            max_idle_timeout_ms: 10_000,
            handshake_timeout_ms: 5_000,
        },
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut opened = false;
    let mut received = std::collections::BTreeSet::new();
    let mut finished = std::collections::BTreeSet::new();
    let mut held = None;
    let mut replayed = false;
    let mut grants = 0;
    let mut limit = 0;
    let mut blocked = 0;
    let mut input = [0u8; 65536];
    let mut output = Vec::new();
    while done_rx.try_recv().is_err() {
        let now = Instant::now();
        assert!(now < deadline, "{}", conn.debug_state());
        while let Ok(n) = socket.recv(&mut input) {
            conn.handle_datagram(now, &mut input[..n]).unwrap();
        }
        if conn.max_data_peer > limit {
            limit = conn.max_data_peer;
            grants += 1;
        }
        if !opened && conn.connected {
            assert_eq!(conn.max_data_peer, 128);
            for i in 0..STREAMS {
                assert_eq!(
                    conn.send_oneshot(&body(i as u64 * 4)),
                    Some((i as u64 * 4, BODY))
                );
            }
            opened = true;
        }
        while let Some(event) = conn.poll_event() {
            match event {
                Event::Readable(id) => {
                    conn.consume(id, |bytes| {
                        assert_eq!(bytes, &[id as u8]);
                        assert!(received.insert(id));
                        Ok(())
                    })
                    .unwrap();
                }
                Event::Finished { id, reset } => {
                    assert_eq!(reset, None);
                    assert!(finished.insert(id));
                    conn.retire(id, 0x10c);
                }
                Event::Lost(reason) => {
                    assert_eq!(finished.len(), STREAMS, "{reason}");
                }
                _ => {}
            }
        }
        if conn.poll_timeout().is_some_and(|at| now >= at) {
            conn.handle_timeout(now);
        }
        loop {
            output.clear();
            if conn.poll_transmit(now, &mut output, None).unwrap() == 0 {
                break;
            }
            let mut data_packet = false;
            if output[0] & 0x80 == 0 {
                let mut packet = output.clone();
                let keys = conn.one_rtt_local.as_ref().unwrap();
                let offset = 1 + conn.peer_cid.len();
                let (_, len) = crate::quic::packet::unprotect_header(
                    keys.header.as_ref(),
                    &mut packet,
                    offset,
                )
                .unwrap();
                let pn = conn.spaces[Space::Data as usize].next_packet_number - 1;
                let (head, body) = packet.split_at_mut(offset + len);
                let payload = keys.packet.decrypt_in_place(pn, head, body).unwrap();
                data_packet =
                    frame::Iter::new(payload).any(|f| matches!(f.unwrap(), Frame::Stream { .. }));
            }
            if disrupt && data_packet && !replayed {
                if held.is_none() {
                    held = Some(output.clone());
                    continue;
                }
                // Deliver recovery first, twice, then the original ciphertext.
                socket.send(&output).unwrap();
                socket.send(held.as_ref().unwrap()).unwrap();
                replayed = true;
            }
            socket.send(&output).unwrap();
        }
        if opened
            && conn.data_sent == conn.max_data_peer
            && conn.streams.iter().flatten().any(|s| s.send.has_pending())
        {
            blocked += 1;
        }
        std::thread::sleep(Duration::from_micros(100));
    }
    server.join().unwrap();
    assert_eq!(received.len(), STREAMS);
    assert_eq!(finished.len(), STREAMS);
    assert_eq!(conn.data_sent, (BODY * STREAMS) as u64);
    assert!(grants > 100, "actual peer grants: {grants}");
    assert!(blocked > 0);
    assert_eq!(replayed, disrupt);
    eprintln!(
        "send-credit: disrupt={disrupt} requests={STREAMS} bytes={} grants={grants} blocked_polls={blocked}",
        BODY * STREAMS
    );
}

#[test]
fn quinn_small_connection_grants_resume_all_requests() {
    run(false);
}

#[test]
fn quinn_small_connection_grants_survive_lost_reordered_duplicate_data() {
    run(true);
}
