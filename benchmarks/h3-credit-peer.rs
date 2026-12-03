//! Independent delayed-reader peer for measuring connection-credit stalls.
//! Prints its address, then an exact body/FIN ledger after the client closes.

use anyhow::{Context, Result, ensure};
use bytes::{Buf, Bytes};
use std::sync::Arc;
use std::time::Duration;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    ensure!(
        args.len() == 6,
        "usage: peer requests window delay_ms chunk_delay_ms body_bytes"
    );
    let requests: usize = args[1].parse()?;
    let window: u32 = args[2].parse()?;
    let delay: u64 = args[3].parse()?;
    let chunk_delay: u64 = args[4].parse()?;
    let size: usize = args[5].parse()?;
    ensure!(
        requests > 0 && requests <= 2048 && size <= 1 << 20,
        "bounds"
    );
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?
        .block_on(async move {
            let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
            let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
            let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_single_cert(vec![certified.cert.der().clone()], key.into())?;
            tls.alpn_protocols = vec![b"h3".to_vec()];
            let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls))?;
            let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
            let mut transport = quinn::TransportConfig::default();
            transport.receive_window(window.into());
            transport.stream_receive_window((1u32 << 20).into());
            transport.max_concurrent_bidi_streams((requests as u32).into());
            config.transport_config(Arc::new(transport));
            let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse()?)?;
            println!("{}", serde_json::json!({"address": endpoint.local_addr()?.to_string()}));
            let run = async {
                let connection = endpoint.accept().await.context("no connection")?.await?;
                let start_reading = tokio::time::Instant::now() + Duration::from_millis(delay);
                let mut h3 = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(connection.clone())).await?;
                let mut tasks = tokio::task::JoinSet::new();
                let mut accepted = 0;
                let mut ledger = Vec::new();
                loop {
                    tokio::select! {
                        next = h3.accept(), if accepted < requests => {
                            let resolver = next?.context("peer closed before all requests")?;
                            accepted += 1;
                            tasks.spawn(async move {
                                let (request, mut stream) = resolver.resolve_request().await?;
                                ensure!(request.method() == http::Method::POST, "method");
                                ensure!(request.headers().get("content-length").context("content-length")?.to_str()?.parse::<usize>()? == size, "declared length");
                                tokio::time::sleep_until(start_reading).await;
                                let mut received = 0;
                                let mut chunks = 0;
                                loop {
                                    if chunk_delay > 0 { tokio::time::sleep(Duration::from_millis(chunk_delay)).await; }
                                    let Some(mut chunk) = stream.recv_data().await? else { break };
                                    chunks += 1;
                                    while chunk.has_remaining() {
                                        let data = chunk.chunk();
                                        for (i, byte) in data.iter().enumerate() {
                                            ensure!(*byte == pattern(received + i), "body mismatch at {}", received + i);
                                        }
                                        received += data.len();
                                        ensure!(received <= size, "body overflow");
                                        let len = data.len();
                                        chunk.advance(len);
                                    }
                                }
                                ensure!(received == size, "body truncated");
                                stream.send_response(http::Response::builder().status(200).header("content-length", "13").body(())?).await?;
                                stream.send_data(Bytes::from_static(b"hello world\r\n")).await?;
                                stream.finish().await?;
                                Ok::<_, anyhow::Error>(serde_json::json!({"bytes": received, "fin": true, "chunks": chunks}))
                            });
                        }
                        task = tasks.join_next(), if !tasks.is_empty() => {
                            ledger.push(task.context("missing task")???);
                            if ledger.len() == requests { break }
                        }
                    }
                }
                let reason = connection.closed().await;
                let stats = connection.stats();
                ensure!(matches!(reason, quinn::ConnectionError::ApplicationClosed(_)), "unexpected close: {reason}");
                println!("{}", serde_json::json!({"requests": ledger, "max_data": stats.frame_tx.max_data,
                    "acks_sent": stats.frame_tx.acks, "lost_packets": stats.path.lost_packets,
                    "datagrams_received": stats.udp_rx.datagrams, "datagrams_sent": stats.udp_tx.datagrams,
                    "stream_frames": stats.frame_rx.stream, "close": reason.to_string()}));
                Ok::<_, anyhow::Error>(())
            };
            tokio::time::timeout(Duration::from_secs(180), run).await??;
            Ok(())
        })
}

fn pattern(i: usize) -> u8 {
    (33 + (i * 31 + i / 251) % 90) as u8
}
