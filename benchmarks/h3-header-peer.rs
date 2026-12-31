//! Bounded persistent Quinn peer for native Huffman validation measurements.
//! Endpoint setup adapted from hatoo/xdp-http's h3-goaway-peer (MIT, 5d93918).
//! Wire bytes are generated and checked independently by h3_header_native.py.
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use clap::Parser;
use serde_json::json;
use std::{
    fs::{File, OpenOptions},
    io::{BufWriter, Write},
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

const REQUEST: &[u8] = b"\x01\x10\0\0\xd1\xd7\x50\x09localhost\xc1";

#[derive(Parser, Debug)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:0")]
    bind: SocketAddr,
    #[arg(long, default_value_t = 64)]
    streams: u32,
    #[arg(long, default_value_t = 64)]
    max_live: usize,
    #[arg(long, default_value_t = 4)]
    threads: usize,
    /// Pad application datagrams to the current UDP payload MTU.
    #[arg(long)]
    pad_to_mtu: bool,
    /// Complete HEADERS + DATA response, including the 13-byte body.
    #[arg(long)]
    response: PathBuf,
    #[arg(long)]
    ready: PathBuf,
    #[arg(long)]
    events: PathBuf,
    #[arg(long)]
    stop: PathBuf,
}

type Log = Arc<Mutex<BufWriter<File>>>;

fn record(log: &Log, row: serde_json::Value) -> Result<()> {
    let mut log = log.lock().map_err(|_| anyhow::anyhow!("poisoned ledger"))?;
    writeln!(log, "{row}")?;
    log.flush()?;
    Ok(())
}

async fn serve(incoming: quinn::Incoming, id: u64, response: Bytes, log: Log) -> Result<()> {
    let connection = incoming.await.context("handshake")?;
    let mut control = connection.open_uni().await?;
    control.write_all(&[0, 4, 0]).await?;
    let mut requests = 0_u64;
    let mut finished = 0_u64;
    let mut wire_bytes = 0_u64;
    let started = std::time::Instant::now();
    // A single task per connection. QUIC send_window bounds queued response data;
    // write_chunk waits for credit without allocating a task per request.
    let reason = loop {
        let (mut send, mut receive) = match connection.accept_bi().await {
            Ok(streams) => streams,
            Err(reason) => break reason,
        };
        ensure!(u64::from(send.id()) == requests * 4, "request stream order");
        let request =
            tokio::time::timeout(Duration::from_secs(10), receive.read_to_end(REQUEST.len()))
                .await
                .context("request deadline")??;
        ensure!(request == REQUEST, "unexpected request bytes or FIN");
        requests += 1;
        send.write_chunk(response.clone()).await?;
        send.finish()?;
        finished += 1;
        wire_bytes += response.len() as u64;
    };
    let normal = matches!(&reason, quinn::ConnectionError::ApplicationClosed(close)
        if close.error_code.into_inner() == 0x100);
    let stats = connection.stats();
    record(
        &log,
        json!({"event":"connection", "id":id, "requests":requests,
        "finished":finished, "response_bytes":wire_bytes, "normal_close":normal,
        "close":format!("{reason:?}"), "seconds":started.elapsed().as_secs_f64(),
        "lost_packets":stats.path.lost_packets, "sent_packets":stats.path.sent_packets,
        "udp_tx_datagrams":stats.udp_tx.datagrams, "udp_tx_bytes":stats.udp_tx.bytes, "udp_rx_datagrams":stats.udp_rx.datagrams,
        "congestion_events":stats.path.congestion_events}),
    )?;
    // Keep the critical stream open until the client closes after its final FIN.
    drop(control);
    ensure!(normal, "unexpected terminal: {reason:?}");
    Ok(())
}

async fn run(args: Args) -> Result<()> {
    ensure!(
        (1..=1024).contains(&args.streams),
        "streams must be 1..1024"
    );
    ensure!(
        (1..=256).contains(&args.max_live),
        "max-live must be 1..256"
    );
    ensure!(!args.stop.exists(), "stop file exists");
    let response: Bytes = std::fs::read(&args.response)?.into();
    ensure!(
        (24..=32768).contains(&response.len()),
        "response size outside bounds"
    );
    let log = Arc::new(Mutex::new(BufWriter::new(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&args.events)?,
    )));
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    #[allow(
        deprecated,
        reason = "retain ring and the existing benchmark TLS algorithms"
    )]
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(vec![certified.cert.der().clone()], key.into())?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls))?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .pad_to_mtu(args.pad_to_mtu)
        .max_concurrent_bidi_streams(args.streams.into())
        .max_concurrent_uni_streams(3_u32.into())
        .stream_receive_window(256_u32.into())
        .receive_window((1_u32 << 20).into())
        .send_window(8_u64 << 20)
        .max_idle_timeout(Some(Duration::from_secs(3).try_into()?));
    config.transport_config(Arc::new(transport));
    let endpoint = quinn::Endpoint::server(config, args.bind)?;
    record(
        &log,
        json!({"event":"config", "streams":args.streams,
        "max_live":args.max_live, "threads":args.threads,
        "response_bytes":response.len(), "pad_to_mtu":args.pad_to_mtu, "send_window":8_u64 << 20}),
    )?;
    writeln!(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&args.ready)?,
        "{}",
        endpoint.local_addr()?
    )?;
    let mut tasks = tokio::task::JoinSet::new();
    let mut tick = tokio::time::interval(Duration::from_millis(20));
    let (mut admitted, mut refused, mut failed, mut peak) = (0_u64, 0_u64, 0_u64, 0_usize);
    loop {
        tokio::select! {
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                if tasks.len() >= args.max_live {
                    incoming.refuse();
                    refused += 1;
                    continue;
                }
                let id = admitted;
                admitted += 1;
                tasks.spawn(serve(incoming, id, response.clone(), log.clone()));
                peak = peak.max(tasks.len());
            }
            result = tasks.join_next(), if !tasks.is_empty() => {
                if !matches!(result, Some(Ok(Ok(())))) {
                    failed += 1;
                    eprintln!("connection task failed: {result:?}");
                }
            }
            _ = tick.tick() => if args.stop.exists() { break },
        }
    }
    endpoint.close(0x100_u32.into(), b"trial ended");
    while let Some(result) = tasks.join_next().await {
        if !matches!(result, Ok(Ok(()))) {
            failed += 1;
            eprintln!("connection task failed at shutdown: {result:?}");
        }
    }
    endpoint.wait_idle().await;
    record(
        &log,
        json!({"event":"summary", "admitted":admitted,
        "refused":refused, "failed":failed, "peak_live":peak}),
    )?;
    ensure!(
        refused == 0 && failed == 0,
        "peer refused/failed connections"
    );
    Ok(())
}

fn main() -> Result<()> {
    let args = Args::parse();
    ensure!((1..=16).contains(&args.threads), "threads must be 1..16");
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(args.threads)
        .enable_all()
        .build()?
        .block_on(run(args))
}
