//! Bounded, independent Quinn peer for the ordered GOAWAY experiment.
//! Adapted from hatoo/xdp-http examples/h3-goaway-peer.rs at 5d93918 (MIT).
//!
//! One complete request window per connection; no deliberate response delay.
//! JSONL records queued work, not delivery. Reconcile it with client samples.
use anyhow::{Context, Result, ensure};
use clap::{Parser, ValueEnum};
use std::{
    fs::{File, OpenOptions},
    io::{BufWriter, Write},
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

// Literal QPACK: GET https://localhost/, and :status 200/content-length 13.
// Deliberately do not import the client's protocol implementation.
const REQUEST: &[u8] = b"\x01\x10\0\0\xd1\xd7\x50\x09localhost\xc1";
const RESPONSE: &[u8] = b"\x01\x07\0\0\xd9\x54\x0213\0\x0dxxxxxxxxxxxxx";

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Mode {
    Half,
    Empty,
}

#[derive(Parser, Debug)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:0")]
    bind: SocketAddr,
    #[arg(long, default_value_t = 512)]
    streams: u32,
    #[arg(long, value_enum, default_value = "half")]
    mode: Mode,
    #[arg(long, default_value_t = 256)]
    max_live: usize,
    /// In half mode, reject only on the first N connections. Later full windows
    /// let a fixed-count client retry its remaining budget and drain completely.
    #[arg(long)]
    half_connections: Option<u64>,
    #[arg(long)]
    ready: PathBuf,
    #[arg(long)]
    events: PathBuf,
    #[arg(long)]
    stop: PathBuf,
}

type Log = Arc<Mutex<BufWriter<File>>>;

fn record(log: &Log, row: &str) -> Result<()> {
    let mut log = log.lock().map_err(|_| anyhow::anyhow!("poisoned ledger"))?;
    writeln!(log, "{row}")?;
    log.flush()?;
    Ok(())
}

fn goaway(cutoff: u32) -> Vec<u8> {
    if cutoff < 64 {
        vec![7, 1, cutoff as u8]
    } else if cutoff < 16384 {
        let mut frame = vec![7, 2];
        frame.extend_from_slice(&((cutoff as u16) | 0x4000).to_be_bytes());
        frame
    } else {
        let mut frame = vec![7, 4];
        frame.extend_from_slice(&(cutoff | 0x8000_0000).to_be_bytes());
        frame
    }
}

async fn serve(incoming: quinn::Incoming, id: u64, args: Arc<Args>, log: Log) -> Result<()> {
    let connection = match incoming.await {
        Ok(connection) => connection,
        Err(quinn::ConnectionError::ConnectionClosed(close))
            if close.error_code == quinn::TransportErrorCode::APPLICATION_ERROR =>
        {
            // A duration-end application close uses transport code 0xc before
            // 1-RTT (RFC 9000 10.2.3). No request could have been accepted.
            record(
                &log,
                &format!(
                    "{{\"event\":\"unstarted\",\"id\":{id},\"phase\":\"handshake\",\"requests\":0,\"control_bytes\":0,\"transport_close\":12,\"application_close\":null}}"
                ),
            )?;
            return Ok(());
        }
        Err(quinn::ConnectionError::ApplicationClosed(close))
            if close.error_code.into_inner() == 0x100 =>
        {
            record(
                &log,
                &format!(
                    "{{\"event\":\"unstarted\",\"id\":{id},\"phase\":\"connected\",\"requests\":0,\"control_bytes\":0,\"transport_close\":null,\"application_close\":256}}"
                ),
            )?;
            return Ok(());
        }
        Err(quinn::ConnectionError::LocallyClosed) if args.stop.exists() => {
            // The harness stopped after the client exited. A final handshake
            // can still be pending even though no HTTP request was started.
            record(
                &log,
                &format!(
                    "{{\"event\":\"unstarted\",\"id\":{id},\"phase\":\"handshake\",\"requests\":0,\"control_bytes\":0,\"transport_close\":null,\"application_close\":null,\"shutdown\":true}}"
                ),
            )?;
            return Ok(());
        }
        Err(error) => return Err(error).context("handshake"),
    };
    // Do not replenish request credit after finishing the accepted prefix.
    // The initial advertised credit still permits exactly one full window.
    connection.set_max_concurrent_bi_streams(0_u32.into());
    let mut control = None;
    let mut control_bytes = 0;
    let mut requests_seen = 0;
    let mut replies = Vec::with_capacity(args.streams as usize);
    let accepted = match args.mode {
        Mode::Half if args.half_connections.is_none_or(|limit| id < limit) => args.streams / 2,
        _ => args.streams,
    };
    let batch = async {
        let stream = connection.open_uni().await?;
        stream.set_priority(i32::MAX)?;
        control = Some(stream);
        let control = control.as_mut().unwrap();
        control.write_all(&[0, 4, 0]).await?;
        control_bytes = 3;
        for index in 0..args.streams {
            let (send, mut receive) = connection.accept_bi().await?;
            requests_seen += 1;
            ensure!(
                u64::from(send.id()) == u64::from(index) * 4,
                "unexpected stream ID"
            );
            ensure!(
                receive.read_to_end(REQUEST.len()).await? == REQUEST,
                "unexpected request"
            );
            replies.push(send);
        }
        control.write_all(&goaway(accepted * 4)).await?;
        for send in replies.iter_mut().take(accepted as usize) {
            send.write_all(RESPONSE).await?;
            send.finish()?;
        }
        Ok::<_, anyhow::Error>(())
    };
    let result = tokio::time::timeout(Duration::from_secs(15), batch).await;
    if !matches!(&result, Ok(Ok(()))) {
        if requests_seen == 0
            && args.stop.exists()
            && matches!(
                connection.close_reason(),
                Some(quinn::ConnectionError::LocallyClosed)
            )
        {
            record(
                &log,
                &format!(
                    "{{\"event\":\"unstarted\",\"id\":{id},\"phase\":\"connected\",\"requests\":0,\"control_bytes\":{control_bytes},\"transport_close\":null,\"application_close\":null,\"shutdown\":true}}"
                ),
            )?;
            return Ok(());
        }
        if requests_seen == 0
            && matches!(connection.close_reason(), Some(quinn::ConnectionError::ApplicationClosed(close))
                if close.error_code.into_inner() == 0x100)
        {
            record(
                &log,
                &format!(
                    "{{\"event\":\"unstarted\",\"id\":{id},\"phase\":\"connected\",\"requests\":0,\"control_bytes\":{control_bytes},\"transport_close\":null,\"application_close\":256}}"
                ),
            )?;
            return Ok(());
        }
        record(
            &log,
            &format!(
                "{{\"event\":\"partial\",\"id\":{id},\"requests\":{}}}",
                requests_seen
            ),
        )?;
        result.context("batch deadline")??;
    }
    record(
        &log,
        &format!(
            "{{\"event\":\"batch\",\"id\":{id},\"requests\":{},\"accepted\":{accepted},\"cancelled\":{},\"cutoff\":{},\"response_bytes\":{}}}",
            replies.len(),
            args.streams - accepted,
            accepted * 4,
            u64::from(accepted) * RESPONSE.len() as u64
        ),
    )?;
    // Keep the critical stream and rejected send halves open. Dropping either
    // here would inject FIN/RESET into the workload. A drained client can
    // retire without a final ACK, so ACKs cannot be used as completion counts.
    let reason = connection.closed().await;
    let application_close = match &reason {
        quinn::ConnectionError::ApplicationClosed(close) => {
            close.error_code.into_inner().to_string()
        }
        _ => "null".into(),
    };
    record(
        &log,
        &format!(
            "{{\"event\":\"retired\",\"id\":{id},\"idle\":{},\"application_close\":{application_close}}}",
            matches!(reason, quinn::ConnectionError::TimedOut)
        ),
    )?;
    drop((control, replies));
    Ok(())
}

async fn run(args: Args) -> Result<()> {
    ensure!(
        (2..=4096).contains(&args.streams) && args.streams.is_multiple_of(2),
        "streams must be even, 2..4096"
    );
    ensure!(
        (1..=512).contains(&args.max_live),
        "max-live must be 1..512"
    );
    ensure!(!args.stop.exists(), "stop file already exists");
    let log = Arc::new(Mutex::new(BufWriter::new(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&args.events)?,
    )));
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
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
        .max_concurrent_bidi_streams(args.streams.into())
        .max_concurrent_uni_streams(3_u32.into())
        .stream_receive_window(256_u32.into())
        .receive_window((4_u32 << 20).into())
        .max_idle_timeout(Some(Duration::from_secs(3).try_into()?));
    config.transport_config(Arc::new(transport));
    let endpoint = quinn::Endpoint::server(config, args.bind)?;
    writeln!(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&args.ready)?,
        "{}",
        endpoint.local_addr()?
    )?;
    record(
        &log,
        &format!(
            "{{\"event\":\"config\",\"streams\":{},\"max_live\":{},\"response_bytes\":{},\"mode\":\"{}\"}}",
            args.streams,
            args.max_live,
            RESPONSE.len(),
            match args.mode {
                Mode::Half => "half",
                Mode::Empty => "empty",
            }
        ),
    )?;
    let args = Arc::new(args);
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
                record(&log, &format!("{{\"event\":\"admitted\",\"id\":{id}}}"))?;
                tasks.spawn(serve(incoming, id, args.clone(), log.clone()));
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
        &format!(
            "{{\"event\":\"summary\",\"admitted\":{admitted},\"refused\":{refused},\"failed\":{failed},\"peak_live\":{peak}}}"
        ),
    )?;
    ensure!(
        refused == 0 && failed == 0,
        "refused or failed connection; see ledger"
    );
    Ok(())
}

fn main() -> Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(run(Args::parse()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cutoff_width_boundaries() {
        assert_eq!(goaway(0), [7, 1, 0]);
        assert_eq!(goaway(60), [7, 1, 60]);
        assert_eq!(goaway(64), [7, 2, 0x40, 0x40]);
        assert_eq!(goaway(8192), [7, 2, 0x60, 0]);
        assert_eq!(goaway(16384), [7, 4, 0x80, 0, 0x40, 0]);
    }
}
