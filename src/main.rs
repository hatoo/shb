// musl's allocator costs HTTP/2 31% more userspace CPU per request and 13% of
// its throughput, and HTTP/3 10% and 2%; HTTP/1.1 does not notice, spending
// 96% of its time in the kernel. Replacing it is what lets the released
// binaries be static musl ones without giving that up. On glibc it measures as
// no change either way, so it is on by default rather than per-target.
//
// HTTP/3 used to be the one that suffered - 36% of its throughput - and is now
// the one that barely does, because it makes a twentieth of the allocations it
// made then.
#[cfg(feature = "mimalloc")]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod backend;
mod budget;
mod buf_ring;
mod clock;
#[cfg(target_os = "linux")]
mod fd_table;
mod http1;
mod http2;
mod http3;
mod readiness;
// Independent validator retained as an oracle for ignored-metadata tests.
#[cfg(test)]
mod huffman;
mod inflight;
mod quic;
mod rate;
mod ready;
mod report;
#[cfg(target_os = "linux")]
mod shutdown;
#[cfg(not(target_os = "linux"))]
#[path = "shutdown_portable.rs"]
mod shutdown;
mod stats;
mod status;
mod target;
mod tls;
mod trace;

#[cfg(test)]
#[path = "../tests/support/body_normalization.rs"]
mod body_normalization;
#[cfg(test)]
#[path = "../tests/support/credit_recovery.rs"]
mod credit_recovery;
#[cfg(test)]
#[path = "../tests/support/h2_completion_accounting.rs"]
mod h2_completion_accounting;
#[cfg(test)]
#[path = "../tests/support/h2_continuation.rs"]
mod h2_continuation;
#[cfg(test)]
#[path = "../tests/support/h2_handshake.rs"]
mod h2_handshake;
#[cfg(test)]
#[path = "../tests/support/h2_peer.rs"]
mod h2_peer;
#[cfg(test)]
#[path = "../tests/support/h2_send_accounting.rs"]
mod h2_send_accounting;
#[cfg(test)]
#[path = "../tests/support/h2_shutdown.rs"]
mod h2_shutdown;
#[cfg(test)]
#[path = "../tests/support/h2_status_names.rs"]
mod h2_status_names;
#[cfg(test)]
#[path = "../tests/support/h3_handshake.rs"]
mod h3_handshake;
#[cfg(test)]
#[path = "../tests/support/h3_status_names.rs"]
mod h3_status_names;
#[cfg(test)]
#[path = "../tests/support/h3_timeout.rs"]
mod h3_timeout;
#[cfg(all(target_os = "linux", feature = "io-uring"))]
mod uring;

use std::time::Duration;

use crate::clock::Instant;

use anyhow::{Context, Result, bail};
use clap::Parser;

use crate::budget::Budget;
use crate::report::{print_json_report, print_report};
use crate::stats::Stats;
use crate::target::parse_target_owned;

/// Is this an interim response that does not finish the message?
///
/// A 1xx (RFC 9110 Section 15.2) is informational: the real response follows
/// it on the same exchange, so recording one as the answer would report
/// whatever the server sent as a hint - a 103 Early Hints, say - in place of
/// the status the request actually got.
pub fn is_informational(status: u16) -> bool {
    (100..200).contains(&status)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum LatencyFrom {
    Send,
    Scheduled,
}

#[derive(Parser)]
#[command(
    name = "shb",
    version,
    about = "HTTP/1.1 / HTTP/2 / HTTP/3 benchmarker"
)]
#[command(group = clap::ArgGroup::new("proto").args(["http2", "http3"]).multiple(false))]
pub struct Args {
    /// Worker I/O backend (batch options only apply to io-uring)
    #[arg(long, value_enum, default_value = backend::DEFAULT_BACKEND)]
    pub backend: backend::Backend,

    /// HTTP or HTTPS target URL. TLS certificate verification is disabled.
    pub url: String,

    /// Number of concurrent connections
    #[arg(short, long, default_value_t = 50, value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..))]
    pub connections: usize,

    /// Total number of requests
    #[arg(short = 'n', long, default_value_t = 200, conflicts_with = "duration")]
    pub requests: u64,

    /// Run for this long instead of a fixed request count (e.g. 10s, 1m30s)
    #[arg(short = 'z', long, value_parser = humantime::parse_duration)]
    pub duration: Option<Duration>,

    /// Stop issuing at --duration and wait for all started requests to finish.
    /// By default unfinished requests are excluded from results. With --rate,
    /// queued requests remain unissued. Use --timeout to bound stalled requests.
    #[arg(long, requires = "duration", conflicts_with = "requests")]
    pub drain: bool,

    /// Schedule this many requests per second across all workers
    #[arg(short = 'R', long, value_name = "REQ/S", value_parser = clap::value_parser!(u64).range(1..=1_000_000_000))]
    pub rate: Option<u64>,

    /// Latency origin; scheduled includes time waiting for a connection/stream
    #[arg(long, value_enum, default_value_t = LatencyFrom::Send)]
    pub latency_from: LatencyFrom,

    /// HTTP method (defaults to GET, or POST when -d is given, like curl)
    #[arg(short = 'm', long)]
    pub method: Option<String>,

    /// Custom HTTP header (repeatable). Example: -H "Accept: application/json"
    #[arg(short = 'H', long = "header", value_name = "HEADER")]
    pub headers: Vec<String>,

    /// HTTP request body. @file reads the file, @- reads stdin (like curl;
    /// carriage returns and newlines are stripped from file/stdin data)
    #[arg(short = 'd', long = "data", value_name = "BODY")]
    pub body: Option<String>,

    /// Connection establishment timeout (e.g. 5s, 500ms)
    #[arg(long, default_value = "5s", value_parser = humantime::parse_duration)]
    pub connect_timeout: Duration,

    /// Response timeout (e.g. 30s), disabled by default. A timeout closes
    /// the connection and counts outstanding requests on it as errors.
    /// Without a timeout, a counted run can hang if the peer stops responding.
    #[arg(long, value_name = "DURATION", value_parser = humantime::parse_duration)]
    pub timeout: Option<Duration>,

    /// Target completions per wait, or 0 for automatic sizing
    ///
    /// HTTP/2 uses half of -p (1 to 32). Without --rate or --request-trace,
    /// the next target is capped at the worker's connection count when a
    /// receive completes the full stream limit or the worker completes 128
    /// or more responses in one batch. With one worker, up to 4 connections
    /// and -p of at least 512, a batch of 512 or more responses halves
    /// this cap (rounded up). Single-threaded h2c with 4 to 8
    /// connections, 8 to 32 streams per connection and no --rate uses a
    /// quarter of the connections (1 or 2). HTTP/1.1 and HTTP/3 use a
    /// quarter of the connections per worker (1 to 8). Kernels without
    /// min_wait_usec support always wait for one completion.
    #[arg(long, value_name = "COMPLETIONS", default_value_t = 0, value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(0..=4096))]
    pub batch_size: usize,

    /// Time to collect a partial batch, in microseconds
    ///
    /// A full batch can return immediately. After this interval, one completion
    /// is enough to wake the worker. With none ready, the worker can keep waiting.
    /// This setting has no effect when the batch size is one.
    /// The default is 500 µs, or 50 µs for HTTP/2 with one connection,
    /// 8 to 32 streams, automatic batch size and no --rate or --request-trace.
    #[arg(long, value_name = "MICROSECONDS", value_parser = clap::builder::RangedU64ValueParser::<u32>::new().range(1..=1_000_000))]
    pub batch_linger: Option<u32>,

    /// Poll continuously for completions instead of sleeping
    ///
    /// May improve throughput at the cost of keeping every worker CPU busy,
    /// including while the server is idle or slow. Applies to all protocols
    /// without --rate; replaces --batch-size and --batch-linger waiting.
    #[arg(long, conflicts_with_all = ["rate", "batch_size", "batch_linger"])]
    pub busy_poll: bool,

    /// Number of worker threads
    #[arg(short = 't', long, default_value_t = default_threads(), value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..))]
    pub threads: usize,

    /// Save every request attempt to Parquet after the run (kept in memory during measurement)
    #[arg(long, value_name = "FILE")]
    pub request_trace: Option<std::path::PathBuf>,

    /// Print the report as JSON
    #[arg(short = 'j', long)]
    pub json: bool,

    /// Use HTTP/2 (prior knowledge on http://, ALPN "h2" on https://)
    #[arg(long)]
    pub http2: bool,

    /// Allow a 4096-byte HPACK dynamic table for HTTP/2 responses
    #[arg(long, requires = "http2")]
    pub h2_dynamic_table: bool,

    /// Use HTTP/3 over QUIC (https:// URLs only)
    #[arg(long)]
    pub http3: bool,

    /// Close the connection after every response instead of reusing it
    /// (sends "Connection: close"; HTTP/1.1 only)
    #[arg(long, conflicts_with = "proto")]
    pub disable_keepalive: bool,

    /// Number of concurrent streams per connection (HTTP/2 and HTTP/3)
    #[arg(
        short = 'p',
        long,
        default_value_t = 1,
        value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..),
        requires = "proto"
    )]
    pub parallel: usize,
}

impl Args {
    fn batch_config(&self, tls: bool) -> backend::BatchConfig {
        // Small h2c runs can refill streams sooner with a lower target.
        // Keep the stream-based target for larger batches and multiple
        // workers, where the extra wakeups can cost throughput.
        let small_h2 = self.batch_size == 0
            && self.http2
            && self.rate.is_none()
            && (8..=32).contains(&self.parallel);
        let size = if small_h2 && !tls && self.threads == 1 && (4..=8).contains(&self.connections) {
            self.connections / 4
        } else {
            self.batch_size
        };
        // On a lone socket, split responses can leave a partial batch
        // waiting for the timer with no other connection to wake it.
        let default_linger = if small_h2 && self.connections == 1 && self.request_trace.is_none() {
            50
        } else {
            backend::DEFAULT_BATCH_LINGER
        };
        backend::BatchConfig {
            size,
            linger: self.batch_linger.unwrap_or(default_linger),
        }
    }
}

/// Default number of threads (number of physical CPU cores)
fn default_threads() -> usize {
    num_cpus::get_physical().max(1)
}

/// Resolve the -d value like curl: `@file` reads a file, `@-` reads stdin,
/// anything else is the literal body. For `@` sources curl strips carriage
/// returns and newlines, so we do the same.
fn resolve_body(arg: Option<&str>) -> anyhow::Result<Option<Vec<u8>>> {
    use std::io::Read;
    let Some(arg) = arg else {
        return Ok(None);
    };
    let Some(source) = arg.strip_prefix('@') else {
        return Ok(Some(arg.as_bytes().to_vec()));
    };
    let mut data = Vec::new();
    if source == "-" {
        std::io::stdin()
            .read_to_end(&mut data)
            .context("failed to read body from stdin")?;
    } else {
        data =
            std::fs::read(source).with_context(|| format!("failed to read body file {source}"))?;
    }
    strip_body_newlines(&mut data);
    Ok(Some(data))
}

fn strip_body_newlines(data: &mut Vec<u8>) {
    data.retain(|&b| b != b'\r' && b != b'\n');
}

fn main() -> Result<()> {
    let args = Args::parse();
    // curl semantics: -d implies POST unless a method was given explicitly
    let method = args
        .method
        .clone()
        .unwrap_or_else(|| if args.body.is_some() { "POST" } else { "GET" }.to_string());
    let body = resolve_body(args.body.as_deref())?;
    let target = parse_target_owned(
        &args.url,
        &method,
        &args.headers,
        body,
        args.disable_keepalive,
        !args.http2 && !args.http3,
    )?;

    // Print the report even when interrupted with Ctrl-C: the handler sets a
    // flag and wakes paced workers; unpaced workers retain bounded waits.
    shutdown::install();

    if args.http3 && !target.tls {
        bail!("--http3 requires an https:// URL");
    }

    if args.latency_from == LatencyFrom::Scheduled && args.rate.is_none() {
        bail!("--latency-from scheduled requires --rate");
    }
    // Shared TLS configuration for the TCP protocols (https URLs only); the
    // HTTP/3 worker builds its own QUIC TLS configuration
    let tls_setup = if target.tls && !args.http3 {
        let alpn: &[u8] = if args.http2 { b"h2" } else { b"http/1.1" };
        Some(tls::setup(&target.host, alpn)?)
    } else {
        None
    };

    // -n and -z are mutually exclusive, so what ends the run is one value
    let budget = match args.duration {
        Some(d) => Budget::Duration(d),
        None => Budget::Requests(args.requests),
    };

    // Each thread gets at least one connection
    let threads = args.threads.min(args.connections);
    let batch_config = args.batch_config(target.tls);

    // Distribute connections across threads; the remainder goes to the first
    let conns_per_thread: Vec<usize> = (0..threads)
        .map(|i| args.connections / threads + usize::from(i < args.connections % threads))
        .collect();
    let budget_per_thread = budget.split(threads);

    // Grow the shared Linux FD table before workers start opening sockets,
    // outside the measured run. Failure leaves ordinary startup unchanged.
    #[cfg(target_os = "linux")]
    let _ = fd_table::reserve(args.connections, threads);

    let trace = args
        .request_trace
        .as_deref()
        .map(|path| trace::Output::new(path, threads))
        .transpose()?;
    let trace_wall = trace.as_ref().map(|_| std::time::SystemTime::now());
    let narrate = std::env::var_os("SHB_DEBUG").is_some();
    let bench_start = Instant::now();
    let results: Vec<Result<Stats>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|i| {
                let target = &target;
                let connections = conns_per_thread[i];
                let budget = budget_per_thread[i];
                // FixedRate owns the schedule and uses the global benchmark epoch.
                let timeouts = budget::Timeouts {
                    connect: args.connect_timeout,
                    request: args.timeout,
                    drain: args.drain,
                };
                let busy_poll = args.busy_poll;
                let http2 = args.http2;
                let h2_dynamic_table = args.h2_dynamic_table;
                let http3 = args.http3;
                let parallel = args.parallel;
                let tls = tls_setup.as_ref();
                let rate_config = args.rate.map(|rate| rate::Config {
                    rate,
                    epoch: bench_start,
                    worker: i,
                    workers: threads,
                    budget: match args.duration {
                        Some(d) => Budget::Duration(d),
                        None => Budget::Requests(args.requests),
                    },
                    latency_from: args.latency_from,
                });
                let trace_slot = trace.as_ref().map(|output| output.slots[i].clone());
                s.spawn(move || {
                    macro_rules! run_backend {
                        ($worker:ty,$pace:expr,$h1pace:expr) => {{
                            if http3 {
                                return http3::run_worker_paced::<$worker, _>(
                                    target,
                                    connections,
                                    budget,
                                    batch_config,
                                    busy_poll,
                                    timeouts,
                                    parallel,
                                    $pace,
                                    narrate,
                                );
                            } else if http2 {
                                return http2::run_worker_paced::<$worker, _>(
                                    target,
                                    tls,
                                    connections,
                                    budget,
                                    http2::WorkerBatchConfig {
                                        batch: batch_config,
                                        workers: threads,
                                    },
                                    busy_poll,
                                    timeouts,
                                    parallel,
                                    h2_dynamic_table,
                                    $pace,
                                );
                            } else {
                                return http1::run_worker_paced::<$worker, _>(
                                    target,
                                    tls,
                                    connections,
                                    budget,
                                    batch_config,
                                    timeouts,
                                    busy_poll,
                                    $h1pace,
                                );
                            }
                        }};
                    }
                    macro_rules! run_paced {
                        ($pace:expr) => {
                            run_paced!($pace, $pace)
                        };
                        ($pace:expr, $h1pace:expr) => {
                            match args.backend {
                                #[cfg(all(target_os = "linux", feature = "io-uring"))]
                                backend::Backend::IoUring => {
                                    run_backend!(io_uring::IoUring, $pace, $h1pace)
                                }
                                backend::Backend::Polling => {
                                    run_backend!(readiness::Polling, $pace, $h1pace)
                                }
                            }
                        };
                    }
                    if let Some(config) = rate_config {
                        let pace = rate::FixedRate::new(config, connections)?;
                        if let Some(slot) = trace_slot {
                            run_paced!(
                                trace::Traced::<_>::new(pace, bench_start, slot, connections),
                                trace::Traced::<_, trace::SingleActive>::new(
                                    pace,
                                    bench_start,
                                    slot,
                                    connections
                                )
                            );
                        }
                        run_paced!(pace);
                    }
                    if let Some(slot) = trace_slot {
                        run_paced!(
                            trace::Traced::<_>::new(
                                rate::Unlimited,
                                bench_start,
                                slot,
                                connections
                            ),
                            trace::Traced::<_, trace::SingleActive>::new(
                                rate::Unlimited,
                                bench_start,
                                slot,
                                connections
                            )
                        );
                    }
                    run_paced!(rate::Unlimited);
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| match h.join() {
                Ok(r) => r,
                Err(_) => Err(anyhow::anyhow!("worker thread panicked")),
            })
            .collect()
    });
    let elapsed = bench_start.elapsed();

    if let Some(trace) = trace {
        trace
            .write(
                &args,
                trace_wall.unwrap(),
                elapsed,
                results.iter().all(Result::is_ok),
            )
            .context("write request trace")?;
    }
    let mut stats = stats::merge_workers(results)?;

    if args.json {
        print_json_report(&args, threads, &mut stats, elapsed)?;
    } else {
        print_report(&args, threads, &mut stats, elapsed);
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux", feature = "io-uring"))]
type TestWorker = io_uring::IoUring;
#[cfg(all(test, not(all(target_os = "linux", feature = "io-uring"))))]
type TestWorker = readiness::Polling;
