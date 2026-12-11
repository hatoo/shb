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

mod budget;
mod buf_ring;
mod clock;
mod fd_table;
mod http1;
mod http2;
mod http3;
// Independent validator retained as an oracle for ignored-metadata tests.
#[cfg(test)]
mod huffman;
mod inflight;
mod quic;
mod rate;
mod ready;
mod report;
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
    about = "io_uring HTTP/1.1 / HTTP/2 / HTTP/3 benchmarker"
)]
#[command(group = clap::ArgGroup::new("proto").args(["http2", "http3"]).multiple(false))]
pub struct Args {
    /// Target URL, e.g. http://127.0.0.1:8080/ or https://example.com/
    /// (TLS trusts every certificate: this is a benchmarker)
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

    /// Extra time after --duration: with --rate, drain queued and open requests
    /// (default 5s); otherwise requires --http2 and drains open responses.
    /// Rate mode reports unfinished work as unresolved; HTTP/2 without --rate
    /// counts it as errors. Elapsed time includes the drain.
    #[arg(long, value_name = "DURATION", value_parser = humantime::parse_duration,
        requires = "duration")]
    pub drain_timeout: Option<Duration>,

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

    /// How long to wait for a response before giving up on it (e.g. 30s).
    /// The request is counted as an error and its connection is replaced.
    /// Off by default, so a run against a server that stops answering waits
    /// rather than reporting
    #[arg(long, value_name = "DURATION", value_parser = humantime::parse_duration)]
    pub timeout: Option<Duration>,

    /// How many completions a worker holds out for, or 0 to work it out
    ///
    /// The other half of --batch-linger: the wait is when the kernel gives up
    /// filling this, so a batch that fills at once never reaches it. Worked out
    /// from the run otherwise - half of -p for HTTP/2, capped at 32, and a
    /// quarter of the connections a worker has for HTTP/1.1 and HTTP/3, capped
    /// at 8. Raising it is how HTTP/3 reaches --batch-linger at all, and is
    /// also how to make it much slower: at one connection a worker, holding out
    /// for 16 instead of 1 cost three quarters of the throughput.
    #[arg(long, value_name = "COMPLETIONS", default_value_t = 0, value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(0..=4096))]
    pub batch_size: usize,

    /// How long a worker may wait collecting completions, in microseconds
    ///
    /// A floor on one pass of the event loop, so a run's throughput is at most
    /// what it has in flight divided by this. The default suits a server that
    /// is itself the bottleneck, where the wait fits inside the server's own
    /// latency and costs nothing. Lower it when the server answers faster than
    /// shb can ask - it buys throughput and truer latencies for a few percent
    /// more CPU per request.
    ///
    /// Only bites where a worker holds out for more completions than arrive at
    /// once, which is --batch-size: left to itself that is HTTP/2 at more than
    /// a few streams, and nothing else. Setting the two together is what
    /// reaches the rest.
    #[arg(long, value_name = "MICROSECONDS", default_value_t = uring::DEFAULT_BATCH_LINGER, value_parser = clap::builder::RangedU64ValueParser::<u32>::new().range(1..=1_000_000))]
    pub batch_linger: u32,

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
    let batch_config = uring::BatchConfig {
        size: args.batch_size,
        linger: args.batch_linger,
    };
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
    if args.drain_timeout.is_some() && !args.http2 && args.rate.is_none() {
        bail!("--drain-timeout requires --http2 or --rate");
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

    // Distribute connections across threads; the remainder goes to the first
    let conns_per_thread: Vec<usize> = (0..threads)
        .map(|i| args.connections / threads + usize::from(i < args.connections % threads))
        .collect();
    let budget_per_thread = budget.split(threads);

    // Grow the shared Linux FD table before workers start opening sockets,
    // outside the measured run. Failure leaves ordinary startup unchanged.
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
                let connect_timeout = args.connect_timeout;
                let timeout = args.timeout;
                let busy_poll = args.busy_poll;
                let drain_timeout = args.drain_timeout;
                let http2 = args.http2;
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
                    drain: drain_timeout.unwrap_or(Duration::from_secs(5)),
                    latency_from: args.latency_from,
                });
                let trace_slot = trace.as_ref().map(|output| output.slots[i].clone());
                s.spawn(move || {
                    macro_rules! run_paced {
                        ($pace:expr) => {{
                            let pace = $pace;
                            if http3 {
                                return http3::run_worker_paced(
                                    target,
                                    connections,
                                    budget,
                                    batch_config,
                                    busy_poll,
                                    connect_timeout,
                                    timeout,
                                    parallel,
                                    pace,
                                    narrate,
                                );
                            } else if http2 {
                                return http2::run_worker_paced(
                                    target,
                                    tls,
                                    connections,
                                    budget,
                                    batch_config,
                                    busy_poll,
                                    http2::Timeouts {
                                        connect: connect_timeout,
                                        request: timeout,
                                        drain: if rate_config.is_some() {
                                            None
                                        } else {
                                            drain_timeout
                                        },
                                    },
                                    parallel,
                                    pace,
                                );
                            } else {
                                return http1::run_worker_paced(
                                    target,
                                    tls,
                                    connections,
                                    budget,
                                    batch_config,
                                    connect_timeout,
                                    timeout,
                                    busy_poll,
                                    pace,
                                );
                            }
                        }};
                    }
                    if let Some(config) = rate_config {
                        let pace = rate::FixedRate::new(config, connections)?;
                        if let Some(slot) = trace_slot {
                            run_paced!(trace::Traced::new(pace, bench_start, slot, connections));
                        }
                        run_paced!(pace);
                    }
                    if let Some(slot) = trace_slot {
                        run_paced!(trace::Traced::new(
                            rate::Unlimited,
                            bench_start,
                            slot,
                            connections
                        ));
                    }
                    if http3 {
                        http3::run_worker(
                            target,
                            connections,
                            budget,
                            batch_config,
                            busy_poll,
                            connect_timeout,
                            timeout,
                            parallel,
                            narrate,
                        )
                    } else if http2 {
                        http2::run_worker(
                            target,
                            tls,
                            connections,
                            budget,
                            batch_config,
                            busy_poll,
                            http2::Timeouts {
                                connect: connect_timeout,
                                request: timeout,
                                drain: drain_timeout,
                            },
                            parallel,
                        )
                    } else {
                        http1::run_worker(
                            target,
                            tls,
                            connections,
                            budget,
                            batch_config,
                            connect_timeout,
                            timeout,
                            busy_poll,
                        )
                    }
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
