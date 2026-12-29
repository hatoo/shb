# shb — Simple HTTP Benchmarker

[![CI](https://github.com/hatoo/shb/actions/workflows/ci.yml/badge.svg)](https://github.com/hatoo/shb/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/shb.svg)](https://crates.io/crates/shb)

shb benchmarks HTTP/1.1, HTTP/2 and HTTP/3 on Linux, macOS and Windows.
Run at full throughput or set a request rate with `-R`. Each run reports
response codes, errors, throughput and latency percentiles.

```console
$ shb -z 10s -c 100 http://127.0.0.1:8080/
```

[Install](#install) · [Choose a backend](#io-backends) · [Usage](#usage) · [Output](#output)

| Platform | Default backend | Other options |
| --- | --- | --- |
| Linux | `io-uring` | `--backend polling` uses epoll |
| macOS | `polling` via kqueue | |
| Windows | `polling` via IOCP | |

All three protocols work with either backend. On Linux, use `--backend polling`
if the kernel or a container policy blocks io_uring.

## Throughput on Linux

The Linux measurements below use the default `io_uring` backend.
Each client used 16 threads against nginx on the same 16-core machine.
For each configuration, we tested shb with and without `--busy-poll`
and used the higher median of three runs per mode.

| Protocol | Config | shb | shb mode | [wrk] | [h2load] |
| --- | --- | ---: | --- | ---: | ---: |
| HTTP/1.1 | 1000 connections | **968,495** | `--busy-poll` | 825,529† | 750,827 |
| HTTP/2 (h2c) | 100 conns × 100 streams | **1,398,416** | default | — | 1,136,973 |
| HTTP/3 | 32 conns × 32 streams | **2,903,289** | `--busy-poll` | — | 1,274,394 |

Requests per second, measured on loopback with client and server sharing the
machine. See [Comparison](#comparison-with-wrk-and-h2load) for the full
results, wrk timeout counts (†), single-thread measurements and
reproduction commands. See also the
[best results by client thread count](#best-throughput-by-client-thread-count).

Each worker runs one event loop. Both backends share the same HTTP and QUIC
implementations, with [rustls] handling TLS and the QUIC key schedule.
See [How it works](#how-it-works) for details.

## Features

- **HTTP/1.1, HTTP/2 and HTTP/3** from a single binary
- **TLS** via [rustls] — `https://` for HTTP/1.1 and HTTP/2, and QUIC for HTTP/3
- **Fixed arrival rates** — `-R` schedules requests across all workers;
  `--latency-from scheduled` includes time waiting for a connection or stream
- **Multiplexing** — `-p` keeps N concurrent streams per connection on HTTP/2 and HTTP/3
- **curl-style request flags**: `-m` for the method, repeatable `-H` for
  headers, and `-d` for a body — including `@file` and `@-` (stdin)
- **Text or JSON output**, with an oha-style latency distribution
- **Ctrl-C prints the report** instead of throwing the run away

[rustls]: https://github.com/rustls/rustls

## Install

Download a binary from [Releases](https://github.com/hatoo/shb/releases)
for your OS and CPU. The Linux binaries are statically linked with musl.

| OS | x64 | ARM64 |
| --- | --- | --- |
| Linux | `shb-linux-amd64` | `shb-linux-arm64` |
| macOS | `shb-macos-amd64` | `shb-macos-arm64` |
| Windows | `shb-windows-amd64.exe` | `shb-windows-arm64.exe` |

On Linux or macOS, rename the download to `shb` and run `chmod +x shb`.
On Windows, rename it to `shb.exe`. Run `./shb --version` from the download
directory, or put the executable on your PATH to use `shb` from anywhere.

### Build from source

Building requires Rust 1.91 or newer and a C compiler. Install the published
crate or the latest commit from GitHub.

```console
$ cargo install shb --locked
$ cargo install --git https://github.com/hatoo/shb --locked
```

From a checkout, use `cargo build --release --locked`. The executable is
in `target/release/`.

## I/O backends

`--backend polling` uses the [polling](https://docs.rs/polling/) crate.
On Linux, `--backend epoll` is an alias. The worker sleeps until a socket
is ready or a deadline expires. The separate [`--busy-poll`](#busy-polling)
flag keeps workers running continuously and works with either backend.
On Linux, a polling worker with four to eight established TCP connections
can check for incoming data directly while processing local send completions.
This applies to unpaced HTTP/1.1 keep-alive and HTTP/2 when all sockets have
ongoing reads and no blocked writes. Idle workers still wait in epoll by default.
On Linux, HTTP/3 workers use `recvmmsg` to receive up to eight queued UDP
datagrams per socket in one call, without waiting for a full batch.

`--backend io-uring` requires Linux 6.0 or newer for multishot receive.
Linux 6.12 adds `min_wait_usec`, which lets shb [batch completions](#batching)
with a bounded delay. On older kernels shb wakes on the first completion.
If io_uring setup fails, shb reports the error. It never switches backends
automatically.

To compare both paths against the same Linux server, keep the workload fixed.

```console
$ shb --backend io-uring -t 1 -c 100 -z 10s http://127.0.0.1:8080/
$ shb --backend polling  -t 1 -c 100 -z 10s http://127.0.0.1:8080/
```

### Docker

If your container blocks `io_uring_setup`, select polling in the Linux image.
This example assumes the server is reachable at `host.docker.internal`.

```console
$ docker run --rm ghcr.io/hatoo/shb --backend polling -z 10s -c 100 http://host.docker.internal:8080/
```

### Cargo features

The portable backend is always available. The default features are
`io-uring` (Linux only) and [`mimalloc`](https://github.com/microsoft/mimalloc).
To build without io_uring while keeping mimalloc, run

```console
$ cargo build --release --locked --no-default-features --features mimalloc
```

This build defaults to `polling` on every OS. Omit `--features mimalloc` to
use the system allocator too.

The mimalloc build uses `no_thp` to avoid requesting transparent huge pages on
Linux. Huge-page allocation or promotion can otherwise introduce pauses while
workers grow their latency samples or request traces. See the
[request-gap measurements](benchmarks/request-gaps/README.md).

## Usage

```console
$ shb http://127.0.0.1:8080/                      # 200 requests over 50 connections
$ shb -z 30s -c 100 http://127.0.0.1:8080/        # run for 30 seconds
$ shb --http2 -p 32 -c 16 https://example.com/    # HTTP/2, 32 streams per connection
$ shb --http3 -p 32 -c 16 https://example.com/    # HTTP/3 over QUIC
$ shb -R 1000 -z 30s --latency-from scheduled http://127.0.0.1:8080/
$ shb -m POST -H 'Content-Type: application/json' -d @body.json http://127.0.0.1:8080/api
$ shb --disable-keepalive -c 100 http://127.0.0.1:8080/       # a fresh connection per request
```

`-n` and `-z` are mutually exclusive, `-p` only applies to HTTP/2 and HTTP/3,
and `--disable-keepalive` only applies to HTTP/1.1. Omit `--rate` to issue
requests as fast as the available connections and streams allow.

HTTP/2 and HTTP/3 response parsing assumes valid server metadata. It reads the
first `:status` in each decoded header block and skips its remaining fields,
including Content-Length. Unused Huffman
strings before the status are skipped by their encoded length without validation.
HTTP/3 trailer sections are skipped without buffering or decoding their fields.
Completion still requires END_STREAM (HTTP/2) or QUIC FIN (HTTP/3) and complete
frames. A response ending on a frame boundary despite promising more body bytes
can therefore count as successful. Resets and truncated frames remain errors.

On PowerShell, quote file arguments such as `-d '@body.json'` so the shell
passes the leading `@` to shb.

### Options

| Flag | Default | Description |
| --- | --- | --- |
| `-c, --connections` | `50` | Concurrent connections |
| `-n, --requests` | `200` | Total requests to send |
| `-z, --duration` | — | Run for a duration instead (`10s`, `1m30s`) |
| `--drain` | off | Wait for started requests to finish after `-z` on any protocol |
| `-R, --rate` | off | Schedule this many requests/sec across all workers and connections |
| `--latency-from` | `send` | `send` preserves the existing latency origin; `scheduled` includes queueing and requires `--rate` |
| `-p, --parallel` | `1` | Concurrent streams per connection (HTTP/2 and HTTP/3) |
| `-t, --threads` | physical cores | Worker threads, capped at `--connections` |
| `--busy-poll` | off | Continuously poll completions for any protocol; keeps worker CPUs busy, even with an idle server |
| `--backend` | `io-uring` if built, otherwise `polling` | Worker I/O backend |
| `--batch-size` | worked out | Target completion count for io_uring |
| `--batch-linger` | `500` (see below for HTTP/2) | Microseconds to wait for a partial io_uring batch |
| `-m, --method` | `GET` (`POST` with `-d`) | HTTP method |
| `-H, --header` | — | Extra header, repeatable: `-H 'Name: Value'` |
| `-d, --data` | — | Request body; `@file` reads a file, `@-` reads stdin |
| `--connect-timeout` | `5s` | Connection establishment timeout |
| `--timeout` | off | Give up on a response after this long; the request counts as an error and its connection is replaced. On HTTP/2 the same goes for a connection that has carried nothing for this long while requests are still owed |
| `--disable-keepalive` | off | Reconnect for every request (HTTP/1.1 only) |
| `--http2` | off | Use HTTP/2 |
| `--h2-dynamic-table` | off | Allow a 4096-byte HPACK dynamic table for HTTP/2 responses (requires `--http2`) |
| `--http3` | off | Use HTTP/3 (requires an `https://` URL) |
| `-j, --json` | off | Print the report as JSON |
| `-V, --version` | | Print the crate version and exit (no URL required) |

On `http://` URLs `--http2` uses prior knowledge (no `Upgrade` dance); on
`https://` the protocol is negotiated with ALPN.

Use `shb --http2 --h2-dynamic-table https://example.com/` to let the server
compress repeated response headers across streams. This can reduce traffic
at the cost of extra decoding work on the client.

By default, `-z` stops at its deadline on HTTP/1.1, HTTP/2 and HTTP/3,
including runs with `--rate`. Unfinished requests contribute no successes,
errors or latency samples.
The report also shows the net request budget used and how much remains
unresolved at exit. JSON adds `requestBudget: {"used": ..., "unresolved": ...}`;
the existing `requests` fields keep their meanings. `used` always equals
`requests.ok + requests.errors + unresolved`. This is a budget ledger, not a
count of requests sent on the wire: it includes charged connection failures
and excludes refunded retries. Unresolved work includes requests waiting to
be sent or completed, and refusals still awaiting a retry/error decision.
It contributes no success, error or latency sample until resolved. H1 reserves
its first request before connecting; H2/H3 reserve streams once ready, charging
failed connection attempts separately. Cutoff counts reflect that distinction.

Use `-z 10s --drain` to stop starting requests after ten seconds and wait
for existing uploads and responses to finish. Workers keep processing
protocol events but open no new streams or replacement connections.
Requests rejected during the drain count as errors because they cannot
be retried. With `--rate`, queued arrivals stay unissued.

There is no separate drain deadline. Use `--timeout` to bound the wait
for a stalled response. Ctrl-C interrupts the drain and leaves unfinished
requests unresolved. Successful requests retain their original start
timestamps. Elapsed time and requests/sec include the drain, so use the
same setting when comparing runs. `--drain` requires `-z` and conflicts
with `-n`.

<details>
<summary><code>shb --help</code> on Linux with default features</summary>

```console
$ shb --help
HTTP/1.1 / HTTP/2 / HTTP/3 benchmarker

Usage: shb [OPTIONS] <URL>

Arguments:
  <URL>
          HTTP or HTTPS target URL. TLS certificate verification is disabled

Options:
      --backend <BACKEND>
          Worker I/O backend (batch options only apply to io-uring)

          [default: io-uring]
          [possible values: io-uring, polling]

  -c, --connections <CONNECTIONS>
          Number of concurrent connections

          [default: 50]

  -n, --requests <REQUESTS>
          Total number of requests

          [default: 200]

  -z, --duration <DURATION>
          Run for this long instead of a fixed request count (e.g. 10s, 1m30s)

      --drain
          Stop issuing at --duration and wait for all started requests to finish. By default unfinished requests are excluded from results. With --rate, queued requests remain unissued. Use --timeout to bound stalled requests

  -R, --rate <REQ/S>
          Schedule this many requests per second across all workers

      --latency-from <LATENCY_FROM>
          Latency origin; scheduled includes time waiting for a connection/stream

          [default: send]
          [possible values: send, scheduled]

  -m, --method <METHOD>
          HTTP method (defaults to GET, or POST when -d is given, like curl)

  -H, --header <HEADER>
          Custom HTTP header (repeatable). Example: -H "Accept: application/json"

  -d, --data <BODY>
          HTTP request body. @file reads the file, @- reads stdin (like curl; carriage returns and newlines are stripped from file/stdin data)

      --connect-timeout <CONNECT_TIMEOUT>
          Connection establishment timeout (e.g. 5s, 500ms)

          [default: 5s]

      --timeout <DURATION>
          Response timeout (e.g. 30s), disabled by default. A timeout closes the connection and counts outstanding requests on it as errors. Without a timeout, a counted run can hang if the peer stops responding

      --batch-size <COMPLETIONS>
          Target completions per wait, or 0 for automatic sizing

          HTTP/2 uses half of -p (1 to 32). Without --rate or --request-trace, the next target is capped at the worker's connection count when a receive completes the full stream limit or the worker completes 128 or more responses in one batch. With one worker, up to 4 connections and -p of at least 512, a batch of 512 or more responses halves this cap (rounded up). Single-threaded h2c with 4 to 8 connections, 8 to 32 streams per connection and no --rate uses a quarter of the connections (1 or 2). HTTP/1.1 and HTTP/3 use a quarter of the connections per worker (1 to 8). Kernels without min_wait_usec support always wait for one completion.

          [default: 0]

      --batch-linger <MICROSECONDS>
          Time to collect a partial batch, in microseconds

          A full batch can return immediately. After this interval, one completion is enough to wake the worker. With none ready, the worker can keep waiting. This setting has no effect when the batch size is one. The default is 500 µs, or 50 µs for HTTP/2 with one connection, 8 to 32 streams, automatic batch size and no --rate or --request-trace.

      --busy-poll
          Poll continuously for completions instead of sleeping

          May improve throughput at the cost of keeping every worker CPU busy, including while the server is idle or slow. Applies to all protocols without --rate; replaces --batch-size and --batch-linger waiting.

  -t, --threads <THREADS>
          Number of worker threads

          [default: 16]

      --request-trace <FILE>
          Save every request attempt to Parquet after the run (kept in memory during measurement)

  -j, --json
          Print the report as JSON

      --http2
          Use HTTP/2 (prior knowledge on http://, ALPN "h2" on https://)

      --h2-dynamic-table
          Allow a 4096-byte HPACK dynamic table for HTTP/2 responses

      --http3
          Use HTTP/3 over QUIC (https:// URLs only)

      --disable-keepalive
          Close the connection after every response instead of reusing it (sends "Connection: close"; HTTP/1.1 only)

  -p, --parallel <PARALLEL>
          Number of concurrent streams per connection (HTTP/2 and HTTP/3)

          [default: 1]

  -h, --help
          Print help (see a summary with '-h')

  -V, --version
          Print version
```

The default for `-t` is the number of physical cores on the machine running
`shb`, so the value printed above (16) is whatever that host reported.

</details>

> **TLS certificates are never verified.** shb is a benchmarking tool, so it
> accepts any certificate — which is what you want against a test server with a
> self-signed cert, and what you must not rely on anywhere else.

Every connection does a full TLS handshake: session resumption is off, so a
`--disable-keepalive` run, or one that reconnects after a GOAWAY, costs the
server what a fresh client would — the same thing wrk and h2load measure.

### Fixed arrival rate

Use `--rate` (`-R`) with HTTP/1.1, HTTP/2 or HTTP/3 to schedule a fixed number
of arrivals per second. The rate is for the whole run, not per connection or
worker. It is a positive integer, up to 1,000,000,000. Schedules longer than
one year are rejected.

```sh
shb --http3 -R 20000 -z 30s --latency-from scheduled https://localhost:443/
shb --http2 -R 1000 -n 5000 --latency-from send http://localhost:8080/
```

`--latency-from send` (the default) preserves the existing per-protocol request
start timestamp. `--latency-from scheduled` measures from the original planned
arrival to completion, including connection setup and waiting for a free
connection/stream. For example, 100 ms waiting plus a 5 ms response is a 105 ms
scheduled latency. Response timeouts keep their existing origin; waiting in
this arrival queue does not by itself expire `--timeout`. Neither mode invents
latency samples for requests that never completed.

Arrivals start at the shared benchmark epoch, before worker/connection setup.
Worker `i` handles slots `i, i + workers, ...`, whose deadlines are `epoch +
slot / rate`. Occupied connections, peer stream limits and flow control do not
move those deadlines. Overdue arrivals wait in an implicit queue and are issued
as capacity becomes available. Recovery can therefore temporarily exceed the
target rate; this is an arrival schedule, not a strict cap on wire traffic.
Connection/stream limits still apply. Worker-local queues do not steal work
from other workers. OS wakeup delays and completion batching can also make
arrivals late; this is not a real-time sender.

With `-n`, exactly that many arrivals are planned. With `-z`, arrivals are
planned strictly before the duration deadline. At the deadline, queued
arrivals remain queued. By default open requests remain unresolved.
`--drain` waits for the issued requests only. Rate mode treats a
refused/GOAWAY-excluded request as an error rather than silently scheduling a
replacement arrival. Transport retransmissions and continued body uploads do
not consume new arrival slots. Failed connections can consume an available
arrival slot, as in the existing budget accounting.

Text and JSON reports identify the selected latency origin and target rate.
JSON adds a `rate` object with `scheduled`, `issued`, `queuedAtExit`, `late`, and
`queueDelaySeconds` (mean/max). `issued` counts admitted requests/charged connect
failures, not packets or confirmed wire sends; it equals `requestBudget.used`.
`scheduled = issued + queuedAtExit`, and `issued = requests.ok + requests.errors
+ requestBudget.unresolved`. `late` means any positive admission delay, including
normal scheduler jitter; use the delay mean/max to assess its
size. These queue delays end at admission, so TLS/transport delays after
admission are included in scheduled latency but not in `queueDelaySeconds`.
Do not interpret completed-only p99 as the whole workload when queued or
unresolved work remains.

The unlimited mode is compiled separately using a zero-sized admission policy.
It does not allocate rate queues, read a rate clock, or add timestamps to
connection/stream objects. See [the validation notes](benchmarks/RATE.md) for
correctness coverage and unrestricted-mode measurements.

### Request traces

Use `--request-trace FILE` to save individual request attempts directly to
Parquet for debugging:

```sh
shb -n 100000 -c 50 --request-trace requests.parquet http://localhost:8080/
shb --http2 -R 10000 -z 10s --latency-from scheduled \
  --request-trace scheduled.parquet http://localhost:8080/
```

Each worker stores records in memory in chunks of 8,192 records. There is no
writer thread, compression, file writing, or cross-worker record transfer in
the request loop. After all workers stop, shb writes Snappy-compressed Parquet;
this writing time is excluded from the reported benchmark duration. The
in-memory recording overhead is part of the measurement. Without this option,
separate worker instantiations compile the trace callbacks away: there is no
trace allocation, index lookup, or extra trace clock read per request.

Records use **80 bytes per attempt**, plus chunk slack and the live-request
index, in addition to ordinary benchmark statistics. One million records take
about 80 MB before those additions. Memory grows with the entire run, including
queued rate arrivals at exit. The output path must not already exist. Normal
Ctrl-C also writes a trace; an abrupt kill or memory exhaustion cannot preserve
an in-memory history. File-writing errors fail the command.

| Column | Meaning |
|---|---|
| `worker_id`, `request_id` | Together identify one attempt; retries get new IDs |
| `connection_slot`, `connection_generation`, `stream_id` | Worker-local socket slot, its generation when the request starts, and HTTP/2/3 stream ID (0 for HTTP/1) |
| `scheduled_ns` | Planned arrival, or null without `--rate` |
| `admitted_ns` | When shb assigns the attempt to a connection/stream |
| `start_ns` | The existing latency start: H1 request bytes prepared for socket submission after TLS; H2/H3 stream request queued after handshake |
| `end_ns` | Completion or terminal failure decision; null for unfinished work |
| `observed_ns` | When completion/failure was recorded, or when unfinished work was observed at shutdown |
| `latency_ns` | `end_ns - start_ns`, when both exist |
| `scheduled_latency_ns` | `end_ns - scheduled_ns`, when both exist |
| `queue_ns` | `start_ns - scheduled_ns`, when both exist |
| `status` | HTTP status if observed |
| `outcome` | `success`, `error`, `timeout`, `connect_error`, `reset`, `rejected`, `unresolved`, `cancelled`, `aborted`, or `queued` |

Times are unsigned integer nanoseconds relative to the shared monotonic
benchmark epoch. Parquet metadata stores the format version, an approximate
Unix-time anchor for that epoch, elapsed time, protocol, rate and worker count.
The start timestamp is an application event, **not a hardware packet-send
timestamp**. `queue_ns` includes delays between admission and that start, so
it can exceed the aggregate report's admission-only `queueDelaySeconds`.
Both latency origins are saved regardless of `--latency-from`.

A connection failure before a request starts has null `start_ns`/`latency_ns`.
Queued arrivals have no connection, start or end; future arrivals not yet due
at shutdown are not emitted. Unfinished requests have null end/latency, so
they cannot accidentally look like completed responses. Rejected attempts
that the unlimited mode retries remain separate rows, even though the summary
counts the eventual budget outcome. Records are grouped by worker and completion
order, not globally sorted; sort by timestamps when comparing workers.

For example, inspect slow successful requests with DuckDB:

```sql
SELECT worker_id, request_id, start_ns, end_ns,
       latency_ns / 1e6 AS latency_ms, queue_ns / 1e6 AS queue_ms
FROM read_parquet('requests.parquet')
WHERE outcome = 'success'
ORDER BY latency_ns DESC
LIMIT 20;
```

### Busy polling

For runs without a fixed request rate, `--busy-poll` continuously
processes completions instead of sleeping between batches:

```console
$ shb --busy-poll -t 16 -c 1000 -z 10s http://127.0.0.1:8080/
```

This can improve throughput when completion waits and wakeups limit the run,
but keeps every worker CPU busy even while the server is slow or idle. It is
off by default and supports HTTP/1.1, HTTP/2, and HTTP/3. It cannot be combined
with `--rate` or explicit `--batch-size` / `--batch-linger` settings. TLS, QUIC
timers, request budgets, response timeouts, and Ctrl-C still apply.

See the [HTTP/1.1 measurement notes](benchmarks/http1-busy-poll.md) for the observed
throughput and CPU tradeoff; results depend on the server and environment.

### Batching

Both `--batch-size` and `--batch-linger` apply only to `io-uring`.
The polling backend processes ready sockets immediately. It supports
`--busy-poll` and `--rate` with the same restrictions as the default backend.

A worker can collect several completions in one `io_uring_enter` call.
`--batch-size` sets the target number of completions. `--batch-linger` sets
how long to wait for a partial batch to fill, in microseconds. A full batch
can return immediately. After the interval, a single completion suffices.
If none are ready, the worker can keep waiting. A longer interval can save
wakeups but adds latency when batches fill slowly.

For plain HTTP/1.1 with keep-alive, an unpaced worker using automatic
io_uring batches of two or more completions and the default linger first
checks for completions without sleeping. It starts with eight checks and
resets the count after each active I/O completion. After eight empty checks
it resumes normal batch waits. Set a nonzero `--batch-size` to skip these
checks, or use `--busy-poll` to keep polling indefinitely.

For HTTP/2 without `--rate` or `--request-trace`, a single receive can
complete the full stream limit on a connection (the smaller of `-p` and
the server’s concurrent stream limit). When this happens, the worker
caps its automatic target at its connection count. For example, with
`-t 1 -c 4 -p 100`, the target falls from 32 to four. The same cap applies
when the worker completes at least 128 responses across all connections
while processing the events from one wait. This covers bursts split
across receive buffers. If neither condition holds, a receive restores
the usual target. Send completions alone leave the target unchanged.

With one worker, up to four connections and `-p` of at least 512,
completing 512 or more responses in one batch halves the connection
cap, rounded up. For example, with `-t 1 -c 4 -p 1024`, a batch of
512 responses sets the next target to two completions. This lets
the worker refill streams sooner after large bursts.

With one HTTP/2 connection (cleartext or TLS) and `-p` from 8 to 32,
responses can arrive across several reads without filling a batch.
To refill streams sooner, shb defaults to a 50 µs linger in this case
when using automatic batch sizing without `--rate` or `--request-trace`.
Otherwise the default is 500 µs. An explicit `--batch-linger` always wins.

For h2c with `-t 1 -c 4 -p 32` and no `--rate`, the worker waits for one
completion and processes all available completions together. This lets it
refill streams sooner. With 8 connections under the same conditions, the
target is two completions. An explicit nonzero `--batch-size` overrides
automatic sizing.

For HTTP/2 (h2c) with `-t 16 -c 32 -p 32`, the initial automatic target is 16.
The table below predates the adaptive cap. It shows medians from three
3-second runs per setting on the
[comparison machine](#comparison-with-wrk-and-h2load). shb CPU per request
includes user and system time for the client process divided by the number
of successful requests.

| Server | `--batch-linger` (µs) | Requests/sec | p50 (µs) | shb CPU/request (µs) |
| --- | ---: | ---: | ---: | ---: |
| hfast | 500 (default) | 1,744,948 | 586 | 0.94 |
| hfast | 50 | 6,808,786 | 147 | 1.06 |
| hfast | 10 | 9,646,529 | 98 | 1.08 |
| nginx | 500 (default) | 1,082,718 | 746 | 3.48 |
| nginx | 50 | 997,007 | 735 | 7.26 |
| nginx | 10 | 902,386 | 785 | 9.92 |

With hfast, reducing the wait from 500 to 10 µs gave 1.31× the HTTP/2
throughput at batch size 2, 5.53× at size 16 and 5.62× at size 32.
With nginx at size 16, the same change reduced throughput by 17% and
increased client CPU time per request by a factor of 2.85.

For HTTP/3 against hfast with `-t 32 -c 32 -p 32`, each worker had one
connection. The automatic batch size of 1 delivered 6,466,775 requests/sec.
With `--batch-size 16`, throughput was 6,733,701 requests/sec at 10 µs
and 1,743,716 at the default 500 µs. When raising the batch size, check
how the wait affects both throughput and latency.

[hfast](https://github.com/hatoo/hfast/commit/7bbdd0314cc7794217fe94a5366061009e13f7c4)
used 16 server threads. The [batching data](benchmarks/2026-12-14-batching.json)
includes commands, CPU times and all 39 reports.

## Output

These examples use the 0.9.0 preparation build, which still reports version 0.8.0.

```console
$ shb -z 3s -c 50 http://127.0.0.1:3010/
URL:          http://127.0.0.1:3010/
Protocol:     HTTP/1.1
Threads:      16
Connections:  50
Requests:     1176129 (1176129 ok, 0 errors, of which 0 connect) in 3.009s
Requests/sec: 390850.4
Budget used:  1176165 (36 unresolved at exit)
Transfer:     recv 60.01 MB/s (189356769 bytes), sent 14.91 MB/s (47046320 bytes)
Status codes:
  [200] 1176129
Latency (ms):
  min 0.016  mean 0.127  max 2.143
Latency distribution:
  10% in 0.068 ms
  25% in 0.092 ms
  50% in 0.117 ms
  75% in 0.149 ms
  90% in 0.192 ms
  95% in 0.228 ms
  99% in 0.341 ms
  99.9% in 0.629 ms
  99.99% in 1.177 ms
```

A request counts as an error when its stream is reset, its connection is
lost, or its response never comes. Without `--rate`, a request the server
refuses to process is retried: this includes streams above a GOAWAY's last
accepted stream, `REFUSED_STREAM` on HTTP/2, and `H3_REQUEST_REJECTED` on
HTTP/3. It is counted once, when answered, with latency measured from the
resend. Rate mode counts these refusals as errors; see
[Fixed arrival rate](#fixed-arrival-rate).

A connection that closes without answering any requests counts its outstanding
work as errors. This prevents a server that rejects every connection from
causing endless retries. For HTTP/3, shb counts all successful responses
in a receive batch before applying the connection's retry limit to refusals
in that batch, even if a refusal arrived first.

`-j` prints JSON, with every latency in seconds. The top-level `version` field
records the shb crate version, also printed by `shb --version`. This example
is from `shb -j --http2 -z 2s -t 8 -c 8 http://127.0.0.1:3010/`:

```json
{
  "bytesReceived": 11599248,
  "bytesReceivedPerSec": 5794501.787898537,
  "bytesSent": 4060388,
  "bytesSentPerSec": 2028400.9381954558,
  "connections": 8,
  "durationSeconds": 2.001767956,
  "latencySamples": 144985,
  "latencySeconds": {
    "max": 0.000473227,
    "mean": 0.00011005510480394523,
    "min": 0.000030111,
    "percentiles": {
      "p10": 0.000092225,
      "p25": 0.000096296,
      "p50": 0.000108196,
      "p75": 0.000118626,
      "p90": 0.000126387,
      "p95": 0.000136658,
      "p99": 0.000180882,
      "p99.9": 0.000314059,
      "p99.99": 0.000403777
    }
  },
  "protocol": "HTTP/2",
  "requestBudget": {
    "unresolved": 8,
    "used": 144993
  },
  "requests": {
    "connectErrors": 0,
    "errors": 0,
    "ok": 144985,
    "total": 144985
  },
  "requestsPerSec": 72428.47482168407,
  "statusCodes": {
    "200": 144985
  },
  "threads": 8,
  "url": "http://127.0.0.1:3010/",
  "version": "0.8.0"
}
```

`latencySamples` is the number of recorded samples used for `latencySeconds`.
It equals `requests.ok`, including completed responses with HTTP error statuses.
Failed requests have no latency sample. With no successes it is zero and
`latencySeconds` is `null`. The count is read from the sample storage after the
run; it does not expose individual samples or change timestamp collection.

## Comparison with wrk and h2load

These runs used io_uring on Linux. Each value is the median requests per second over three 10-second runs on
2026-12-14 against nginx 1.31.8 serving a 13-byte body. Each client in
the first table used 16 threads. We ran clients sequentially in rotating
order for the [54 baseline runs](benchmarks/2026-12-14.json)
([raw output](benchmarks/2026-12-14-raw.json)), then ran shb alone with
[`--busy-poll` for 24 more runs](benchmarks/2026-12-14-busy-poll.json).

**Bold** marks the higher shb median in each row, used for the summary
above. The default mode batches completions. `--busy-poll` keeps workers
active even when no completions are ready, so it can cost more CPU.
Small differences can reflect run-to-run variation. Both modes ran
without `--rate` or `--drain`.

Each tool reports its own rate. h2load divides successful responses by the
requested duration. shb includes setup and final accounting in elapsed time.
At cutoff, shb had 30–9,943 unresolved requests per run. These are excluded
from throughput and latency samples. shb and h2load reported no request errors.
All wrk runs are included, with timeout counts (†) below.

| Protocol | Config | shb default | shb `--busy-poll` | [wrk] | [h2load] |
| --- | --- | ---: | ---: | ---: | ---: |
| HTTP/1.1 | 1000 connections | 947,128 | **968,495** | 825,529† | 750,827 |
| HTTP/2 (h2c) | 32 conns × 32 streams | **1,003,164** | 795,379 | — | 855,763 |
| HTTP/2 (h2c) | 100 conns × 100 streams | **1,398,416** | 970,958 | — | 1,136,973 |
| HTTP/3 | 32 conns × 32 streams | 2,405,393 | **2,903,289** | — | 1,274,394 |
| HTTP/3 | 16 conns × 128 streams | 1,757,669 | **2,253,630** | — | 1,054,229 |

[wrk]: https://github.com/wg/wrk
[h2load]: https://nghttp2.org/documentation/h2load-howto.html

```console
$ shb    -z 10s -c 1000 -t 16 http://127.0.0.1:3010/
$ shb    -z 10s -c 1000 -t 16 --busy-poll http://127.0.0.1:3010/
$ wrk    -d 10s -c 1000 -t 16 http://127.0.0.1:3010/
$ h2load --h1 -D 10 -c 1000 -t 16 http://127.0.0.1:3010/
```

Client and server share the same CPU budget. These figures measure the
combined system on this host; they do not isolate the client's maximum
throughput or CPU cost. Connection counts are the CLI settings; wrk 4.1.0
[divides connections evenly across threads](https://github.com/wg/wrk/blob/4.1.0/src/wrk.c),
so `-c 1000 -t 16` opens 992 connections. The server configuration and TLS
library also affect the result, so comparisons need the same server for every
client.

### Single-thread comparison

Each client used one worker thread against the same nginx server.

| Protocol | Config | shb default | shb `--busy-poll` | [wrk] | [h2load] |
| --- | --- | ---: | ---: | ---: | ---: |
| HTTP/1.1 | 64 connections | **41,364** | 39,859 | 29,183 | 27,888 |
| HTTP/2 (h2c) | 4 conns × 32 streams | 327,473 | **332,574** | — | 224,430 |
| HTTP/3 | 4 conns × 32 streams | 648,820 | **857,263** | — | 212,078 |

† wrk reported 364 timeouts in the second 16-thread run and none in the
other five runs. In wrk 4.1.0, the
[timeout counter is updated on response completion](https://github.com/wg/wrk/blob/4.1.0/src/wrk.c),
and those responses remain in its throughput total.

The single-thread runs also use fewer connections, so the tables measure
different workloads. The OS scheduled both clients and server without CPU
pinning. See the per-run rates for the spread within each configuration.

### Best throughput by client thread count

We varied the client thread count independently for each tool and shb mode
on the same host with 32 nginx workers. Each cell shows the highest
median requests/sec from the confirmation runs, with the client thread
count in parentheses. Bold marks the fastest result in each row.

| Protocol | Config | shb default | shb `--busy-poll` | [wrk] | [h2load] |
| --- | --- | ---: | ---: | ---: | ---: |
| HTTP/1.1 | 1000 connections | **1,201,033 (24)** | 1,193,095 (26) | 981,144 (28) | 939,960 (32) |
| HTTP/2 (h2c) | 32 conns × 32 streams | 1,111,713 (6) | **1,125,484 (4)** | — | 1,035,275 (8) |
| HTTP/2 (h2c) | 100 conns × 100 streams | 1,461,695 (4) | **1,470,883 (4)** | — | 1,262,109 (8) |
| HTTP/3 | 32 conns × 32 streams | 2,908,477 (6) | **3,993,769 (8)** | — | 1,677,697 (32) |
| HTTP/3 | 16 conns × 128 streams | 2,830,460 (4) | **2,968,250 (4)** | — | 1,120,765 (16) |

This separate sweep used shb [v0.9.0](https://github.com/hatoo/shb/tree/v0.9.0)
built with `cargo build --release --locked` on 2026-12-14. We tested
18 thread counts from 4 to 64 for HTTP/1.1. For HTTP/2 and HTTP/3 we
tested 10 to 25 counts per workload, from 1 up to the smaller of 64 and
the connection count. We ran each candidate twice for 2 seconds,
reversing the order on the second pass.
For each workload and client mode we kept 16 threads as a baseline and
selected the two other thread counts with the highest median rates.
We then ran each of those three configurations three times for 10 seconds.
Only 10-second runs count toward the table. The best thread count
depends on the host and workload. Small differences can reflect run-to-run
variation.

With `-c 1000 -t 28`, wrk opened 980 connections and reported 277 timeouts
across the three runs. We also tested 25 threads to get exactly 1,000
connections. The median was 949,972 requests/sec with 269 timeouts in total.
We kept all wrk runs, including those with timeouts.

The [measurement data](benchmarks/2026-12-14-thread-sweep.csv) includes
the tested thread counts, per-run rates, wrk timeouts and confirmation commands.
To repeat a confirmation run, [start nginx](#reproducing-the-comparison)
and run the command with the release build of shb and the comparison tools
on your `PATH`.

<details>
<summary>Environment and caveats</summary>

**Machine**

| | |
| --- | --- |
| CPU | AMD Ryzen 9 3950X — 16 cores / 32 threads |
| Memory | 31 GiB |
| OS | Ubuntu 24.04.5 LTS on **WSL2** |
| Kernel | 6.18.58.1-microsoft-standard-WSL2 |
| Rust | 1.100.0 |

**Tools**

- The fixed-thread tables use shb based on
  [`9178aa7`](https://github.com/hatoo/shb/commit/9178aa74ed6b61ce1bfc4b1ca6b5a5251c033e7c)
  with the dependency updates for 0.9.0 (reports 0.8.0), built with
  `cargo build --release --locked` (full LTO, one codegen unit). The `dist`
  profile additionally strips symbols. Released binaries add profile-guided
  optimisation (PGO). These measurements use the release profile without PGO.
- wrk 4.1.0 (Ubuntu package).
- h2load from nghttp2 1.71.0-DEV, built against ngtcp2 1.25.90,
  nghttp3 1.18.90 and BoringSSL — the distro build of h2load has no HTTP/3 support.

The nginx, wrk and h2load binaries match the ones used in the
[December 5 comparison](benchmarks/2026-12-05.json).

**Server** — nginx 1.31.8 (mainline) built from source with
`--with-http_v3_module` against BoringSSL, on the same host, serving HTTP/1.1
and h2c on one cleartext socket and HTTP/3 on a QUIC socket with a self-signed
certificate. `worker_processes auto` starts 32 nginx workers on this host.
GSO uses nginx's default (`quic_gso off`). `return 200` keeps it off the disk
entirely; the complete config is [benchmarks/nginx.conf](benchmarks/nginx.conf):

```nginx
worker_processes auto;
events { worker_connections 16384; }
http {
    access_log off;
    default_type text/plain;
    # Defaults that would otherwise let the server decide when a connection ends
    keepalive_requests 100000000;
    keepalive_timeout 300s;
    http2_max_concurrent_streams 256;

    server {
        listen 127.0.0.1:3010 reuseport;
        http2 on;                                    # h1 and h2c, one socket
        location / { return 200 "hello, world!"; }
    }
    server {
        listen 127.0.0.1:3453 quic reuseport;
        http3 on;
        ssl_certificate cert.pem; ssl_certificate_key key.pem;
        ssl_protocols TLSv1.3;
        location / { return 200 "hello, world!"; }
    }
}
```

The `keepalive_requests` default of 1000 matters: leaving it alone makes nginx
send a GOAWAY every 1000 requests, which costs h2load most of its HTTP/2
throughput.

**Caveats** — client and server share one machine over loopback, so every number
is shaped by that CPU contention as much as by the client itself, and WSL2's
virtualised network stack is not a bare-metal NIC. Treat the table as a relative
comparison under identical conditions, not as an absolute rate any of these
tools can sustain against a real server over a real network.

</details>

### Reproducing the comparison

Run these commands from the repository root. The build script installs nginx
1.31.8 with HTTP/2 and HTTP/3 into `../nginx-h3`, alongside this checkout.
It pins BoringSSL to commit `533902fb2e8fd0586db7d58879d697721726605a`
and verifies the nginx source archive's SHA-256. This follows nginx's
[QUIC build instructions](https://nginx.org/en/docs/quic.html).

Build prerequisites on Ubuntu: `build-essential`, `cmake`, `ninja-build`,
`golang-go`, `git`, `curl`, `libpcre2-dev`, `zlib1g-dev` and `openssl`.
Python 3 runs the comparison script. Install `wrk` and an HTTP/3-enabled
[h2load] separately; check that `h2load --help` includes `--h3`.

```sh
bash scripts/build-benchmark-nginx.sh ../nginx-h3
cargo build --release --locked

# Self-signed certificate and the exact configuration used for the tables.
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj /CN=localhost \
  -keyout ../nginx-h3/key.pem -out ../nginx-h3/cert.pem
cp benchmarks/nginx.conf ../nginx-h3/benchmark.conf
../nginx-h3/sbin/nginx -p "$(realpath ../nginx-h3)/" -c benchmark.conf -t
../nginx-h3/sbin/nginx -p "$(realpath ../nginx-h3)/" -c benchmark.conf

python3 scripts/benchmark.py --h2load /path/to/http3-enabled/h2load \
  --allow-wrk-timeouts --output ../nginx-h3/results-2026-12-14

python3 scripts/benchmark.py --busy-poll-only --output ../nginx-h3/results-2026-12-14-busy-poll

# Stop only this benchmark server after measuring.
../nginx-h3/sbin/nginx -p "$(realpath ../nginx-h3)/" -c benchmark.conf -s quit
```

The server binds loopback TCP port 3010 and UDP port 3453. Leave both ports
free before starting it. If h2load uses shared ngtcp2/nghttp3 libraries outside
the system library path, set `LD_LIBRARY_PATH` to their directory.

The script runs all eight fixed-thread cases, rotates client order between
rounds, and saves each command's stdout/stderr plus per-run rates and medians
in `summary.json`. By default any reported request error stops the run.
`--allow-wrk-timeouts` retains wrk runs with reported timeouts and records their
counts in `wrk_timeouts`; connect/read/write errors and HTTP errors still stop
the run. The script requires a new output directory to preserve previous
measurements. The second invocation runs only shb with `--busy-poll`.
Compare the `median.shb` values for each matching case in the two
`summary.json` files. Allow about 14 minutes for both suites on an idle host.

## How it works

shb divides connections and requests among worker threads, with at least one
connection per worker. Each worker selects its backend once, owns its sockets
and records its own statistics. shb merges those statistics at the end.

### Socket I/O

The [polling worker](src/readiness.rs) connects sockets in nonblocking mode
and reads into local buffers. It attempts sends immediately and watches for
writability only while connecting or retrying a blocked write.

The [io_uring worker](src/uring/driver.rs) uses a dedicated ring per thread.

- **Connections are established through io_uring** (`Connect` linked to a
  `LinkTimeout`), so a slow peer never blocks the loop.
- **One multishot receive per connection** keeps delivering completions without
  being re-armed, into a **provided buffer ring** the kernel picks buffers from.
- **Sockets are registered files** and the ring itself is a registered fd, so
  neither is looked up per operation.
- **One `io_uring_enter` covers a batch of completions** rather than one each.
  A completion is what lets its connection issue the next request, so waiting
  on too many stalls the pipeline; on HTTP/1.1 and HTTP/3 a worker holds out
  for a quarter of its connections, capped at eight, and on HTTP/2 — where
  every stream shares one socket and completions arrive together — for half of
  `-p`, capped at 32. Both halves of that are settable; see
  [Batching](#batching).

### Shared protocol handling

- **HTTP/1.1 scans response boundaries.** A load generator only needs
  to know where one response ends and the next begins, so the scanner reads the
  status line, `Content-Length`, `Transfer-Encoding` and `Connection`, and
  steps over every other header without looking at it. Lines are found with
  `memchr`, one case-insensitive byte decides whether a line is worth reading,
  nothing is allocated per response, and the scan runs straight over the
  receive buffer.
- **HTTP/2 workers encode the request headers once.** Static-table indices
  and literals without indexing keep the HPACK block valid on every stream.
  For short requests without a body, a worker can copy several complete
  HEADERS frames at once and fill in their stream IDs. The template uses
  at most 4 KiB per worker.
- **HTTP/2 responses** use `SETTINGS_HEADER_TABLE_SIZE: 0` by default,
  so shb can stop decoding as soon as it finds `:status`.
  With `--h2-dynamic-table`, shb advertises 4096 bytes and scans the full
  block for insertions. A 128-slot ring tracks status codes and the positions
  of other fields. This assumes the server never references entries evicted
  by the HPACK byte limit.
- **HTTP/2 and HTTP/3 streams opened together share a start time.**
  The first successful completion sets the end time for all successes in
  the same HTTP/2 socket read or HTTP/3 batch of QUIC events on a connection.
  Consecutive responses with the same status and timing can share a stored
  latency value. Each still counts as one sample in the reported percentiles.
  With `--rate` or `--request-trace`, shb timestamps each stream separately.
- **HTTP/3 workers reuse the encoded QPACK request field section.** It uses
  static-table references, and `QPACK_MAX_TABLE_CAPACITY: 0` stops
  the peer inserting, so responses decode without a dynamic table and never
  block on one. Only `:status` is read; DATA and unknown frames are skipped by
  length.
- **QUIC is shb's own**, because a benchmark client needs a fraction of what a
  general implementation carries. There is no server role, no connection
  migration, no datagram extension and one congestion controller. Packets are
  built straight into the datagram buffer the kernel will send, so a datagram
  costs no allocation; decoded frames borrow from the datagram rather than
  taking a reference count on it; and the streams a client opens are numbered
  in order, so they live in a ring indexed by arithmetic instead of a hash
  map. Against a profile of the same workload on quinn-proto that is 36 % less
  userspace CPU per request and 11 % more throughput. rustls still does the
  TLS handshake, the QUIC key schedule and the packet protection — that part
  is not worth anyone rewriting.
- **HTTP/3 on Linux** can batch up to 64 QUIC packets per `sendmsg` with UDP
  GSO and receive coalesced packets with GRO. macOS and Windows send and
  receive individual UDP datagrams.

### Deadlines and shutdown

With `--rate`, workers wait for I/O or the next scheduled arrival, request
timeout or QUIC timer. The polling backend bounds its wait by the nearest
deadline. The io_uring backend queues a timer event. Without pacing, workers
wait up to 100 ms, shortened by QUIC timers and the run deadline.

Ctrl-C asks every worker to return its statistics. Linux wakes paced workers
through a shared eventfd. On macOS and Windows the Ctrl-C handler notifies
each waiting poller. A second Ctrl-C aborts immediately.

## Development

```console
$ cargo test --locked
$ cargo test --locked --no-default-features --test e2e polling_runs_all_protocols -- --exact
$ cargo clippy --all-targets -- -D warnings
$ cargo fmt
```

The end-to-end tests start real servers — axum for HTTP/1.1 and h2c, and
quinn + h3 with a self-signed certificate for HTTP/3 — run the compiled binary
against them, and assert on its JSON report. quinn is a dependency of the tests
only, and deliberately so: since shb has its own QUIC, the end-to-end tests
answer it with somebody else's.

```console
$ scripts/docker-interop.sh   # nginx, Caddy, HAProxy, httpd, Envoy, ... in containers
$ scripts/interop.sh          # or: scripts/interop.sh h3
```

`scripts/docker-interop.sh` starts seventeen HTTP servers in containers —
nginx, Caddy, HAProxy, httpd, Envoy, Varnish, Traefik, Tomcat, OpenLiteSpeed,
Hypercorn, Node, Deno, Go, picoquic, H2O, nghttpx and Bun — and loads each
over every protocol it speaks, 84 combinations in all, including cleartext h2c
and HTTP/3 against eight separate QUIC implementations: nginx's own, quic-go,
Google's QUICHE, aioquic, picoquic, quicly, ngtcp2 and Bun's. Five of them
carry an image of their own. H2O and nghttpx are compiled from source, since
their projects publish none to run, and nghttpx earns its place as much for
HTTP/2, being the reference implementation, as for HTTP/3. Hypercorn, Node and
Go are a few lines each on an official base image, and they are there because
the suite had drifted towards C proxies sharing the same libraries, while
those three each implement HTTP/2 themselves.

nginx serves three endpoints besides the 13-byte one, to reach paths a
well-behaved page-sized response never does: a reply behind 48 KB of headers,
three times the default HTTP/2 frame size and so split across CONTINUATION
frames; a body larger than one receive buffer, TLS record or QUIC datagram;
and a location that takes the connection away part way through the run —
GOAWAY on HTTP/2 and HTTP/3, `Connection: close` on HTTP/1.1. The first and
last were checked to actually happen rather than assumed: two CONTINUATION
frames arrive, and ten GOAWAYs for ten connections. Those are servers we start
ourselves, so it runs in CI on every push, with 200 requests over 10
connections — enough to exercise
connection reuse rather than just the first exchange, and low enough that the
run measures protocol correctness rather than how much load each server can
take. That distinction has teeth: aioquic is a QUIC implementation written in
Python, and 50 concurrent handshakes cost it eight seconds where nginx needs
fifty milliseconds.

Local servers only exercise what they happen to do. `scripts/interop.sh` sends
one request to each of 44 public endpoints over every protocol it speaks, 82
checks in all, and reports whether the exchange completed. It runs weekly
rather than on every push: it depends on other people's servers, and on the
network. Any HTTP status counts
as a pass, since a 403 from a server that blocks unknown clients still means
the framing, header coding and TLS all worked — with one exception, a 1xx,
which means we stopped reading before the real response.

The endpoints are chosen by implementation, not by name recognition: twenty
sites behind the same CDN exercise one HTTP stack twenty times, and what finds
bugs is a different stack. HTTP/3 is where that matters most — quicly, ngtcp2,
picoquic, aioquic, quic-go, Cloudflare's quiche, msquic, mvfst, lsquic, XQUIC,
nginx's own, HAProxy's own and Google's QUICHE are thirteen separate QUIC
implementations, several of them run by the people who wrote the
specification. HTTP/2 covers nghttp2, H2O, Apache httpd, Traffic Server,
Jetty, Hypercorn, Proxygen, Caddy, HAProxy, Tengine, OpenResty and the large
CDN edges, plus a gRPC endpoint for the
trailers a plain GET never produces and an `Expect: 100-continue` request for a
real interim response; HTTP/1.1 adds cleartext, origins whose
ALPN offers only `http/1.1`, and one that offers no ALPN at all.

That breadth is what finds bugs. Widening this list is what caught an HTTP/3
connection being torn down by an ICMP reply to our own MTU probe, and a 103
Early Hints being recorded as the response status; an earlier round caught a
wrong Huffman table entry and a TLS buffer limit. None of them could be
reproduced against a local server.

Writing shb's own QUIC made that concrete. Five of its bugs only ever appeared
against somebody else's implementation, because a server on loopback does not
drop packets, does not reorder them, and does not send anything after a stream
ends: a probe sent on every pass rather than once per timeout, handshake bytes
dropped before they were acknowledged, a retired stream mistaken for one never
opened, loss detection outliving the keys it belonged to, and handshake data
fed to rustls in whatever order it arrived. The last of those was a deliberate
decision, written down as one — reordering is rare on a single path — and it
held right up until it met the internet, where a certificate chain spans
several packets.

Servers that were probed and simply worked are recorded in a `KNOWN_GOOD` list
in the same script rather than run — 288 more endpoints, most of them behind a
CDN already represented above. `EXTRA=1 scripts/interop.sh` includes them. It
is a list of servers shb is known to work with, and any line can be promoted
the day it stops passing.

## License

MIT — see [LICENSE](LICENSE).
