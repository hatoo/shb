# Single lookup for successful traced requests

Baseline: `9c32017aa80370a98b6e9f2c3bbccc8ebc158e06`. `Traced::record` is
only instantiated when `--request-trace` is used. It previously looked up the
active record to correct the start timestamp, then removed it using a second
hash lookup. Calculate the corrected start, acquire the completion clock once,
and take/update the record on removal. Existing failure callbacks, start-clock
origins, status fallback, terminal rows, and aggregate accounting stay intact.
No records or samples are dropped, and no clock reads are cached or batched.
The completion timestamp remains before the terminal row is appended and is
shared with `inner.record_at`. Timing and lookup order necessarily change;
this is not a claim that recorded timestamps match across independent runs.

## Callback replay

Rust 1.101.0, release fat LTO, one codegen unit, mimalloc, Linux cloud VM
(Xeon Platinum 8573C, client CPU 6). Both immutable harness binaries call the
production `Traced<Unlimited>` with real `minstant` clocks, production `Stats`,
private trace chunks, and active HashMaps. See `trace-completion.rs`. Each
observation claims, starts, and completes 524,288 attempts in batches; the
completion-time CPU interval covers `record` calls and the loop overhead,
including trace and aggregate sample writes. Total callback CPU additionally
includes claim/start and timing overhead, but excludes tracing Parquet output.
Three warmups and five observations per process; eight alternating process
pairs per case. Median of paired process-median percentage changes:

| Connections × live streams | Order | Completion CPU | Full callback loop CPU | Completion pairs faster |
|---|---|---:|---:|---:|
| 64 × 1 | forward | -14.78% | -6.58% | 8/8 |
| 1 × 128 | forward | -7.33% | -3.04% | 6/8 |
| 1 × 128 | reverse | -6.94% | -3.50% | 5/8 |
| 8 × 8 | forward | -12.20% | -7.94% | 8/8 |

The 64 × 1 process-median CPU medians are 126.28 → 111.90 ns per
completion, and 8 × 8 is 128.48 → 107.56 ns. The table uses paired ratios,
not the ratio of these pooled medians. The 128-stream cases are noisier.
This is callback cost, not an unrestricted-RPS or io_uring performance claim.

## Real traffic controls

Same immutable polling clients, one worker pinned to CPU 6. Each measured
run uses 131,072 requests except the marked long runs (1,048,576). Six
alternating pairs per traced case, and four for the untraced controls.
H1 peer `h1-header-server.rs`, ordinary 52-byte responses, peer on CPUs 0–3;
Node/nghttp2 peer on CPUs 0–3, 13-byte response and disabled dynamic table;
native H2 `h2-unchanged-settings-server.rs` on CPU 0, cohort 128, zero repeated
SETTINGS; native H3 `h3-header-peer` on CPUs 0–3, four threads, one connection,
64 streams, static 24-byte HEADERS/DATA wire fixture. H1 and Node trials have
4096-request warm-ups. Native peers are freshly started per measurement.

| Case | RPS paired change | Process CPU paired change |
|---|---:|---:|
| H1 64 connections | +0.23% | -1.35% |
| Node H2 1 × 128 | +1.76% | -3.56% |
| Node H2 8 × 8 | -1.89% | -1.43% |
| Native H2 1 × 128 | +9.86% | +3.54% |
| Native H3 1 × 64 | +2.80% | -3.47% |
| Native H2 1 × 128 long | -2.92% | -3.38% |
| Native H2 long, identical baseline A/A | -4.42% | +11.71% |
| Native H2 untraced | -2.81% | -3.74% |
| Native H3 untraced | +6.09% | -6.99% |

CPU includes setup/reporting and Parquet export (outside the measured request
interval). RPS uses the reported benchmark interval. Host variability is
large even with identical binaries: the longer H2 confirmation reverses the
short-run CPU direction, and A/A shifts more than the candidate. The traffic
controls do not establish general RPS or whole-process CPU improvements or
reproducible meaningful regressions. Acceptance rests on the repeated local
callback CPU reduction and unchanged accounting, without extrapolating to
untraced traffic or kernel backends.

All real traffic runs checked expected requests/status counts, zero errors,
exact latency sample count, and H1 wire-byte count. Every traced run also
read all Parquet rows with PyArrow, verified unique request IDs, terminal
success/status, admitted ≤ start ≤ end, observed=end, exact derived latency,
and mean trace latency within 2 ns of the report; native H2/H3 additionally
verified exact independent peer requests/responses or FINs, unique stream IDs,
and normal shutdown. See `trace-completion-results.json` for the measured rows,
counts, native peer ledgers and hashes. No timing observations discarded.

### Reproduce

Build baseline and candidate binaries with `cargo build --locked --release
--no-default-features --features mimalloc`, preserving each outside the target
directory. To replay callbacks copy the same `benchmarks/trace-completion.rs`
to `examples/trace-completion.rs` in both checkouts (temporary auto-discovered
example, no manifest editing needed), then `cargo build --locked --release
--no-default-features --features mimalloc --example trace-completion`. Pin to
one CPU and alternate `trace-completion 64 1 forward`, `1 128 forward`,
`1 128 reverse`, and `8 8 forward`. Each process prints five rows of
completion/full-loop CPU nanoseconds per request. Keep both binaries unchanged.
The measured harness used direct rustc with the release dependency artifacts
and equivalent `-O -C lto=fat -C codegen-units=1` options.

Traffic: `shb -j -t 1 -n 131072 -c C --timeout 10s --request-trace FILE URL`,
with `--http2 -p P` or `--http3 -p P -H 'Host: localhost'` as appropriate.
Use new unique paths for every trace. For H2 native: build the peer with
`rustc --edition=2024 -O benchmarks/h2-unchanged-settings-server.rs` and start
it with `0 128 1024 0`; long trials use 8192 cohorts. For H3 native build
`cargo build --locked --release --example h3-header-peer` and use
`--streams 64 --threads 4 --max-live 4 --response response.bin --ready ready
--events events.jsonl --stop stop`. The fixture is hex
`01070000d954023133000d78787878787878787878787878`. Read `ready` for the address,
use `https://ADDRESS/`, touch `stop` after the client finishes, and check the
peer ledger. H1: `h1-header-server 127.0.0.1:0 64 fields`. For the independent
Node peer, use `http2.createServer({settings:{maxConcurrentStreams:4096,
headerTableSize:0}})` with a stream handler that checks GET `/`, responds with
`:status:200`, `content-length:13`, and ends with `hello, world!`. Keep each
peer binary/fixture fixed while alternating clients.

## Tests

Debug and release polling suites: 791 unit plus 121 integration tests each,
with two existing ignored unit tests, four test threads, all passing. Added a
focused regression for out-of-order terminal records, corrected send-start
and fallback status, and the shared trace/statistics completion timestamp.
Existing integration tests verify all three protocols both unpaced and paced
(`send` and `scheduled` latency origins), errors, timeout, and unresolved
attempt rows. Default-feature `cargo check --locked --all-targets`, strict
Clippy, format and diff checks pass. This VM forbids `io_uring_setup`; actual
io_uring integration remains the responsibility of repository CI.
