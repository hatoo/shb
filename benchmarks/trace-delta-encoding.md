# Delta coding high-cardinality request trace columns

Baseline: `970297d5bfba93631b632c584a96d71304eeb775`. The Parquet
writer previously used dictionary encoding for every column. Request IDs
and timestamps typically have many distinct values within an 8192-row
group, so constructing dictionaries costs CPU and requires both a dictionary
and an index stream. Use Parquet's standard
DELTA_BINARY_PACKED encoding for request IDs, absolute nanosecond clocks
and derived durations. It uses signed delta arithmetic on the physical
INT64 values; the logical unsigned-integer schema stays unchanged. Keep
dictionary encoding for low-cardinality worker, connection, generation,
stream, status and outcome columns. SNAPPY, group sizes, order, null
levels, all metadata and the schema remain unchanged. No request callbacks,
clocks, measurement intervals or worker state are modified.

## Deterministic production export

Linux x86-64 Dot cloud VM, rustc 1.101.0, mimalloc, fat LTO, one codegen
unit, CPU 4. Identical deterministic chunks go through the entire real
`Output::write`, including schema/properties, all 15 columns, compression
and footer. Input generation and validation are outside the interval.
PyArrow 25.0.1 checks every row on both exports (including derived
duration columns, unique IDs and row counts) and compares the entire
table, schema, row order, nulls and metadata for equality. It intentionally
does not require byte-identical files or identical hidden null-slot bits.
There is one warmup pair per mode and six alternating timed pairs.

| Dataset | 262,144 rows baseline → candidate CPU (ms) | Paired CPU change | 1,048,576 rows reversed CPU change | File size change, 1,048,576 rows |
|---|---:|---:|---:|---:|
| Unpaced | 262.5 → 143.5 | -43.95% | -48.55% | -72.1% |
| Paced | 331.7 → 154.3 | -50.84% | -53.28% | -72.2% |
| Mixed (success/error/queued/unresolved) | 315.1 → 201.1 | -36.16% | -30.91% | -69.0% |

CPU percentages are medians of paired ratios, not ratios of pooled
medians. One unpaced pair in the reversed confirmation was slower
(+4.33%); all paced and mixed pairs were faster in both runs. A control
with repeated clocks, reversed 64-request cohorts and only three widely
spaced clock offsets was noisy (-1.21% paired CPU, no robust gain; file
size 3.02 → 1.89 MB). Random full-width unsigned clock values crossing the
signed boundary gave -40.51% median paired CPU, 19.30 → 14.93 MB. This last
case is an arithmetic stress test, not a representative network workload.
A separate experiment specializing the column projection loop without
changing encoding did not reproduce gains and was discarded.

## Loopback controls

One polling client worker on CPU 6, H1 raw Rust peer
(`benchmarks/h1-header-server.rs`, 64 connections, 52-byte response)
and Node/nghttp2 peer (2 connections × 64 streams, header table 0,
maxConcurrentStreams 4096, 13-byte body), both on CPUs 0–3. Fresh peer
per run, one warmup pair and six alternating measured pairs per case.
262,144 requests traced or 524,288 untraced. Entire process CPU includes
post-run reporting; RPS is the existing measured request interval.

| Case | CPU paired change | RPS paired change | Trace bytes median |
|---|---:|---:|---:|
| H1 traced | -1.03% | +0.45% | 10.62 → 3.96 MB |
| H1 untraced | -1.39% | +0.79% | — |
| H2 traced | -11.34% | +12.58% | 10.68 → 3.69 MB |
| H2 untraced | -18.30% | +20.95% | — |

The VM's traffic measurements vary substantially across pairs, including
in untraced mode where encoding never runs. Do not interpret them as
proof of throughput or whole-process CPU improvement. The repeated
equivalent-record export CPU reduction and smaller trace files are the
measured benefits. Every actual traffic run verified exact independent
peer request counts, all successful responses, status counts, request
budget and latency sample count. H1 additionally checks exact wire bytes.
Every traced run reads and validates the whole file with PyArrow:
request IDs unique, outcome/status valid, admitted ≤ start ≤ end,
observed=end, exact derived latency and report mean within 2 ns.
Actual trace files vary with observed network clocks.

## Reproduction

Copy the same harness files into baseline and candidate worktrees.
Generate the fixture module in a temporary path by concatenating the
production source and the deterministic fixture function. For a temporary
Cargo example, put the generated module in a subdirectory so it is not
auto-discovered as another example:

```sh
mkdir -p examples/trace-write-fixture
cat src/trace.rs benchmarks/trace-write-fixture.inc.rs > examples/trace-write-fixture/trace-write-production.rs
sed 's@path = "trace-write-production.rs"@path = "trace-write-fixture/trace-write-production.rs"@' \
  benchmarks/trace-write.rs > examples/trace-write.rs
cargo build --locked --release --no-default-features --features mimalloc --example trace-write
cp target/release/examples/trace-write /tmp/trace-base # other worktree: /tmp/trace-candidate
rm examples/trace-write.rs examples/trace-write-fixture/trace-write-production.rs
python3 benchmarks/compare-trace-write.py /tmp/trace-base /tmp/trace-candidate --rows 262144 --pairs 6 --seed 123
python3 benchmarks/compare-trace-write.py /tmp/trace-base /tmp/trace-candidate --rows 1048576 --pairs 6 --seed 73073 --candidate-first
python3 benchmarks/compare-trace-write.py /tmp/trace-base /tmp/trace-candidate --rows 262144 --pairs 6 --seed 317 --modes bursty wide
```

Measured harnesses were built directly with rustc against the release
dependency artifacts (equivalent `-O -C lto=fat -C codegen-units=1`;
`CARGO_PKG_VERSION=0.11.0`). The primary and confirmation harness
contained the first three modes; the control harness added the other two.
Full warmup and measurement rows:
`trace-delta-primary.jsonl`, `trace-delta-confirmation.jsonl`,
`trace-delta-controls.jsonl`, `trace-delta-traffic.jsonl`.

For loopback traffic build both regular clients with
`cargo build --locked --release --no-default-features --features mimalloc`.
Run `shb -j -t 1 -c 64 -n 262144 --timeout 10s --request-trace NEWFILE URL`
(H2: `-c 2 --http2 -p 64`); omit the trace flag and use 524288 requests for
untraced controls. The independent H2 peer uses
`http2.createServer({settings:{maxConcurrentStreams:4096,headerTableSize:0}})`,
checks GET / and responds with status 200 and content-length 13, then
`stream.end('hello, world!')`.

## Binary hashes (SHA-256)

- Primary/confirmation baseline: 55966b05423757103b466003078bc6f4ccb8a60c62eae0df6c50ee0db20ff8e5
- Primary/confirmation candidate: 0830a66a071a38e7e8f11b1a9f25f8b70c3b9e2a624f391813316986a61af89e
- Control baseline: fef653e4200b571578fc61d3a7e3204965f536221916c484fecf2b61c44db238
- Control candidate: 370d7942bc742bb847ca0166501ea4a77170f325ab1564ed64553e62c61c79c7
- Traffic baseline: d7a69ce1ef8ca2852f73c01feab030112854694d18c546070dbbf99f0cfe71a7
- Traffic candidate: 95060246a8476bd9282643ae928f0febee144ef148c04dabf34c3d249e5568f9

## Validation

Polling debug and release suites both pass 794 unit and 121 integration
tests; two existing ignored unit tests. The new direct writer regression
reads both a full and a partial row group through the Rust Parquet reader,
asserts the delta encodings, and compares all fields against independently
constructed expected rows. It covers nulls, missing values, unsigned
values across the signed boundary, descending IDs and saturating derived
durations. Existing integration tests exercise all three HTTP protocols,
including paced traces, errors, unresolved and queued rows. Default-feature
all-target check, strict Clippy, formatting and diff checks pass.
The documented temporary Cargo example and paired PyArrow comparison
were smoke-tested with 8192 rows in all five modes. The VM blocks
`io_uring_setup`; actual default Linux execution must be verified in CI.
No io_uring or RPS improvement is claimed.
