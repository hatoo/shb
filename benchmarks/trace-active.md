# Direct active records for HTTP/1 request tracing

Baseline: `3047b8649193dd416f79be7f723429e45afaa8b8`. H1 admits one
request (stream zero) per connection, completing or clearing it before the
next claim. The trace previously used a separate `HashMap<u64, Record>` for
every connection even in H1. Store `Option<Record>` directly by connection
index. H2/H3 keep their existing sparse maps and stream IDs; choose the
storage at the worker entry point with static dispatch, including fixed-rate
workers. Ordinary untraced workers still use the original pacer types.

This changes neither timestamp acquisition nor accounting, row fields, order,
Parquet encoding, failure handling, or stream ID semantics. The H1 table is
allocated once, rather than allocating a small hash table on first use of
each connection. It reserves a full record slot even for unused connections;
we make no memory reduction claim for a mostly unused table. Unknown stream
callbacks cannot remove or mutate stream zero; duplicate claims still assert.

## Production callback replay

Linux x86-64 Dot cloud VM, rustc 1.101.0, `-O -C lto=fat -C codegen-units=1`,
mimalloc, client CPU 6. The harness uses production `Traced<Unlimited>`,
`Stats`, clock and chunk storage. Each request calls claim, trace_start,
trace_status and record, with batched completion order as indicated. The
completion interval times just the completion loop; full callback CPU also
includes the claim/start/status loops. The loops check sample, completion
and status counts. Three warmups and five timed observations per process;
six process pairs, balanced randomized starts. Each pair compares the
median of five observations. Confirmation doubles the request count and
reverses/shuffles pair starts with another seed. Values in the table are
median paired percent changes, negative is faster.

| Case | Primary completion | Primary full loop | Confirmation completion | Confirmation full loop |
|---|---:|---:|---:|---:|
| 64 × 1 | -18.49% | -29.17% | -22.20% | -34.33% |
| 1024 × 1 | -15.53% | -32.21% | -20.06% | -35.44% |
| 1 × 128 | -0.73% | +0.90% | -6.18% | -1.58% |
| 8 × 8 | +4.74% | +7.30% | +0.73% | +0.36% |
| 1 × 128 reverse | -1.66% | +4.19% | -4.73% | +0.74% |

All 24 full-loop H1 pairs were faster. The multiplexed control cases are
noisy: A/A on identical baseline binaries at the larger count gave +10.67%
full-loop median for 8×8 and -0.09% for 1×128 reverse. The larger randomized
confirmation did not reproduce the initial multiplexed overhead. A first
variant using a run-time enum (rather than static dispatch) was discarded
because full callback CPU rose in the multiplexed cases (+2.50/+4.99/+5.46%
median). This is a local callback improvement, not a claim about unrestricted
RPS, socket latency or io_uring throughput.

Measured data: `trace-active-v1.jsonl`, `trace-active-primary.jsonl`,
`trace-active-confirm.jsonl`, `trace-active-aa.jsonl`. The first variant used
the same loops with its run-time enum selected from parallelism.

## Reproduction

Copy `benchmarks/trace-active.rs` to `examples/trace-active.rs` in the
candidate checkout. In a separate baseline checkout copy the same file,
then adapt only the storage-type selection and constructor:

```sh
sed -i 's/fn run<A: trace::Active>(/fn run(/; s/trace::Traced::<_, A>::new/trace::Traced::new/' examples/trace-active.rs
# Replace the single/multi function selection in main with `let run = run;`.
```

Build both with the same `cargo build --locked --release --no-default-features
--features mimalloc --example trace-active`, keep each binary under a unique
path, and remove the temporary example sources. Measured binaries were built
with direct rustc against the release dependencies using the equivalent
optimization flags above. Then:

```sh
python3 benchmarks/compare-trace-active.py /tmp/trace-base /tmp/trace-cand --pairs 6
python3 benchmarks/compare-trace-active.py /tmp/trace-base /tmp/trace-cand --pairs 6 --rows 1048576 --reverse --seed 1781
python3 benchmarks/compare-trace-active.py /tmp/trace-base /tmp/trace-base --pairs 6 --rows 1048576 --reverse --seed 1781 --cases 8x8 1x128r
```

CPU fixture SHA-256: baseline
`9e28abf8118dabd2f8896c4f0bc8220cb4a33955ce8011b568ee583b5141aad8`;
static candidate `057ce67124dbd3a8fc9ebe3fc5acf98693c67ab737128f4a4ef528dfd6096082`;
rejected enum `d5230ab0f88ef8aed5d1a7661653192d10671ee2a31b89446dc3928ac3797189`.

## Native loopback controls

Both polling clients were built using the same `cargo build --locked --release
--no-default-features --features mimalloc --bin shb --example h3-header-peer`
command. One worker on CPU 6; fresh peers for each trial, pinned to CPUs
0–3 (H2 peer to CPU 0). H1: 64 connections, native raw peer, `fields`
response. H2: 1 connection × 128 streams, native cohort peer with no repeated
SETTINGS. H3: native Quinn peer, 24-byte static response, 1 × 64 or 8 × 8.
Each trial verifies report request budget, status and latency counts, no
errors, independent exact peer counts, H1 wire bytes, H2 SETTINGS ACKs,
H3 normal closes and peer stream/response accounting. For traced runs,
PyArrow checks every row, unique IDs, exact derived duration, success/outcome,
clock ordering and agreement with report mean within 2 ns. CPU includes
post-run aggregation and trace export; RPS is the existing measured
request interval. Trace files vary with observed network clocks.

One warmup pair and six measured pairs each, 131,072 traced or 262,144
untraced requests; double these counts for confirmation. H1/H2 use balanced
randomized starts, H3 alternating and reversed starts. Longer confirmation
uses triple the primary count and eight randomized pairs. A/A uses the
same baseline binary for both positions at double primary count.

| Case | Primary RPS / CPU | Double-count RPS / CPU | Longer RPS / CPU | A/A RPS / CPU |
|---|---:|---:|---:|---:|
| H1 traced | +4.09 / -3.70% | +4.68 / -4.50% | +0.68 / -1.53% | +0.38 / +1.91% |
| H2 traced | -5.14 / +4.78% | +0.39 / -1.16% | — | +1.79 / +2.62% |
| H1 untraced | -2.28 / +2.72% | +0.20 / +0.02% | — | — |
| H2 untraced | +1.27 / -2.46% | -4.46 / +5.21% | -2.12 / -0.67% | -3.56 / +0.13% |
| H3 traced 1×64 | -5.70 / +5.79% | +6.42 / -0.56% | — | +5.97 / -1.44% |
| H3 traced 8×8 | +8.92 / -3.38% | -0.66 / -2.16% | — | — |
| H3 untraced 1×64 | +8.85 / -1.57% | -1.58 / -0.22% | — | — |
| H3 untraced 8×8 | -5.03 / +4.48% | -4.36 / +0.41% | +1.86 / +1.67% | +0.92 / +0.52% |

The short traced H1 traffic controls have favorable medians but the longer
trial is within the A/A variability; do not claim a general RPS or full
process CPU gain. The H2 and H3 traced controls reverse direction and the
untraced H3 8×8 RPS decrease does not persist in the longer randomized test.
H2 untraced RPS differs less than the identical-binary A/A in the longer
trial and CPU changes direction. No sustained meaningful protocol-wide
regression was established. Acceptance is based on the repeatedly lower
H1 callback CPU cost with exact accounting, not the traffic medians.

```sh
rustc --edition=2024 -O benchmarks/h1-header-server.rs -o /tmp/h1-peer
rustc --edition=2024 -O benchmarks/h2-unchanged-settings-server.rs -o /tmp/h2-peer
# Build both clients and copy immutable binaries /tmp/shb-base, /tmp/shb-cand;
# copy the baseline h3-header-peer example to /tmp/h3-peer.
python3 benchmarks/compare-trace-active-traffic.py /tmp/shb-base /tmp/shb-cand /tmp/h1-peer /tmp/h2-peer --pairs 6 --seed 500
python3 benchmarks/compare-trace-active-h3.py /tmp/shb-base /tmp/shb-cand /tmp/h3-peer --pairs 6
python3 benchmarks/compare-trace-active-traffic.py /tmp/shb-base /tmp/shb-cand /tmp/h1-peer /tmp/h2-peer --pairs 6 --seed 707 --reverse --scale 2
python3 benchmarks/compare-trace-active-h3.py /tmp/shb-base /tmp/shb-cand /tmp/h3-peer --pairs 6 --reverse --scale 2
python3 benchmarks/compare-trace-active-traffic.py /tmp/shb-base /tmp/shb-base /tmp/h1-peer /tmp/h2-peer --pairs 6 --scale 2 --seed 707 --reverse --cases h1-traced h2-traced h2
python3 benchmarks/compare-trace-active-h3.py /tmp/shb-base /tmp/shb-base /tmp/h3-peer --pairs 6 --scale 2 --reverse --cases trace1 plain8
python3 benchmarks/compare-trace-active-h3.py /tmp/shb-base /tmp/shb-cand /tmp/h3-peer --pairs 8 --scale 3 --seed 1865 --cases plain8
python3 benchmarks/compare-trace-active-traffic.py /tmp/shb-base /tmp/shb-cand /tmp/h1-peer /tmp/h2-peer --pairs 8 --scale 3 --seed 9257 --cases h1-traced h2
```

Data: `trace-active-traffic-{primary,confirm,aa,long}.jsonl` and
`trace-active-h3-{primary,confirm,aa,long}.jsonl`.
Binary hashes (SHA-256):

- baseline `911c6a326dd79ca2e274e8aab0537d72ed166e8376ac88950797bf62662c5b15`
- candidate `53462af82c62ce04545b8922a6e1b3a68b53bab0487c09359871eac329ad74fc`
- H1 peer `d5876a50b07eb679897f368a6acdef0017dde7530d34cf0e9ced6b72c609ab7b`
- H2 peer `6bab6db5c2cfda57413ed3b27fdb45296c46434d07e8c5a68ece9be0047cb100`
- H3 peer `f35a24280c2b9bd7c9b1732dbf373356db2296dc9eb762f3daf066733135073e`

## Validation

Polling debug and release each pass 797 unit and 121 integration tests
(two preexisting ignored unit tests), including all-protocol paced/unpaced
trace tests, failure/timeout/unresolved/queued/shutdown and the new direct
comparison of single and multiple storage through terminal-row callbacks.
Default-feature all-target check, strict Clippy, formatting and diff check
pass. The cloud VM blocks io_uring_setup; actual Linux default CI is required.
