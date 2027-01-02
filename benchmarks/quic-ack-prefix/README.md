# Decode a short single-range QUIC ACK prefix together

Baseline `8286118773b19efeaa03380717d9b7e462df53eb`. The conservative
fast path is after decoding Largest Acknowledged, for ordinary ACK (not
ACK_ECN): a one-byte ACK delay and an additional ACK Range Count encoded
as zero are consumed together, and the existing general varint decoder
reads First ACK Range at **any legal width**. Other encodings, ECN,
additional ranges and truncation use the original parser without changing
the cursor on a failed probe. ACK range interpretation, validation,
recovery, packet accounting, timers and frame ordering are unchanged.

## Exposure on actual native traffic

Two independent captures each using the unchanged baseline plus the
diagnostic-only [observer patch](observer.patch), with an independent
Quinn peer. The observer writes the actual decrypted ACK wire bytes as
little-endian u16 length followed by bytes. It is not used for timing.
Small-response cases each use 131,072 requests, and patterned upload cases
each use 2,048 requests. All have clean independent peer request/response
or complete patterned-body verification, exact client status, sample and
request-budget ledgers. No instrumentation timing is used.

| Workload | ACKs/request (two captures) | Eligible ACKs |
|---|---:|---:|
| Small response c1/p64 | 0.0157 / 0.0157 | 99.71–99.81% |
| Small response c8/p8 | 0.1254 / 0.1251 | 99.76–99.88% |
| Padded responses c8/p8 | 0.1251 / 0.1252 | 99.90–99.91% |
| 65,543-byte upload p1 | 2.008 / 2.001 | 99.37–99.83% |
| 65,543-byte upload p16 | 0.945 / 0.867 | 92.76–97.41% |
| 262,151-byte upload p1 | 4.135 / 4.168 | 99.65–99.72% |
| 262,151-byte upload p16 | 2.941 / 2.993 | 97.91–97.99% |

The ACK prefix is common in all these captures, but ACK decoding is a
small portion of a complete request, especially for the small response
cases. Raw ACK lengths, exact SHA-256 hashes, width distributions, and
additional-range counts are in [corpus-manifest.jsonl](corpus-manifest.jsonl).
The data are generated local loopback traffic; re-capture for independent
reproduction rather than expecting identical packet timing.

## Isolated production frame replay

Linux x86-64 Dot VM, Rust 1.101.0, release fat LTO, one codegen unit.
Both replay binaries compile the actual production frame and varint
modules (only the referenced packet CID constant is copied). Each
process uses three warmups, five timed observations, about two million
input records per observation. Each series uses six balanced, randomized
triplets with two baseline launches for the placebo. Primary CPU 6;
independent captures and CPU 8 confirmation. The fixture verifies each
input against an independent byte-at-a-time oracle, including range bytes,
the header fields, ECN consumption and following frames, then checks
the digest of every timed replay.

| Case | Primary CPU change | Confirmation CPU change |
|---|---:|---:|
| Small response c1/p64 | -11.01% | -14.24% |
| Small response c8/p8 | -16.33% | -12.23% |
| Padded responses c8/p8 | -13.19% | -12.72% |
| 65,543-byte upload p1 | -14.41% | -15.19% |
| 65,543-byte upload p16 | -26.05% | -14.39% |
| 262,151-byte upload p1 | -12.56% | -16.20% |
| 262,151-byte upload p16 | -18.88% | -12.58% |
| Small ACKs plus appended STREAM/PING | -9.29% | -7.13% |
| Upload ACKs plus appended STREAM/PING | -23.76% | -21.43% |
| Synthetic STREAM-only | +1.54% | +0.91% |
| Synthetic mixed frames | -4.35% | -3.59% |
| Synthetic all-width/nonminimal encodings | +4.57% | +4.26% |
| Synthetic ACK_ECN | -5.57% | -7.38% |
| Synthetic multiple ranges | -9.03% | -9.47% |

Seconds are measured by process CPU clock, not end-to-end timings.
Percentages are medians of candidate versus geometric mean of its two
nearby baselines; not ratios of overall medians. ACK-only baselines
typically take 7.5–12 ns/record, saving roughly 1–3 ns/ACK. Isolated
all-width/nonminimal controls initially show a small adverse result;
independent four-times-longer replays show +3.57% and +0.62% (placebo
-1.67% and +1.34%). This control's rare encodings remain accepted and
tested. The raw records, placebo results and all unfavorable observations
are retained in compressed evidence.

## Native protocol controls

Uninstrumented polling CLI builds: identical `cargo build --locked
--release --no-default-features --features mimalloc --bin shb --example
h3-header-peer` invocation. Baseline binary SHA-256
`cc69a3ff59d3b6a04eb5b88ef4c3f80bedc509475ed0479f452b39e243f137bc`;
candidate
`ca8d7d28246ac7ffc8ecaf6202dca3e17eafbee6d13f81483167044d4ee9cc20`.
One worker, six balanced triplets per case, separate CPU 6/8 series,
exact peers. Complete-body upload bytes are verified by Quinn before
sending success. Whole-process CPU includes report computation; RPS is
the measured benchmark interval.

| Workload | Primary RPS / CPU | Confirmation RPS / CPU | Longer control |
|---|---:|---:|---:|
| H1 standard | +1.11 / -1.99% | -3.65 / +4.01% | +0.78 / -0.76% |
| H2 standard | -0.58 / +0.34% | -0.43 / -0.51% | — |
| H3 small c1/p64 | +4.64 / +1.30% | -0.66 / +0.18% | — |
| H3 small c8/p8 | +0.86 / -0.09% | -1.97 / +2.95% | +0.62 / -0.28% |
| H3 upload 65,543 p1 | +3.75 / -1.87% | +0.42 / +1.82% | — |
| H3 upload 65,543 p16 | -1.67 / +2.68% | +6.97 / -1.87% | — |
| H3 upload 262,151 p1 | +4.06 / -2.75% | +3.45 / -1.86% | — |
| H3 upload 262,151 p16 | +0.90 / -1.98% | +0.04 / +1.10% | — |

The longer H1 and H3 c8/p8 controls use three times the requests on CPU 8.
Their placebo RPS/CPU changes were +0.43/-0.68% and +2.34/+0.25%,
respectively. Earlier mild adverse observations did not persist on longer
runs. A reporting-script division by a zero user/system CPU component
interrupted one H2 confirmation; all completed valid observations are
preserved, and the duplicate H2 comparison uses ratios only for nonzero
total CPU, wall time and RPS (raw user/system CPU still recorded).
No sustained protocol-wide regression was established; **no general RPS
or io_uring performance improvement is claimed**. The supported claim
is isolated ACK frame decode CPU, using actual wire data.

## Reproduction

Build frozen baseline and candidate CLIs plus unchanged H1/H2/H3 peers.
Build the exact replay against each source tree and its locked release
dependencies:

```sh
bash benchmarks/quic-ack-prefix/build-replay.sh BASE_TREE /tmp/ack-base
bash benchmarks/quic-ack-prefix/build-replay.sh CANDIDATE_TREE /tmp/ack-cand
```

For upload peer, in a disposable baseline worktree temporarily append
the following example entry to Cargo.toml; build, copy the peer binary
to an immutable path and restore the manifest:

```toml
[[example]]
name = "h3-request-body-peer"
path = "benchmarks/h3-request-body-peer.rs"
```

```sh
cargo build --locked --release --no-default-features --features mimalloc --example h3-request-body-peer
```

Apply `observer.patch` in a disposable **baseline** checkout, build and
copy the observer CLI, then restore the file. Capture into a new directory
using the unchanged peers. The following commands are from the repository
root, with absolute paths for the binaries and output directories:

```sh
mkdir -p RAW_ROOT
for i in 0 1; do
  python benchmarks/quic-ack-prefix/capture.py OBSERVER H3_PEER RAW_ROOT/corpus$i
  python benchmarks/quic-ack-prefix/capture-upload.py OBSERVER UPLOAD_PEER RAW_ROOT/upload$i
done
python benchmarks/quic-ack-prefix/compare-replay.py /tmp/ack-base /tmp/ack-cand --root RAW_ROOT --series 0 --cpu 6 --seed 113
python benchmarks/quic-ack-prefix/compare-replay.py /tmp/ack-base /tmp/ack-cand --root RAW_ROOT --series 1 --cpu 8 --seed 114
python benchmarks/quic-ack-prefix/compare-replay.py /tmp/ack-base /tmp/ack-cand --root RAW_ROOT --series 0 --cpu 6 --seed 115 --target 8000000 --cases wide
python benchmarks/quic-ack-prefix/compare-replay.py /tmp/ack-base /tmp/ack-cand --root RAW_ROOT --series 1 --cpu 8 --seed 116 --target 8000000 --cases wide
python benchmarks/quic-ack-prefix/compare-upload.py BASE_CLI CANDIDATE_CLI UPLOAD_PEER NEW_OUT_0 --cpu 6 --seed 711
python benchmarks/quic-ack-prefix/compare-upload.py BASE_CLI CANDIDATE_CLI UPLOAD_PEER NEW_OUT_1 --cpu 8 --seed 712
```

Regular protocol guards use `compare-quic-padding-controls.py` and
`compare-quic-padding-traffic.py` with `--triplets --pairs 6 --seed 711
--client-cpu 6`; confirmation seed 712 and CPU 8, H3 cases plain1/plain8.
The longer H1 and H3 plain8 runs use seed 713, CPU 8, `--scale 3`.
To avoid dividing by a zero sampled user/system CPU component, generate
the H1/H2 rerun script with:

```sh
sed "s/('rps','cpu','user','system','wall')/('rps','cpu','wall')/" benchmarks/compare-quic-padding-controls.py >/tmp/compare-h12-controls.py
```

No compilations or other timed client runs overlapped the final benchmark
series. Observer captures, the fixture creation/order oracle, and regression
tests are not timing evidence.

## Regression validation

The new unit test exhaustively covers legal varint widths for the ACK
type, Largest Acknowledged, ACK Delay, Range Count and First ACK Range,
including nonminimal encodings, extra ranges, ECN counts, every truncated
prefix, following PING/STREAM frames and genuine width maxima. It passed
in debug and optimized builds.

Full local polling suites: **816 unit tests + 121 integration tests** passed
in both debug and release, two existing ignored, no failures. Default
feature `cargo check --locked --all-targets`, strict
`cargo clippy --locked --all-targets -- -D warnings`, formatting and
diff checks passed. The packaged replay build and a captured-input smoke
check succeeded. The VM cannot execute io_uring; GitHub CI must validate
that backend. No dependency or workflow changes.
