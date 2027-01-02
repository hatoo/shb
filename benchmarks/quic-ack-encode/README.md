# Encode common outgoing QUIC ACKs together

Baseline `30ae479c9db3a0d9e0935602a27f48ea9d50516e`. Unlike the previous
ACK decoder optimization, this is the **outgoing** frame serializer.
In-order receive flights usually have a single ACK range. For one range,
a one-byte delay and a largest packet number below 2^30, append the fixed
header bytes together. The first range remains minimally encoded at every
width; when it takes four bytes, use the existing general varint writer.
Larger delays, 8-byte packet numbers, and multiple ranges keep the original
general encoding. Valid ranges have smallest <= largest, so the first-range
width never exceeds the largest-number width. No recovery, packet budget,
ACK timing, stream accounting, dependency or protocol changes.

## Actual exposure and isolated production serialization

Two independent captures of the baseline, using an independent Quinn peer
and the diagnostic-only [observer](observer.patch) after the original
`put_ack` finishes. Each record is a little-endian u16 wire length followed
by the canonical ACK bytes. All HTTP requests, status codes, latency
samples, budgets, and peer response FIN/count/bytes matched exactly. The
larger fixture uses the same Quinn peer with only the [response size
bound](peer.patch) raised; it sends actual complete HEADERS + DATA.
Instrumentation is not used for timing.

| Response workload | Requests per capture | ACKs/request (two captures) |
|---|---:|---:|
| 13 B c1/p64 | 131072 | 0.0313 / 0.0314 |
| 13 B c8/p8 | 131072 | 0.2501 / 0.2501 |
| 13 B padded c8/p8 | 131072 | 0.2502 / 0.2502 |
| 4 KiB c1/p64 | 16384 | 0.325 / 0.351 |
| 4 KiB c8/p8 | 16384 | 0.418 / 0.430 |
| 65,543 B c1/p64 | 4096 | 4.512 / 4.396 |
| 65,543 B c8/p8 | 4096 | 1.373 / 1.172 |
| 262,151 B c1/p64 | 1024 | 17.497 / 16.101 |
| 262,151 B c8/p8 | 1024 | 3.436 / 3.596 |

The manifest records exact hashes and largest/delay/span widths and whether
the ACK contains additional ranges. Most are single-range ACKs with short
delay and two- or four-byte largest numbers. The optimization is tiny
relative to the full network request, especially for small responses.

Linux x86-64 Dot VM, Rust 1.101, release fat LTO and one CGU. Both replays
compile the production frame and varint modules, with the unrelated CID
constant copied. An independent byte oracle reconstructs every range and
checks every serialized record byte-for-byte before timing, including
prefix preservation. Each process has three warmups and five timed
observations of approximately 1.8M frames, with a reused Vec. Six balanced
randomized triplets per case, candidate vs geometric mean of two nearby
baseline processes; primary CPU 6, independently captured corpus and CPU 8
confirmation. Process CPU time, not network throughput.

| Case | Primary CPU change | Confirmation CPU change |
|---|---:|---:|
| 13 B c1/p64 | -14.90% | -17.20% |
| 13 B c8/p8 | -10.87% | -14.07% |
| 13 B padded c8/p8 | -16.69% | -14.91% |
| 4 KiB c1/p64 | -17.48% | -15.76% |
| 4 KiB c8/p8 | -18.20% | -18.49% |
| 65,543 B c1/p64 | -18.48% | -12.63% |
| 65,543 B c8/p8 | -14.60% | -12.71% |
| 262,151 B c1/p64 | -15.87% | -14.34% |
| 262,151 B c8/p8 | -11.48% | -12.14% |
| 13 B c8/p8, prefixed | -18.44% | -14.10% |
| 262,151 B c1/p64, prefixed | -15.51% | -15.62% |
| Synthetic small | -11.51% | -12.81% |
| Synthetic medium | -14.49% | -15.11% |
| Synthetic large | -15.04% | -13.17% |
| Synthetic 8-byte largest and delay | -3.04% | -0.77% |
| Synthetic multi-range, 2–32 ranges | -8.07% | -8.20% |

Actual ACK-only savings are about 1.5–3.1 ns per frame (paired median
absolute difference), not a general RPS or io_uring claim. The first
screen found that several approaches degraded multi-range control, so those
were discarded. The selected variant (V12, inline the same common-width
serializer plus original general path) passed both longer independent
replays, including wide/multi-range controls. Short screening observations
are retained with all 14 variant diffs; only V12 enters the production
network tests.

## Native polling protocol controls

Same locked release build command, `cargo build --locked --release
--no-default-features --features mimalloc --bin shb --example h3-header-peer`.
Baseline binary SHA-256
`25ec217b82c62ca240a9a8b75c146305a75d12ced06fbd1cf0d2498640b6ba30`;
candidate
`aeeb7d00c683ad89d7cc3b74c763c41943121c97b157b04388667a0ee2fc3310`.
Exact native H1, H2 and Quinn H3 peer accounting; the upload peer checks
the actual patterned request body before returning success. One worker,
six balanced triplets per case on CPUs 6 and 8; repeated longer controls
where the initial direction was adverse. H1/H2 counts 262144/524288,
H3 small 262144, 4 KiB 32768, 65,543 B 4096, 262,151 B 2048; uploads
2048 requests. Whole-process CPU includes reporting, RPS measures benchmark
interval. Table is median paired candidate change vs two baselines, RPS
then CPU.

| Workload | Primary RPS / CPU | Confirmation RPS / CPU | Longer RPS / CPU |
|---|---:|---:|---:|
| H1 standard | -1.87 / +2.58% | +1.93 / -1.68% | — |
| H2 standard | -7.90 / +4.82% | +2.13 / -1.07% | +5.30 / -4.64% |
| H3 13 B c1/p64 | -2.73 / -1.07% | +0.54 / +1.53% | — |
| H3 13 B c8/p8 | -1.79 / -1.18% | -0.73 / +2.04% | — |
| H3 13 B padded c8/p8 | -0.36 / -0.06% | -1.21 / +0.23% | — |
| H3 4 KiB c1/p64 | +0.42 / -2.03% | +3.22 / -3.95% | — |
| H3 4 KiB c8/p8 | +1.69 / -1.62% | +0.16 / -0.80% | — |
| H3 65,543 B c1/p64 | +8.89 / -1.94% | -1.35 / +0.44% | — |
| H3 65,543 B c8/p8 | +5.42 / -3.67% | +1.12 / -0.47% | — |
| H3 262,151 B c1/p64 | -2.66 / +1.08% | +0.75 / +0.21% | — |
| H3 262,151 B c8/p8 | -6.98 / +6.19% | -2.31 / +3.54% | +2.88 / -0.57% |
| H3 upload 65,543 B p1 | -7.30 / +8.93% | -2.21 / -2.16% | +0.30 / +0.01% |
| H3 upload 65,543 B p16 | -0.61 / -0.40% | +0.57 / +0.63% | — |
| H3 upload 262,151 B p1 | +0.21 / +0.51% | -5.22 / +1.88% | +0.21 / +4.07%, -0.17 / +0.60% |
| H3 upload 262,151 B p16 | -1.54 / -2.03% | +2.77 / -1.52% | — |

Long trials triple the counts, with the second long 262,151-byte upload
test using 12,288 requests and 12 balanced triplets on CPU 6. The latter
has placebo RPS -2.27%, CPU +1.26%; its earlier +4.07% CPU observation had
placebo +3.11%. The first H2 and large response adverse observations did
not repeat in longer series. No sustained meaningful throughput/CPU
regression was established, nor a general RPS improvement. VM variance
is material (raw A/A and all unfavorable data retained).

## Reproduce

Use clean separate worktrees at the baseline and candidate with identical
locked release builds. Freeze the two CLI executables and the baseline's
Quinn example to immutable paths. Compile the existing H1 and H2 peers:

```sh
rustc --edition=2024 -O benchmarks/h1-header-server.rs -o /tmp/h1-peer
rustc --edition=2024 -O benchmarks/h2-unchanged-settings-server.rs -o /tmp/h2-peer
```

In a disposable baseline worktree apply observer.patch, build the same CLI
and freeze it as /tmp/ack-observer. Restore source; in the same disposable
worktree apply peer.patch and build only the Quinn example, freeze as
/tmp/large-peer and restore the peer source. The initial large capture with
the unmodified fixture was rejected by its size guard and produced no
data; the bound-only patched peer is used for larger responses. Keep
unmodified /tmp/h3-peer for 13/4096-byte workloads.

From the candidate worktree (set BASE and CAND to the worktree paths,
B and C to immutable CLI executables, D to a fresh capture directory):

```sh
d=benchmarks/quic-ack-encode
mkdir -p "$D"
bash "$d/build-replay.sh" "$BASE" /tmp/replay-base
bash "$d/build-replay.sh" "$CAND" /tmp/replay-cand
bash "$d/build-upload-peer.sh" "$BASE" /tmp/upload-peer
for i in 0 1; do
  python3 "$d/capture.py" /tmp/ack-observer /tmp/h3-peer "$D/corpus$i"
  python3 "$d/capture.py" /tmp/ack-observer /tmp/h3-peer "$D/body-4096-$i" \
    --body-bytes 4096 --requests 16384 --cases plain1 plain8
  python3 "$d/capture.py" /tmp/ack-observer /tmp/large-peer "$D/body-65543-$i" \
    --body-bytes 65543 --requests 4096 --cases plain1 plain8
  python3 "$d/capture.py" /tmp/ack-observer /tmp/large-peer "$D/body-262151-$i" \
    --body-bytes 262151 --requests 1024 --cases plain1 plain8
done
python3 "$d/manifest.py" "$D"
python3 "$d/compare-replay.py" /tmp/replay-base /tmp/replay-cand \
  --root "$D" --series 0 --cpu 6 --seed 113 --target 1800000
python3 "$d/compare-replay.py" /tmp/replay-base /tmp/replay-cand \
  --root "$D" --series 1 --cpu 8 --seed 387 --target 1800000
```

Run the production controls without any instrumented binaries or
concurrent builds. For each CPU/seed pair (6/113 and 8/387):

```sh
python3 "$d/compare-h12.py" "$B" "$C" /tmp/h1-peer /tmp/h2-peer \
  --triplets --seed "$seed" --client-cpu "$cpu"
python3 benchmarks/compare-quic-padding-traffic.py "$B" "$C" /tmp/h3-peer \
  --triplets --seed "$seed" --client-cpu "$cpu" --cases plain1 plain8 pad8
# Repeat with --cases plain1 plain8 and --body-bytes/--requests
# 4096/32768 (using /tmp/h3-peer), 65543/4096 and 262151/2048
# (using /tmp/large-peer).
python3 "$d/compare-upload.py" "$B" "$C" /tmp/upload-peer "$D/upload-$cpu" \
  --cpu "$cpu" --seed "$seed"
```

Use seed 739 CPU 8 for the triple-count H2 (--scale 3 --cases h2),
262151-byte H3 response (--requests 6144 --cases plain8), and uploads
(--requests 6144 --parallel 1). Final upload control seed 918 CPU 6,
--requests 12288 --parallel 1 --sizes 262151 --pairs 12. Adjust CPU
affinities consistently for the host. Scripts and compressed JSONL retain
exact commands/config, hashes, independent ledgers and paired observations.
Capture corpora are generated local traffic; recapture rather than assuming
identical timing. The VM denies io_uring_setup, so Linux io_uring runtime
validation remains with CI.

## Regression test

The new unit test checks exact canonical bytes against an independent
width reference at field boundaries and all legal widths, multiple ranges
(including all 32 stored ranges), preexisting bytes, capacity growth and
concatenated PINGs. Existing QUIC ACK range, recovery, packet and
interoperability tests remain unchanged.

The full local debug and optimized polling suites each passed 817 unit +
121 integration tests, with two existing ignored tests. Default-feature
all-target check, strict Clippy, formatting and staged diff checks passed.
The final packaged production replay also builds and passes independent
native-corpus and synthetic multi-range smoke checks.
