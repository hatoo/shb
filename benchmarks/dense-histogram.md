# Exact dense latency histograms and bucket refinement

This is a **reporting-only** optimization of `latency_summary`, after the
benchmark clock stops. It does not change timestamps, collection, request
accounting, distributions, throughput accounting or the percentile formula.

For large unordered dense samples, examine a small deterministic, staggered
probe. If a narrow (possibly quantized) window fits 4,096 exact buckets, count
the matching values and sort only the outliers. The window and any shared low
bits are checked against every value. If too many values are outside the
window, fall back with the original sample multiset intact.

For high-cardinality right-skewed distributions, a bounded histogram only
identifies the buckets containing min, max and the nine requested ranks.
Refine the exact ranks by compacting those buckets in place and using the
existing selector on the smaller prefix. If that would select more than half
of all samples, fall back before moving any. There is no heap allocation in
either summary path, no rounded percentile estimate and no lost outlier.
Small samples and unsuitable probes retain the existing paths. Descending
sample checks compare four adjacent values per loop, including the boundary
to the previous group.

## Actual request-trace replay

Baseline: `29d29f3cbea62767332ab88d46723f62aaae6ca6`.
Exact candidate `src/stats.rs` SHA-256:
`ea6b044cec3654bc455bb518699e4642e7730455e61ccb2896a1467d6a156ba4`.

x86-64 Linux Dot VM, Rust 1.101.0, release fat LTO and one codegen unit.
The unchanged production summary fixture used three warmups and five timed
calls per process, with six balanced randomized baseline/candidate process
pairs per corpus, both pinned to CPU 6. Each timed call is checked for all
12 float bit patterns, no allocations, and preservation of every sample.
Generating, copying, sorting the oracle and outputting evidence is outside
the measured interval.

Two independent series of **1,048,576 actual requests per case** were captured
from the baseline's request traces, H1 and H2 on independent loopback peers.
No synthetic quantization or duplication of the captured latencies was used.
The capture verified unique IDs, exact request budget/status/sample counts,
peer counts/wire bytes, report extrema and percentiles, and the mean within
2ns. Both replay binaries consumed byte-for-byte identical corpora per case.

| Workload | First base → candidate CPU ms | Paired change | Independent base → candidate CPU ms | Paired change |
|---|---:|---:|---:|---:|
| H1, 16 connections | 6.965 → 4.853 | -30.78% | 6.761 → 6.664 | -0.02% |
| H1, 64 connections | 6.942 → 7.748 | +5.50% | 6.838 → 3.586 | -51.07% |
| H2, 8 streams | 6.383 → 3.477 | -46.86% | 6.731 → 3.840 | -38.52% |
| H2, 128 streams | 6.316 → 4.758 | -25.39% | 6.515 → 3.723 | -47.88% |

Numbers are medians of process CPU medians and median paired relative
changes (not ratios of the medians). All 24 H2 pairs improved across both
independent distributions. For example the two 8-stream corpora selected
only 4.68% and 10.13% of samples for exact refinement; the two 128-stream
corpora selected 23.03% and 8.67%. In the H1 16- and 64-connection cases where
the probe rejected the histogram, the full selector ran and no improvement
was established. The other H1 corpora selected 8.74% and 4.33% of samples,
respectively. This illustrates why the gain is distribution-dependent.

## Generated data and controls

Same production fixture, seed 124 primary and reverse starts with seed 521
confirmation, six process pairs each. Identical baseline A/A at the latter
seed is included to quantify noise. All reported values are paired median CPU
changes, percent.

| Pattern | 1M primary / confirmation | 3M primary / confirmation | A/A 1M / 3M |
|---|---:|---:|---:|
| Uniform random | -10.34 / -6.28 | +3.74 / -2.41 | -11.25 / +2.65 |
| Wide random | — / -6.15 | — / +4.75 | -6.62 / -4.48 |
| 32 distinct values | -59.91 / -59.17 | -68.75 / -69.28 | — |
| Wide 32 distinct values | — / -70.25 | — / -68.14 | — |
| Skew with rare outliers | — / -71.05 | — / -67.88 | — |
| Integer boundaries | +7.02 / -3.14 | -6.76 / -1.58 | +10.69 / +4.15 |
| Ascending | -7.81 / -11.58 | +5.72 / -2.04 | -10.40 / -0.59 |
| Descending | +12.85 / -11.93 | -15.86 / -2.43 | -7.65 / +4.33 |
| Wide descending | — / -10.15 | — / -16.26 | +1.72 / +12.96 |

Strong wins on quantized and skewed inputs reproduce. The small changes in
the fallback and ordered cases are noisy, including a reversal of the
initial 1M descending decrease in speed in confirmation. There is no claim
of a universal gain.

## Native protocol guards

Separate baseline and candidate polling release builds, both with
`--no-default-features --features mimalloc`, exact SHA-256 respectively
`fd1422714f054eed907e06bf5cf692ef9ee4e59c4ad1bcc77769b07e208d9b3a`
and `5b36127ca98d8d93d3bcc74ecfc68ae43cb5e2cf020b93fe2be8641044fd93`.
Client pinned CPU 6; independent peers on CPUs 0–3 (H2 on CPU 0). Four
balanced random pairs (seed 124) and four doubled-count, reversed pairs
(seed 521) on all protocols, with longer scale-3 comparisons and matched
same-binary A/A where initial results were adverse. Report and peer ledger
assertions passed for every retained trial, including exact request budget,
status/sample counts, peer counts and wire checks. RPS is the benchmark
interval; whole-process CPU includes report computation.

| Case | Primary RPS / CPU | Double-count RPS / CPU | Longer RPS / CPU | Longer A/A RPS / CPU |
|---|---:|---:|---:|---:|
| H1 | -2.56 / +2.62 | +1.99 / -1.00 | — | — |
| H2 | +0.61 / +4.87 | -4.87 / +2.32 | -1.45 / -5.22 | -7.06 / +3.55 |
| H3 plain 1 × 64 | +12.71 / -4.65 | -18.74 / +8.00 | +2.79 / +0.40 | -0.20 / -1.38 |
| H3 plain 8 × 8 | +5.06 / -0.57 | -3.91 / +5.74 | +6.51 / -1.83 | +3.83 / -3.77 |
| H3 4KiB body | -26.93 / +18.06 | +5.64 / -6.38 | +3.22 / +0.50 | +3.98 / +2.10 |
| H3 16KiB body | +58.87 / -23.62 | +7.67 / -4.37 | — | — |

The larger H2 and H3 guards do not reproduce a sustained meaningful regression;
the A/A controls themselves vary materially. The large apparent short-run
RPS changes are VM noise, not attributable to the reporting optimization.
No RPS or io_uring performance improvement is claimed. The VM blocks
`io_uring_setup` with EPERM; default-feature compilation and CI are the relevant
checks for that backend. The H3 harness waits for the peer's normal-close
ledger before requesting peer shutdown, after client measurements stop,
to avoid a race with the peer's observation of the close.

## Correctness and reproducibility

- 805 unit tests and 121 integration tests passed in debug and release
  polling profiles (two existing ignored unit tests). The initial
  concurrent debug run had a H3 handshake time out of the 250ms duration
  window, with zero received bytes. All three isolated reruns and the full
  two-thread debug retry passed; final release suite also passed.
- Strict default-feature all-target Clippy, default all-target check,
  formatting and diff checks passed. All 10 independent Python
  latency-summary fixture tests passed, including intentional mutants.
- New regressions check extreme u64 values, shared low bits, outliers,
  exact coarse-bucket refinement, fallback after permutation, descending
  chunk boundaries, and all 12 output bits and repeated summaries.

Build the existing fixture in the baseline/candidate checkout with identical
flags; the source directory layout must include the production `stats.rs`
and `stats/latencies.rs`:

```sh
rustc --edition=2024 -O -C lto=fat -C codegen-units=1 \
  benchmarks/latency-summary.rs -o /tmp/summary
cargo build --locked --release --no-default-features --features mimalloc \
  --bin shb --example h3-header-peer
rustc --edition=2024 -O benchmarks/h1-header-server.rs -o /tmp/h1-peer
rustc --edition=2024 -O benchmarks/h2-unchanged-settings-server.rs -o /tmp/h2-peer

# Preserve each separately built binary before building the other.
python benchmarks/capture-latency-corpus.py /tmp/shb-base /tmp/h1-peer /tmp/h2-peer \
  /tmp/latency-corpus --requests 1048576 --runs 1 \
  --cases h1-16 h1-64 h2-8 h2-128
python benchmarks/compare-latency-corpus.py /tmp/summary-base /tmp/summary-candidate \
  /tmp/latency-corpus/*.bin --pairs 6 --seed 991 --reverse
python benchmarks/compare-latency-summary.py /tmp/summary-base /tmp/summary-candidate \
  /tmp/synthetic.jsonl --cpu 6 --pairs 6 --seed 521 --candidate-first \
  --sizes 1000000 3000000 --patterns reverse wide-reverse sorted random wide \
  boundaries duplicates wide-duplicates skewed

python benchmarks/compare-quic-padding-controls.py /tmp/shb-base /tmp/shb-candidate \
  /tmp/h1-peer /tmp/h2-peer --pairs 4 --seed 124
python benchmarks/compare-quic-reassembly-traffic.py /tmp/shb-base /tmp/shb-candidate \
  /tmp/h3-peer --pairs 4 --seed 124
```

The capture requires PyArrow. Re-capturing produces new timings and corpus
hashes; the replay uses identical bytes in each pair. Compact per-pair evidence
with source/fixture hashes, capture hashes, exact output bits and native
accounting is in `dense-histogram-evidence.jsonl`. Raw trace Parquet files and
nanosecond corpora are deliberately not committed.
