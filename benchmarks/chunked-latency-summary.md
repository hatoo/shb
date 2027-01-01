# Exact latency summaries over existing dense chunks

Baseline: `37fd27684c561c80edeecfae9b51e6dfdd5e2f57` (#257).

Latency recording allocates 64KiB chunks to avoid moving live samples during
the benchmark. Previously a dense multi-chunk report always allocated
another buffer of `8 * n` bytes, copied the samples into it and then used the
contiguous selector. The new reporting-only path retains the chunks when a
bounded histogram or a verified ordered traversal suffices:

- An ordered probe is only a hint. Check chunk endpoints and the entire
  within-chunk order, then locate the exact rank indices and sum the samples.
- For a narrow, possibly quantized range, check the residue and bin for
  every sample. Sum occupied exact bins as value times count; retain only
  outliers. A larger staggered probe avoids a redundant scan when the
  narrow-window prediction looks poor.
- For high-cardinality right-skewed distributions, count coarse buckets and
  sum the exact values directly in the chunks. Allocate only the buckets
  that contain requested ranks, including min/max; refine using the same
  exact selector. If the selected mass exceeds half the input, materialize
  and use the existing selector without repeating the rejected histogram.
- A narrow prediction that fails its actual outlier limit likewise falls
  back to exact selection; a probe never decides correctness. No original
  sample is discarded. The successful direct path preserves chunk
  allocation ownership and the original sample sequence. Small, unsuitable,
  weighted/repeated and single-contiguous-buffer inputs retain their
  previous paths, isolated in the original fallback function.

The contiguous and chunked histograms share the window, bucket marker and
rank plan, exact refinement, and bin/outlier merge. The mean uses a u128
sum and the same conversion; the percentile formula is unchanged. No
change to collection, clocks, request accounting or the benchmark interval.

## Actual trace replays

Eight independent **1,048,576-request** native loopback traces, captured
with the original production binary and the existing
`capture-latency-corpus.py`. Each capture checks independent peer ledger,
exact request counts and IDs, status, budget, latency sample counts and
received bytes; the report min/max and every percentile are checked against
the trace, and the reported mean agrees within 2ns. Both implementations
replay the identical corpus in every pair; there is no synthetic
quantization or duplication. The fixture uses the production
`LatencySamples` recording and merge API to construct the chunks.

x86-64 Dot VM, Rust 1.101, mimalloc, fat LTO and one codegen unit. Client
fixture pinned to CPU 6, six balanced randomized process pairs in each
series, three warmups and three measured calls per process. First capture
replayed as three uneven worker buffers; independent captures as one
worker, reversed pair starts. The timing interval includes report
computation and temporary buffer allocation/deallocation, excludes
construction, the full-sort oracle and validation. Every timed and
warmup result matches all 12 float bit patterns and its entire sample
multiset.

**Peak additional live requested bytes** are measured by the counting
allocator relative to summary entry, including frees of preexisting
chunks. This is the requested allocation peak, not peak RSS or actual
allocator residency; a realloc counts its net requested-size change.
The baseline always asks for 8 MiB of additional live heap in these cases.

| Corpus | First CPU delta | Independent CPU delta | First / independent extra temporary heap |
|---|---:|---:|---:|
| H1 16 connections | -12.38% | -0.44% | 0.91 / 0.93 MiB |
| H1 64 connections | -24.34% | -6.11% | 1.76 / 1.71 MiB |
| H2 8 streams | -28.14% | -19.58% | 0.63 / 0.97 MiB |
| H2 128 streams | -25.93% | -22.76% | 0.69 / 1.03 MiB |

22 of 24 H2 pairs were faster. H1 CPU is less conclusive, especially the
independent 16-connection case. Matched same-binary A/A for the independent
corpora measured -0.40%, -1.27%, -6.95%, and +4.76%, respectively.
The peak additional live requested heap is **78–92% lower** on all eight
corpora, because only the exact marked buckets need to be refined.
No total-process memory claim is made.

## Generated controls

Three million samples in 16 uneven worker buffers, six pairs seed 991,
matching A/A. Baseline requested peak is 24,000,000 bytes in each case.

| Pattern | CPU delta | A/A | Candidate peak extra requested bytes |
|---|---:|---:|---:|
| Random | +7.81% | +0.08% | 24,000,000 |
| Wide random | -9.20% | -4.06% | 24,000,000 |
| Integer boundaries | -4.49% | +2.66% | 24,000,000 |
| Ordered runs | +4.07% | +3.42% | 24,000,000 |
| Duplicates | -57.02% | -0.07% | 0 |
| Wide duplicates | -60.79% | +1.12% | 0 |
| Skew with rare outliers | -60.91% | -7.76% | 32,768 |
| Ordered ascending | -65.12% | +6.45% | 0 |
| Ordered descending | -57.59% | +7.46% | 0 |
| Overfull coarse bucket | +2.14% | +1.56% | 24,000,000 |
| Narrow with too many outliers | -6.29% | -13.04% | 24,000,000 |
| Both narrow probes deliberately misleading | +7.08% | -12.06% | 24,000,000 |

Fallback inputs deliberately put values at the algorithm-selection probe
indices to test misleading predictions. They are not claimed to improve.
The intentionally misleading narrow probe and uniform random fallback show small adverse signals. Additional controls distinguish those from the successful paths. Probe outcomes are only
performance hints; every fixture result is checked bit-for-bit against a
full sort of the original sample multiset.

## Reproduce

Freeze the native binaries and independent peers from the same locked
build settings (baseline and candidate use the same invocation):

```sh
cargo build --locked --release --no-default-features --features mimalloc \
  --bin shb --example h3-header-peer
rustc --edition=2024 -O benchmarks/h1-header-server.rs -o /tmp/h1-peer
rustc --edition=2024 -O benchmarks/h2-unchanged-settings-server.rs -o /tmp/h2-peer
python benchmarks/capture-latency-corpus.py BASE /tmp/h1-peer /tmp/h2-peer \
  /tmp/corpus --requests 1048576 --runs 2 --cases h1-16 h1-64 h2-8 h2-128

base=37fd27684c561c80edeecfae9b51e6dfdd5e2f57
python benchmarks/compare-chunked-summary.py "$base" \
  --pairs 6 --seed 124 --workers 3 --corpora /tmp/corpus/*-0.bin
python benchmarks/compare-chunked-summary.py "$base" \
  --pairs 6 --seed 521 --workers 1 --reverse --corpora /tmp/corpus/*-1.bin
python benchmarks/compare-chunked-summary.py "$base" --candidate "$base" \
  --pairs 6 --seed 521 --workers 1 --reverse --corpora /tmp/corpus/*-1.bin
python benchmarks/compare-chunked-summary.py "$base" \
  --pairs 6 --size 3000000 --seed 991 --workers 16 \
  --patterns random wide boundaries runs duplicates wide-duplicates skewed sorted reverse overfull narrow-outliers misleading-narrow
python benchmarks/compare-chunked-summary.py "$base" --candidate "$base" \
  --pairs 6 --size 3000000 --seed 991 --workers 16 \
  --patterns random wide boundaries runs duplicates wide-duplicates skewed sorted reverse overfull narrow-outliers misleading-narrow
```

Replace BASE with the frozen executable; new fixture builds both production
source revisions using its pinned Cargo lock and identical flags.
Re-capturing creates distinct latency distributions; the JSONL records
exact corpus SHA256 and benchmark binary hashes. Baseline native SHA256
`c2f7dcd764fb88585501bc0711775a08b1aa1757d2611b8c41d9b745645c70b8`;
candidate `19b8d1acc4b84c5d91bd37dc1760f96aa042c47f65940da3723da74c5e97eb82`.

### Candidate selection and weighted controls

Nineteen implementation layouts were screened, including early histogram
rejection, ordered detection, exact-bin sum and fallback variants. The
weighted summary branch was mathematically unchanged, but an earlier
layout showed a repeated adverse timing signal on the existing weighted
fixture. The final candidate isolates the original summary fallback
function from the new chunked dispatch. Weighted fixture (system allocator,
actual production code, 524,288 groups, six randomized process pairs,
three warmups and three observations per process) with its own A/A guard:

| Pattern | Final seed 771 | Final seed 521 | A/A seed 771 |
|---|---:|---:|---:|
| Random periodic | -4.12% | +5.04% | -0.08% |
| Random sparse | +4.68% | -8.49% | +7.29% |
| Duplicates periodic | -19.24% | +0.08% | -3.57% |
| Equal periodic | -10.65% | -10.38% | +0.54% |
| Skewed periodic | +0.98% | -8.51% | +9.14% |

No weighted throughput gain is claimed; all group counts, sample
sequences, allocation counts and summary bits match. The earlier
candidate's broad weighted regression was not reproduced.

Use the existing `weighted-group-build.rs` fixture, compiled once per
source revision, with identical release flags:

```sh
rustc --edition=2024 -O -C lto=fat -C codegen-units=1 \
  benchmarks/weighted-group-build.rs -o /tmp/weighted
python benchmarks/compare-weighted-group.py WEIGHTED_BASE WEIGHTED_CAND \
  --pairs 6 --size 524288 --repeats 3 --seed 771 --reverse \
  --patterns random-periodic random-sparse duplicates-periodic equal-periodic skewed-periodic
python benchmarks/compare-weighted-group.py WEIGHTED_BASE WEIGHTED_CAND \
  --pairs 6 --size 524288 --repeats 3 --seed 521 --reverse \
  --patterns random-periodic random-sparse duplicates-periodic equal-periodic skewed-periodic
python benchmarks/compare-weighted-group.py WEIGHTED_BASE WEIGHTED_BASE \
  --pairs 6 --size 524288 --repeats 3 --seed 771 --reverse \
  --patterns random-periodic random-sparse duplicates-periodic equal-periodic skewed-periodic
```

### Longer fallback controls

Five million samples, 16 workers, eight pairs, reversed seed 2719, with
matched A/A. No repeated adverse CPU signal was established in the longer
series; the different wide random probe selected a successful coarse
histogram and required only 98,104 bytes of additional live requested heap.
The other rows fell back with the same 40,000,000-byte peak as baseline.

| Pattern | CPU delta | A/A |
|---|---:|---:|
| Narrow with too many outliers | -6.22% | -8.36% |
| Both narrow probes deliberately misleading | -4.69% | +0.98% |
| Overfull coarse bucket | -13.79% | -3.38% |
| Random | -2.61% | +1.82% |
| Ordered runs | -5.25% | +4.17% |
| Wide random | -40.98% | -0.14% |

```sh
python benchmarks/compare-chunked-summary.py "$base" \
  --pairs 8 --size 5000000 --seed 2719 --reverse --workers 16 \
  --patterns narrow-outliers misleading-narrow overfull random runs wide
python benchmarks/compare-chunked-summary.py "$base" --candidate "$base" \
  --pairs 8 --size 5000000 --seed 2719 --reverse --workers 16 \
  --patterns narrow-outliers misleading-narrow overfull random runs wide
```

### Original contiguous selector controls

The shared rank-plan/window refactoring also affects the standalone
contiguous summary. The existing direct production fixture verified every
bit, multiset, and zero allocations. An initially adverse wide-duplicates
signal did not reproduce at the larger input size. Long controls are
reported with A/A noise for context.

| Pattern | 1M paired CPU | 3M paired CPU | 3M A/A |
|---|---:|---:|---:|
| Wide duplicates | +10.64% | +0.57% | -3.53% |
| Random | +2.13% | -1.33% | +3.44% |
| Duplicates | +4.53% | +7.08% | +1.64% |
| Runs | +1.26% | -11.64% | +3.23% |
| Sorted | +6.98% | +6.03% | +6.28% |

These are guards, not a claim of contiguous summary acceleration. Earlier
variants' significant weighted regressions were discarded. The final
dispatch only calls the original fallback with a separate non-inlined entry
point, leaving the standalone contiguous sources the same.

### Native protocol guards

Baseline and candidate frozen release binaries share Rust 1.101, mimalloc,
fat LTO, one codegen unit and the polling backend. Client metrics below are
paired medians (RPS / total client CPU, percent). All runs verify exact
independent peer request/response counts, status, samples, budget, received
bytes or body ledger. A/A runs use an identical binary. The benchmark
reports latency summary after the clock has stopped. **No RPS improvement,
total CPU/request improvement, or io_uring performance claim is made.**

| Case | Candidate | Matched A/A |
|---|---:|---:|
| H1 c64 CPU6, scale2 | -6.61/+0.25 | +5.44/-4.31 |
| H1 c64 CPU6, scale3 | -12.78/+9.89 | +1.54/+2.00 |
| H1 c16 CPU5, scale2 | +5.29/-5.04 | +0.94/-0.76 |
| H1 c64 CPU5, scale2 | +4.54/-4.31 | +6.61/-6.04 |
| H2 p128 CPU6, scale3 | +10.45/-8.97 | -14.60/+12.78 |
| H3 c1/p64 CPU6, scale3 | -7.37/+0.77 | +3.23/-3.66 |
| H3 c1/p64 CPU6, scale4 | -4.10/+2.50 | +6.96/-6.64 |
| H3 c1/p64 CPU5, scale3 | +7.27/-8.58 | +3.15/-4.56 |
| H3 c8/p8 CPU6, scale3 | +13.22/-7.21 | +4.57/-8.37 |
| H3 4KiB CPU6, scale3 | +1.55/-1.45 | +5.57/-2.39 |

The initial H1 c64 and H3 c1 RPS adverse signals warranted confirmation.
Keeping the same frozen binaries and changing to independent client CPU5,
with additional peer CPU headroom for H1, did not reproduce them. The
normalized native disassembly (objdump -dC, excluding addresses and
PC-relative relocations) of the H1 polling worker, parser, Stats success
recording and polling wait was identical across revisions. Likewise the
H3 driver, worker, receive completion, QUIC transmission and ACK handler.
Code placement differs, which can still affect timing, but the changed
reporting path does not alter the instruction sequences of these
request-path functions. There is no claim of universal equivalence,
and A/A itself varies substantially in this VM.

The VM rejects io_uring_setup with EPERM; default-feature compilation and
CI are the appropriate io_uring correctness checks.

```sh
# H1/H2 initial and independent native comparisons; also run each with BASE BASE.
python benchmarks/compare-quic-padding-controls.py BASE CAND /tmp/h1-peer /tmp/h2-peer \
  --pairs 4 --scale 2 --seed 521 --reverse --cases h1
python benchmarks/compare-quic-padding-controls.py BASE CAND /tmp/h1-peer /tmp/h2-peer \
  --pairs 6 --scale 3 --seed 991 --cases h1
python benchmarks/compare-quic-padding-controls.py BASE CAND /tmp/h1-peer /tmp/h2-peer \
  --pairs 8 --scale 3 --seed 571 --cases h2
for n in 16 64; do
  python benchmarks/compare-quic-padding-controls.py BASE CAND /tmp/h1-peer /tmp/h2-peer \
    --pairs 6 --scale 2 --seed 1731 --reverse --cases h1 \
    --connections "$n" --peer-cpus 0-4,6-8 --client-cpu 5
done

# Native Quinn peer built with exact release command above.
python benchmarks/compare-quic-reassembly-traffic.py BASE CAND H3PEER \
  --pairs 6 --scale 3 --seed 571 --cases plain1 plain8 body4k
python benchmarks/compare-quic-reassembly-traffic.py BASE CAND H3PEER \
  --pairs 6 --scale 4 --seed 991 --reverse --cases plain1
python benchmarks/compare-quic-reassembly-traffic.py BASE CAND H3PEER \
  --pairs 6 --scale 3 --seed 1731 --reverse --cases plain1 --client-cpu 5
```

Repeat the H3 commands using BASE BASE for the matched controls.

Peer SHA256: H1 `d5876a50b07eb679897f368a6acdef0017dde7530d34cf0e9ced6b72c609ab7b`,
H2 `6bab6db5c2cfda57413ed3b27fdb45296c46434d07e8c5a68ece9be0047cb100`,
and H3 `f35a24280c2b9bd7c9b1732dbf373356db2296dc9eb762f3daf066733135073e`.

Pair-level evidence ([summary](chunked-latency-summary-summary.jsonl),
[other summary paths](chunked-latency-summary-control.jsonl),
[native traffic](chunked-latency-summary-traffic.jsonl)) contains corpus
and binary hashes, CPU observations, exact summary bits, allocation counts,
peak requested bytes, peer ledgers and report accounting, including the A/A
and adverse first series. Unrelated report fields and duplicated fields
inside observations have been omitted.

### Validation

Three new focused tests cover uneven worker chunks and all twelve exact
float bits, retention of addresses and sample order on the successful
direct path, wide quantization/residue outliers, exact coarse refinement,
ascending/descending and equal data, misleading order at a worker
boundary, and exact fallback after both misleading histogram probes.
Each full final debug/release polling suite passes 811 unit and 121
integration tests; two pre-existing unit tests remain ignored.
Default-feature all-target check, strict all-target Clippy, formatting
and diff checks pass. Python benchmark script syntax checks pass.
Rebuilding the direct contiguous guard from the final source produced
the identical binary SHA256
`ea9f677f0fe50326e8a635ee3efe526734d9715cf593ec31f6b57eb50e610aa6`
as the measured contiguous candidate guard.
