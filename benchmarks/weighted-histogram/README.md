# Exact weighted histogram refinement

Baseline `f31c178e0386c27a291027bd930ab17cdd929ee0`.
A benchmark's compressed latency reports can store millions of expanded
observations as far fewer (nanoseconds, weight) groups. The existing
algorithm materializes these groups and chooses a full sort or exact
weighted selection. For large, high-cardinality, strongly right-skewed
weighted reports, reuse the existing sorted 64-key selection probe to
choose a coarse histogram. Accumulate *expanded weights*, not group
counts. Reuse the existing `broad_plan`, which identifies the buckets
containing the exact expanded ranks (min, max, and all nine percentiles).
Partition only their groups into a prefix and refine with the existing
exact weighted selector. If the selected expanded weight exceeds half of
the population, fall back without moving any group. Counters are only
used when expanded population is below the 31-bit marker boundary. The
sum, percentile rank formula, sample multiset and sample storage stay
unchanged; no effect on request collection, clocks, pacing or output
schema. No new heap allocation beyond the existing weighted-group buffer.

## Actual corpus and algorithm exposure

A diagnostic-only baseline patch (`capture-observer.patch`) dumps each
actual production stored group as a 16-byte little-endian pair (u64 duration
in ns, u64 weight) after the measured interval. At report entry it logs
stored/expanded counts and the original selection decision. The client
running this patch is **not** a timing binary. Two independent actual
captures each:

| Protocol/cohort | Requests per capture | Stored groups (primary / independent) |
|---|---:|---:|
| H2, 1×16 | 4,194,304 | 262,144 / 262,144 |
| H2, 1×32 | 4,194,304 | 131,072 / 131,072 |
| H2, 1×128 | 4,194,304 | 32,769 / 32,769 |
| H3, 1×64 | 2,097,152 | 32,801 / 32,808 |
| H3, 8×8 | 2,097,152 | 262,229 / 262,228 |

All ten were on the weighted selection path. Independent peer request,
response (and H3 wire body) counts, successful status, sample count and
budget verified. The captured groups' independent sorted weighted oracle
matches every one of the twelve original report float bits (min, mean,
max and nine percentiles). Raw capture SHA-256, sizes and bits in
`corpus-check.jsonl` and complete report/peer ledgers in `capture-*.jsonl`.
The new selection probe has 63–64 distinct keys and right/left spread
ratio 5.7–50.6 in these captures. Independently recomputing the exact coarse
plan in `verify-plan.py`, only 2.4–13.0% of the stored groups need refinement,
with all rank buckets accounted for; see `corpus-plan.jsonl`.

Capture recipe (use a separate disposable baseline checkout):

```sh
# Build diagnostic copy at the exact baseline with capture-observer.patch applied.
git apply --unidiff-zero /path/to/weighted-histogram/capture-observer.patch
cargo build --locked --release --no-default-features --features mimalloc --bin shb
cp target/release/shb /tmp/weighted-capture-client
git restore -- src/stats/latencies.rs
# Freeze independent H1/H2/H3 peers built as in weighted-group-build.md.
export SHB_CAPTURE_BINARY=/tmp/weighted-capture-client
# Run from the updated benchmark directory; wrapper must be executable.
chmod +x capture-client.sh
mkdir -p /tmp/weighted-capture/corpus
for p in 16 32 128; do
  mkdir -p /tmp/weighted-capture/corpus/h2-$p
  SHB_GROUP_DIR=/tmp/weighted-capture/corpus/h2-$p python capture-h2.py ./capture-client.sh ./capture-client.sh /tmp/h1-peer /tmp/h2-peer --pairs 1 --scale 8 --parallel "$p" --cases h2 >/tmp/weighted-capture/capture-h2-$p.jsonl
done
for case in plain1 plain8; do
  mkdir -p /tmp/weighted-capture/corpus/h3-$case
  SHB_GROUP_DIR=/tmp/weighted-capture/corpus/h3-$case python capture-h3.py ./capture-client.sh ./capture-client.sh /tmp/h3-peer --pairs 1 --scale 8 --cases "$case" >/tmp/weighted-capture/capture-h3-$case.jsonl
done
python verify-corpus.py /tmp/weighted-capture
python verify-plan.py /tmp/weighted-capture/corpus
```

Diagnostic binary SHA-256 `238ff961c6558384a06772a1fb631dbfab4b3a4ccb252bffbc1f1d3a5f42dca5`.
Raw groups are generated local workload data (not committed as large files);
recapture for independent reproducibility, not exact timings.

## Fixture and screening

Linux x86-64 Dot VM, Rust 1.101.0, mimalloc, fat LTO, one codegen
unit. The fixture uses actual production Stats/LatencySamples sources and
locked mimalloc. Reconstructs the actual captured groups exactly with
the same weights (or synthetic patterns); independent sorted oracle
checks all 12 summary bits, and the input sample order and group
allocation count/size remain exact. Each measurement batches repeated
calls over the same stored input to reduce short timing noise, checking
summary bits during each call. Generation and original-sample comparison
outside the timed interval. One allocation of 16 bytes per stored group
per call throughout. Each process has three warmup observations before
measured observations. Process starts are balanced and randomized.

Seven shapes screened: broad and narrow weighted histograms, combined
trial, sorting vs selecting the selected prefix, reusing the sorted
weighted selection probe, stricter skew gate and a duplicate out-of-line
probe. Short single-report screens were too noisy for acceptance; repeated
2M stored groups per observation confirmed the stricter skew V6 using the
existing sorted probe. All five primary actual corpora improved
36–68% in this screening; narrow-only or mixed trials were not retained.
`screen-summary.jsonl` includes every variant's paired medians and
individual deltas (screen only, not final claim).


## V6 pilot actual-corpus CPU results (not the retained binary)

Six paired processes per corpus, three measured observations after three
warmups; 4M stored groups (rounded down to an integer number of complete
reports) per measured observation. CPU6 seed124 primary, CPU5 seed521
reversed on independently captured corpora. Four matched identical-base
A/A pairs on the independent corpora. All outputs in all observations
matched the original native report bits, including mean; every summary
allocated exactly the original group buffer and retained the input order.

| Protocol/cohort | Primary CPU | Independent CPU | A/A |
|---|---:|---:|---:|
| H2 1×16 | -33.75% | -44.49% | +2.98% |
| H2 1×32 | -38.02% | -38.48% | -0.59% |
| H2 1×128 | -46.35% | -43.24% | -3.42% |
| H3 1×64 | -56.00% | -57.49% | -17.83% |
| H3 8×8 | -64.81% | -58.14% | +3.36% |

The CPU decrease reproduces across two sets for every protocol/cohort.
The 1×64 A/A is especially noisy, but the candidate decreases are larger
and consistent. This is **post-run summary CPU only**, not load-generation
throughput, measurement interval or file size. Raw pair observations:
`v6-actual-{primary,confirm,aa}.jsonl`.

Reproduce:
```sh
cargo build --locked --release --no-default-features --features mimalloc --bin shb --example h3-header-peer
git show f31c178e0386c27a291027bd930ab17cdd929ee0:src/stats/latencies.rs >/tmp/latencies-base.rs
bash benchmarks/weighted-histogram/build.sh "$PWD" /tmp/latencies-base.rs /tmp/weighted-base
bash benchmarks/weighted-histogram/build.sh "$PWD" src/stats/latencies.rs /tmp/weighted-candidate
# Choose the first / second .groups files in PID order within each corpus directory.
first=(); second=()
for dir in /tmp/weighted-capture/corpus/*; do
  first+=("$(find "$dir" -name '*.groups' | sort -V | head -1)")
  second+=("$(find "$dir" -name '*.groups' | sort -V | tail -1)")
done
python benchmarks/weighted-histogram/compare.py /tmp/weighted-base /tmp/weighted-candidate --pairs 6 --reps 3 --batch-groups 4000000 --seed 124 --cpu 6 --corpora "${first[@]}"
python benchmarks/weighted-histogram/compare.py /tmp/weighted-base /tmp/weighted-candidate --pairs 6 --reps 3 --batch-groups 4000000 --seed 521 --reverse --cpu 5 --corpora "${second[@]}"
python benchmarks/weighted-histogram/compare.py /tmp/weighted-base /tmp/weighted-base --pairs 4 --reps 3 --batch-groups 4000000 --seed 521 --reverse --cpu 5 --corpora "${second[@]}"
```

V6 fixture executable SHA-256:
baseline `e169b606d2f9f1a7915f7293f5d68c8e9d30b6469c1662864811e0259963c84f`,
candidate `b5c98f1872c1cb98aa86faa71e2b0b475e51c2c5ed8660fa0e886f63ce42fdd5`.

## V6 pilot synthetic stress controls

Six pairs, 262,144 stored groups primary and 524,288 groups independent, same batch and seeds as above. A/A at the latter size.

| Dataset | Primary CPU | Independent CPU | A/A |
|---|---:|---:|---:|
| longtail-cohort | -25.13% | -37.14% | +3.04% |
| narrow-periodic | -2.55% | +1.85% | +0.84% |
| narrow-outlier-cohort | -0.05% | +5.20% | — |
| random-periodic | -3.02% | -6.77% | -1.22% |
| duplicates-periodic | +7.12% | -1.82% | — |
| sorted-sparse | -4.02% | -0.18% | -1.00% |
| reverse-cohort | +11.57% | -2.37% | — |
| equal-sparse | -19.41% | +5.34% | — |
| wide-all | -3.31% | -1.78% | -2.46% |
| skewed-periodic | -0.25% | +2.51% | — |
| runs-periodic | +1.90% | -5.45% | — |
| random-boundary | +11.04% | +4.66% | — |

Long-tail cohort improves at both sizes. Uniform/high-cardinality,
ordered, low-cardinality and narrow inputs do not warrant histograms
under the conservative probe; other measured changes are not claimed as gains.
Raw pair data v6-synthetic-{primary,confirm,aa}.jsonl.


## V6 native protocol guards (rejected placement)

Frozen baseline/candidate release polling binaries, identical build flags
and peers built as in weighted-group-build.md. Verify independent peer
request/wire accounting, status, sample count, budget and successful
normal closes. Total client CPU includes post-run reporting. Runtime
metrics are paired RPS / CPU medians, percent; not offered as gains.

| Case | Primary CPU6 | Independent CPU5 |
|---|---:|---:|
| H1 c64 | +8.14/-4.77 | -3.71/+3.35 |
| H2 p128 | +2.92/-2.45 | -0.96/+0.13 |
| H3 1×64 | +0.72/+4.56 | -4.58/+1.34 |
| H3 8×8 | +3.89/+0.09 | +6.69/-6.18 |
| H3 4KiB | -3.46/+1.86 | +6.92/-5.88 |

V6 native executable SHA-256:
- baseline `9e255ba75ff268f470e2314202ea5b2e412c7d5175aa2b2ca73eaea09d1b1393`
- candidate `6f45bef86b16ed2641f24ae9d81472cccc93039e554562963ea559ba22faca2b`
- H1 peer `d5876a50b07eb679897f368a6acdef0017dde7530d34cf0e9ced6b72c609ab7b`
- H2 peer `6bab6db5c2cfda57413ed3b27fdb45296c46434d07e8c5a68ece9be0047cb100`
- H3 peer `f35a24280c2b9bd7c9b1732dbf373356db2296dc9eb762f3daf066733135073e`


The initial synthetic random-boundary adverse result (11.04%, then 4.66%)
was checked at 1,048,576 groups (8M batch, CPU7 seed936, eight pairs):
+1.00% vs -2.03% identical-base A/A. Reverse-cohort +3.87% vs -2.69% A/A;
duplicates-periodic -4.18% vs +10.65% A/A. The initial reverse/duplicate
adverse medians similarly do not reproduce in magnitude. All exact report
bits and allocation counts retained. See v6-synthetic-long{-aa}.jsonl.

Synthetic reproduction (use the actual-corpus fixture binaries):
```sh
patterns="longtail-cohort narrow-periodic narrow-outlier-cohort random-periodic duplicates-periodic sorted-sparse reverse-cohort equal-sparse wide-all skewed-periodic runs-periodic random-boundary"
python benchmarks/weighted-histogram/compare.py /tmp/weighted-base /tmp/weighted-candidate --pairs 6 --reps 3 --batch-groups 4000000 --seed 124 --cpu 6 --groups 262144 --patterns $patterns
python benchmarks/weighted-histogram/compare.py /tmp/weighted-base /tmp/weighted-candidate --pairs 6 --reps 3 --batch-groups 4000000 --seed 521 --reverse --cpu 5 --groups 524288 --patterns $patterns
python benchmarks/weighted-histogram/compare.py /tmp/weighted-base /tmp/weighted-base --pairs 4 --reps 3 --batch-groups 4000000 --seed 521 --reverse --cpu 5 --groups 524288 --patterns longtail-cohort narrow-periodic random-periodic wide-all sorted-sparse
python benchmarks/weighted-histogram/compare.py /tmp/weighted-base /tmp/weighted-candidate --pairs 8 --reps 3 --batch-groups 8000000 --seed 936 --cpu 7 --groups 1048576 --patterns random-boundary reverse-cohort duplicates-periodic
# Rerun the last command BASE BASE for the longer A/A.
```

The V6 plain1 total CPU medians remained positive in independent longer
series: CPU7 scale4 six pairs -3.42% RPS/+3.72% CPU (A/A -3.76/+1.08);
CPU8 scale3 six pairs +1.58/+5.89 (A/A -3.04/+2.79). Packet counts
were essentially identical (median changes <0.2%, zero loss). These
modest but repeated adverse CPU medians are not accepted just because the
source only changes reporting. All 98 selected normalized request-path
machine code functions had identical sizes and instruction sequences
(`disassembly-v6.txt`), but linked code placement can affect runtime.
V6 was not published. Raw logs named v6-native-* retained, including the
partially completed A/A run (only completed medians used).

## Retained candidate V8

The same exact algorithm, with the new histogram helper marked cold
because it runs only once after the timed benchmark. This is intended to
reduce hot-code placement disturbance from the new reporting function,
without altering its behavior. Native independent plain1 CPU8 scale3 6 pairs
seed1731: -2.95% RPS/+1.45% CPU versus matched V6-era identical-baseline
A/A -3.04%/+2.79%. CPU7 scale3 6 pairs seed936: +3.85% RPS/-6.23% CPU.
The V6 sustained adverse CPU medians no longer reproduce. No claim of
a throughput increase. V8 measurements below use the exact retained
binary, not the V6 pilot.

### Retained V8 actual CPU

Same six paired processes, 4M stored groups per observation, two capture
sets and independent CPU/seed as above. The matched identical-baseline
A/A remains applicable because the exact baseline and experiment are
unchanged. All sixty measured pairs' twelve output bits (every observation)
match the original native report bits and both binaries retain sample order
and the original one group-buffer allocation per report.

| Protocol/cohort | Primary CPU | Independent CPU | A/A |
|---|---:|---:|---:|
| H2 1×16 | -30.03% | -40.20% | +2.98% |
| H2 1×32 | -33.91% | -40.38% | -0.59% |
| H2 1×128 | -43.07% | -45.34% | -3.42% |
| H3 1×64 | -56.95% | -57.07% | -17.83% |
| H3 8×8 | -63.75% | -56.22% | +3.36% |

Retained V8 fixture SHA-256
`c9f2c5480a71c5c7990dd23466264a267fc6bf093d110a5725c11c1747e7edc0`
and frozen native SHA-256
`11a53c2891f84b47ab8ceeb6e78aa847c77e45c001f01f878d07c5251ea12fa2`.
See v8-actual-{primary,confirm}.jsonl. The claimed improvement is final
weighted summary CPU on the actual workload corpora, 30–64%, not RPS.

### Retained V8 synthetic CPU

Same 262,144 / 524,288-group controls, batched observations, seeds and CPUs as V6.

| Dataset | Primary CPU | Independent CPU |
|---|---:|---:|
| longtail-cohort | -39.87% | -36.09% |
| narrow-periodic | +1.51% | +3.30% |
| narrow-outlier-cohort | -3.84% | +1.63% |
| random-periodic | +3.86% | -0.46% |
| duplicates-periodic | +5.61% | -1.59% |
| sorted-sparse | -2.43% | -5.83% |
| reverse-cohort | -1.41% | +1.96% |
| equal-sparse | +1.60% | -10.39% |
| wide-all | -1.15% | +1.39% |
| skewed-periodic | +4.01% | -5.27% |
| runs-periodic | +0.99% | +0.94% |
| random-boundary | +0.76% | -1.10% |

The longtail cohort improves 36–40%; the earlier V6 random-boundary
and reverse control increases do not recur. Low-cardinality, narrow,
wide and other controls show small/direction-changing differences in this
noisy host. No claim of universal improvement. See v8-synthetic-{primary,confirm}.jsonl.


### Retained V8 native protocol controls

Four randomized pairs per case plus warmup, CPU6 primary / CPU5
independent (start order reversed), same frozen clients as above.
Exact client and peer ledger checks passed for each observed run.

| Case | Primary RPS/CPU | Independent RPS/CPU |
|---|---:|---:|
| H1 c64 | -0.62/-0.75% | +3.66/-1.48% |
| H2 p128 | -0.09/-2.94% | +2.62/-2.78% |
| H3 1×64 (independent CPU7/CPU8, six pairs) | +3.85/-6.23% | -2.95/+1.45% |
| H3 8×8 | -5.16/+8.91% | -2.17/-0.20% |
| H3 4KiB | -2.06/+5.31% | +3.25/-2.64% |

H1/H2 aggregate and H3 4KiB initial adverse signals did not reproduce
in the independent series. The H3 8×8 initial CPU adverse median also did
not recur; longer independent RPS control documented below.

```sh
python benchmarks/compare-quic-padding-controls.py BASE CAND H1PEER H2PEER --pairs 4 --scale 1 --seed 124 --cases h1 h2
python benchmarks/compare-quic-padding-controls.py BASE CAND H1PEER H2PEER --pairs 4 --scale 2 --seed 521 --reverse --client-cpu 5 --cases h1 h2
python benchmarks/compare-quic-reassembly-traffic.py BASE CAND H3PEER --pairs 6 --scale 3 --seed 1731 --client-cpu 8 --cases plain1
python benchmarks/compare-quic-reassembly-traffic.py BASE CAND H3PEER --pairs 6 --scale 3 --seed 936 --client-cpu 7 --cases plain1
python benchmarks/compare-quic-reassembly-traffic.py BASE CAND H3PEER --pairs 4 --scale 2 --seed 124 --cases plain8 body4k
python benchmarks/compare-quic-reassembly-traffic.py BASE CAND H3PEER --pairs 4 --scale 3 --seed 521 --reverse --client-cpu 5 --cases plain8 body4k
```

V6 pilot report observations use the lossless `compact-pilot.py` format:
identical output bits, counts, allocation fields are kept once per process
alongside every CPU/wall observation. V8 retained report observations keep
the original format.
H3 plain8 longer independent CPU7 seed1731 six pairs scale2:
RPS -1.44%, CPU +0.95%; identical baseline A/A -3.46%/+2.11%.
The initial adverse CPU does not reproduce and the small RPS decreases
are within the observed control. Reproduce the two runs:
```sh
python benchmarks/compare-quic-reassembly-traffic.py BASE CAND H3PEER --pairs 6 --scale 2 --seed 1731 --client-cpu 7 --cases plain8
python benchmarks/compare-quic-reassembly-traffic.py BASE BASE H3PEER --pairs 6 --scale 2 --seed 1731 --client-cpu 7 --cases plain8
```
Across the V8 guards there is no established sustained meaningful native
regression. No RPS gain or universal equivalence is claimed. The normalized
assembly of all 98 selected H1/H2/H3 request-path functions has identical
instruction sequences and symbol sizes (`disassembly-v8.txt`), preserving
branch offsets and external target names while normalizing relocations.
Link addresses and thus layout can still influence timing. The VM blocks
io_uring_setup; CI must validate Linux io_uring correctness and no io_uring
performance claim follows.


## Final validation

All 814 unit and 121 integration tests passed in both debug and release
polling configurations (two pre-existing ignored tests), using one test
thread to limit shared-VM contention. Initial two-thread debug integration
run had one timing-sensitive H3 rate-queue response-timeout test complete
31/32 requests. The changed reporting path only applies after the measured
interval to at least 32,768 stored groups. That test passed three isolated
retries, and both full serial suites passed. A release test run interrupted
by VM detachment was rerun in full. New tests cover exact large weighted
ranks near reserved marker boundary, extreme values, weighted selected-bin
refinement and no-mutation fallback, and multiworker skewed weighted
report bits and retained sample storage. Formatting, default feature
all-target check, strict all-target Clippy, and diff check passed.

```sh
cargo test --locked --no-default-features --features mimalloc -- --test-threads=1
cargo test --locked --release --no-default-features --features mimalloc -- --test-threads=1
cargo fmt --all -- --check
cargo check --locked --all-targets
cargo clippy --locked --all-targets -- -D warnings
git diff --check
```
