# Specialize Parquet trace column projection

Baseline: `641f7d659c22c0d7bf2cc81a846d67ceedb7896d`.
This only changes post-measurement Parquet export. The worker's recording,
ordering, schema, encoding, nulls, compression, metadata and row group size
are unchanged. The baseline dispatched on the column index for every record,
allocated two temporary vectors per row group, and cloned one reference-counted
outcome string per row. A disposable timing probe over the actual baseline writer
at 524,301 rows attributed approximately 30–34% of export CPU to numeric
projection and 6–8% to outcome staging (not included in A/B measurements).

Use compile-time projection functions for required and optional columns.
Optional columns compact into a pre-sized buffer with dense definition levels;
the write index never exceeds the current source row. Reuse one scratch
buffer across row groups and workers, retaining outcome handles by physical
slot (replace when the enum changes). No unchecked indexing or unsafe code.
The scratch grows to at most the largest row group.

## Replaying actual requests

Frozen clients and independent local peers; Linux x86-64 VM, Rust 1.101.0,
mimalloc, release fat LTO, one codegen unit. Captured two independent
524,288-request runs for each H1 (16 connections), H2 (1 connection, 128
streams), and H3 (1 connection, 64 streams). Exact peer and client request
budgets, status, byte accounting, distinct request IDs and durations validated.
Capture is outside measured export. `capture-trace-records.py` converts the
full native one-worker Parquet trace into raw production Record fields (75
bytes per row, little endian), including all timing, connection, stream,
status, and outcome fields. The actual fixture reconstructs those records.
Each replay reads all 15 logical columns and compares them to the original
native trace (excluding capture-specific metadata); every repeated file and
both binaries' files must have identical SHA-256. No file-size change.

Six balanced randomized process pairs per corpus, one warm-up export and two
measured CPU observations per process, pinned CPU 6, seeds 124 / 521, with
starts reversed for the independent capture. Median paired relative CPU change:

| Actual corpus | Primary | Independent capture | Identical-baseline A/A |
|---|---:|---:|---:|
| H1 | -23.19% | -24.85% | +17.59% |
| H2 | -24.33% | -16.23% | +8.67% |
| H3 | -15.86% | -15.12% | +6.53% |

Five of six pairs favor the candidate in both H1 series, five and four
of six in H2, and six of six in both H3 series. A/A and individual pair
variation reveal substantial host noise; these are reproduced local medians,
not a universal speedup or a measured RPS gain. Raw data: actual-{primary,
confirm,aa}.jsonl, capture-{h12,h3,records}.jsonl.

Reproduce: build locked native clients in separate checkouts and frozen
H1/H2/H3 peers as in the adjacent trace-identifiers.md, then capture using
the baseline. Use the same updated benchmark fixture in both checkouts.

```sh
python benchmarks/capture-latency-corpus.py /tmp/shb-base /tmp/h1-peer /tmp/h2-peer /tmp/corpus --requests 524288 --runs 2 --cases h1-16 h2-128
python benchmarks/compare-quic-reassembly-traffic.py /tmp/shb-base /tmp/shb-base /tmp/h3-peer --scale 2 --cases plain1 --capture-dir /tmp/corpus --capture-runs 2
for f in /tmp/corpus/*.parquet; do python benchmarks/capture-trace-records.py "$f" "${f%.parquet}.records"; done
# In both checkouts, use the identical updated fixture and example wrapper:
mkdir -p examples/trace-identifiers
cat src/trace.rs benchmarks/trace-identifiers-fixture.inc.rs > examples/trace-identifiers/trace-identifiers-production.rs
sed 's@path = "trace-identifiers-production.rs"@path = "trace-identifiers/trace-identifiers-production.rs"@' benchmarks/trace-identifiers.rs > examples/trace-identifiers.rs
cargo build --locked --release --no-default-features --features mimalloc --example trace-identifiers
# Copy baseline and candidate example binaries as /tmp/trace-base and /tmp/trace-candidate.
python benchmarks/compare-trace-records.py /tmp/trace-base /tmp/trace-candidate --corpora /tmp/corpus/{h1-16,h2-128,h3-plain1}-0.records --pairs 6 --reps 3 --seed 124 --cpu 6
python benchmarks/compare-trace-records.py /tmp/trace-base /tmp/trace-candidate --corpora /tmp/corpus/{h1-16,h2-128,h3-plain1}-1.records --pairs 6 --reps 3 --seed 521 --reverse --cpu 6
python benchmarks/compare-trace-records.py /tmp/trace-base /tmp/trace-base --corpora /tmp/corpus/{h1-16,h2-128,h3-plain1}-1.records --pairs 6 --reps 3 --seed 521 --reverse --cpu 6
```

Measured fixture binaries were compiled directly with rustc --edition=2024 -O
-C lto=fat -C codegen-units=1 using the same locked Cargo release rlibs
(parquet, libc, mimalloc, anyhow, minstant), with CARGO_PKG_VERSION=0.11.0.
Fixture SHA-256 baseline
`d3a1001972a8264536b3588c6b804ceaa00271f88fc36a87ef1ec111a9899c45`,
candidate `c5df1d8f820cde80fc4c899b4bd5c07ee97e3d8fe28875bf2c4c49943e68dd1d`.

## Synthetic stress cases

Eight variants screened at 262,157 rows, four pairs, CPU 6, all exact
encoded file equality. V6 (selected) improved H1/unpaced/paced/mixed/
interleaved/wide/bursty medians by 15.55/35.37/18.52/15.06/4.80/10.24/28.11%.
Other variants had adverse wide or interleaved cases. See screen.jsonl.

Final 1,048,589 rows: six measured paired processes after warmup pair,
three observations excluding the first, CPU 6, seed 521, reversed starts.
Independent problematic-case confirmation CPU 5 seed 124, with matching A/A.

| Dataset | Final | A/A | Independent | Independent A/A |
|---|---:|---:|---:|---:|
| H1 | -24.25% | +2.08% | — | — |
| Unpaced | +19.64% | — | -21.36% | -10.06% |
| Paced | -4.32% | — | -22.98% | +2.48% |
| Mixed | -7.74% | +1.42% | — | — |
| Interleaved | -23.93% | -0.16% | — | — |
| Wide | -15.80% | -0.01% | — | — |
| Bursty | -8.53% | — | — | — |

Initial adverse unpaced median (three of six pairs slower; up to +89% on
one pair) does not reproduce on an alternate CPU/seed, or on either real
unpaced H2 capture. H1, interleaved and wide had all six pairs faster. The
synthetic fixture checks full tables, row groups, IDs, durations and nulls;
all pairs additionally have identical encoded SHA-256, including warmups.

```sh
python benchmarks/compare-trace-identifiers.py /tmp/trace-base /tmp/trace-candidate --cand-group 8192 --rows 1048589 --pairs 6 --reps 3 --candidate-first --seed 521 --cpu 6 --modes h1 unpaced paced mixed interleaved wide bursty
python benchmarks/compare-trace-identifiers.py /tmp/trace-base /tmp/trace-base --cand-group 8192 --rows 1048589 --pairs 6 --reps 3 --candidate-first --seed 521 --cpu 6 --modes h1 mixed interleaved wide
python benchmarks/compare-trace-identifiers.py /tmp/trace-base /tmp/trace-candidate --cand-group 8192 --rows 1048589 --pairs 6 --reps 3 --seed 124 --cpu 5 --modes unpaced paced
python benchmarks/compare-trace-identifiers.py /tmp/trace-base /tmp/trace-base --cand-group 8192 --rows 1048589 --pairs 6 --reps 3 --seed 124 --cpu 5 --modes unpaced paced
```

## Native traced and untraced protocol controls

Native binaries frozen with identical release flags. Each control validates
exact peer/client accounting, status counts, samples, budget, and received
bytes or response ledger; traced runs additionally verify distinct IDs,
statuses, durations and mean latency. H3 waits for complete peer close
records outside the measured interval. Metrics are paired medians of RPS /
total client CPU, in percent (not isolated writer CPU).

| Case | CPU6 primary | CPU6 reversed ×2 | CPU5 longer | CPU5 longer A/A |
|---|---:|---:|---:|---:|
| h1-traced | -4.06/+0.68% | +40.19/-14.64% | — | — |
| h2-traced | -19.58/+40.32% | -15.87/-8.52% | +18.50/-2.78% | +11.38/-8.16% |
| h1 | +8.47/-4.54% | +11.95/-6.65% | — | — |
| h2 | -5.71/-5.74% | -6.55/+2.44% | -4.82/+4.90% | -19.82/+14.50% |
| trace1 | +0.13/-0.19% | +3.27/-3.99% | — | — |
| trace8 | -3.85/-2.22% | +15.43/-6.42% | — | — |
| plain1 | -1.71/+4.78% | -4.64/+8.34% | +15.14/+4.93% | -3.55/-5.09% |
| plain8 | +14.59/-17.25% | -0.63/-1.51% | — | — |

H2 traced's initial adverse RPS medians did not reproduce with four-to-eight
times the initial requests, independent client CPU 5 and peer CPU 3. H2
untraced's modest negative RPS remained within the much larger observed A/A
spread: the longer A/A median was -19.82% and individual pairs ranged from
-66% to +23%. H3 plain1 had three initially positive CPU medians, although
the CPU5 RPS moved positive. Additional independent CPU7, scale3, seed936
series measured +9.56% RPS/-4.96% CPU, while matched identical-baseline A/A
measured -10.10%/+6.11%. Thus the initial adverse RPS/CPU effects do not
establish a sustained regression. VM scheduling noise is large. No RPS or
whole-process CPU gain is claimed (nor is universal equivalence claimed).

The normalized native disassembly of 104 selected H2/H3 request-path
functions (both counted polling workers, plaintext H2 parser, H3 drive,
trace callbacks present as symbols, QUIC connection processing) has
identical instruction sequences and symbol sizes. The comparison preserves
local branch offsets and external target names and removes link-time
relocations/RIP-relative addresses. The source only changes the writer after
the measured interval; code placement can still affect performance.
`compare-assembly.py BASE CAND` generates `disassembly.txt`.

```sh
python benchmarks/compare-trace-active-traffic.py BASE CAND H1PEER H2PEER --pairs 4 --seed 124 --cases h1-traced h2-traced h1 h2
python benchmarks/compare-trace-active-h3.py BASE CAND H3PEER --pairs 4 --seed 124 --cases trace1 trace8 plain1 plain8
python benchmarks/compare-trace-active-traffic.py BASE CAND H1PEER H2PEER --pairs 4 --scale 2 --reverse --seed 521 --cases h1-traced h2-traced h1 h2
python benchmarks/compare-trace-active-h3.py BASE CAND H3PEER --pairs 4 --scale 2 --reverse --seed 521 --cases trace1 trace8 plain1 plain8
python benchmarks/compare-trace-active-traffic.py BASE CAND H1PEER H2PEER --pairs 6 --scale 8 --seed 1731 --reverse --client-cpu 5 --h2-peer-cpu 3 --cases h2-traced h2
python benchmarks/compare-trace-active-h3.py BASE CAND H3PEER --pairs 6 --scale 3 --seed 1731 --reverse --client-cpu 5 --cases plain1
python benchmarks/compare-trace-active-h3.py BASE CAND H3PEER --pairs 6 --scale 3 --seed 936 --client-cpu 7 --cases plain1
# Repeat each of the last three commands with BASE BASE for A/A.
```

Frozen executable SHA-256:
- baseline `155bb2cf2b2ba3d024396074cfd5b0ed8b278a02f10903401fe27c79d643739c`
- candidate `ff90faaf419c756cec94dcab20dc8901f05eb655ae2fff5b68d35981afebccf0`
- H1 peer `d5876a50b07eb679897f368a6acdef0017dde7530d34cf0e9ced6b72c609ab7b`
- H2 peer `6bab6db5c2cfda57413ed3b27fdb45296c46434d07e8c5a68ece9be0047cb100`
- H3 peer `f35a24280c2b9bd7c9b1732dbf373356db2296dc9eb762f3daf066733135073e`

Raw native pair-level results: `native-*.jsonl` (all measured and warmup
pairs, including adverse and A/A results). The VM denies io_uring_setup;
default-feature compilation and CI are used for io_uring correctness checks,
not io_uring performance claims.

## Validation

Full debug and release polling suites each passed 812 unit tests and 121
integration tests (2 existing ignored tests). Added a regression test
checking every outcome, full-width unsigned values, missing fields and
derived durations, partial row-group boundaries and worker ordering
against the actual Parquet reader. Formatting, default-feature all-target
check, strict all-target Clippy and diff check passed.

```sh
cargo test --locked --no-default-features --features mimalloc -- --test-threads=2
cargo test --locked --release --no-default-features --features mimalloc -- --test-threads=2
cargo fmt --all -- --check
cargo check --locked --all-targets
cargo clippy --locked --all-targets -- -D warnings
git diff --check
```
