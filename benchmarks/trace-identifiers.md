# Delta encoding multiplexed trace identifiers

Baseline `5f7a97e80ca6a7f060f2c8da6b6338bbcec1d132`. Request IDs and
nanosecond fields already use DELTA_BINARY_PACKED. For multiplexed H2/H3
traces, stream IDs may advance, complete in a different order, or have high
cardinality within a row group. Avoid building dictionaries for them and
for worker/generation fields. Keep H1's constant-stream identifiers on the
original dictionary path, and connection slots, status and outcome remain
dictionary encoded in both paths. No request callback, worker layout, clock,
row order or row-group size, null handling, schema, Snappy compression or
user metadata changes. Parquet logical unsigned integers remain unchanged.
This is post-run export work, not part of the timed request interval.

## Deterministic production export

Linux x86-64 VM, Rust 1.101.0, fat LTO, one codegen unit, mimalloc, CPU 4.
The executable uses actual `Output::write` with deterministic records.
Each process repeats the same export three (final conditional) or four
(unconditional) times, excluding the first observation from its process
median. Each repeated file must have identical SHA-256 within each process;
PyArrow reads one full file for each process and verifies exact row count,
row-group boundaries, unique IDs, all derived durations, nulls/outcomes,
and compares the whole table including schema/metadata/order against the
paired baseline. Data generation and validation are outside measured export
CPU/wall interval. One warmup process pair and six measured process pairs.

`unique` is a high-cardinality sequential stream and generation stress;
`interleaved` has 64 connections, out-of-order streams within 4096-slot
cohorts, and random small generation IDs; `mixed-reorder` adds distinct
failure/queued/unresolved rows. `random-stream` exercises wide random
unsigned stream IDs, `generation-random` random low-cardinality generation
and constant stream. `wide` stresses full-width timing arithmetic; `bursty`
uses repeated clocks and reversed completion cohorts. `h1` uses constant
stream/generation, absent scheduled time. The final conditional H1 fixture
sets the actual protocol to H1 in both builds (earlier unconditional
screen used H2 metadata even for the H1-shaped rows).

The unconditional three-column variant (v10) had the following paired
median CPU changes and exact file-size changes at 524,301 and 1,048,589 rows,
respectively; the latter reverses starts and uses another seed.

| Dataset | Primary CPU | Reversed CPU | Size (both sizes approx.) |
|---|---:|---:|---:|
| H1-shaped (unconditional) | +9.42% | +6.87% | -0.08% |
| Unpaced | -22.25% | -6.59% | -0.91% |
| Paced | -10.44% | -2.18% | -0.66% |
| Mixed | +14.36% | -4.01% | -0.23% |
| Bursty | -1.85% | +5.94% | -1.38% |
| Wide | +6.34% | +4.84% | -0.17% |
| Unique | -36.13% | -16.04% | -43.06% |
| Interleaved | -13.29% | -9.97% | -10.53% |
| Mixed reorder | -16.06% | -4.12% | -9.63% |
| Random stream | -20.58% | -4.00% | -6.39% |
| Generation random | +7.65% | -5.27% | +0.65% |

The final conditional variant (v14) keeps the original H1 encoding: the six
H1 pairs have byte-identical files with zero size difference. All multiplexed
encoding choices are the same as v10. Repeat primary at 524,301 rows:

| Dataset | CPU change | File size change |
|---|---:|---:|
| H1 (unchanged encoding) | +3.87% | 0.00% |
| Unique | -32.86% | -43.06% |
| Interleaved | -13.36% | -10.53% |
| Wide | -29.72% | -0.17% |
| Bursty | +31.46% | -1.38% |
| Generation random | +8.51% | +0.64% |

The bursty and random-generation initial CPU increases warrant extra checks:
reversed double-row confirmation +2.65%/+0.58%, respectively, not reproducing
the earlier magnitude. Identical-baseline A/A varied substantially: primary
H1 +17.44%, wide +0.09%, bursty +13.02%; double-row reversed bursty -14.72%,
random-generation -1.15%. We claim the reproduced large unique/interleaved
trace file savings and repeated export CPU decrease, not an improvement for
all trace distributions. Random-generation stress files grow ~0.65% with no
established repeatable CPU cost. This is not a claim about measured RPS.

Earlier grouping 2–16 chunks into one row group (v1–v5), bulk constant/
all-missing projection (v6–v8), and other delta column combinations (v9,
v11, v12) were screened but not retained. Group size savings were small and
some controls regressed. See `trace-identifiers-screen.json` for screen
paired medians. V13 compact record experiment was not measured/retained.

Raw data `trace-identifiers-{primary,aa,confirm,long-aa}.jsonl`, plus
`trace-identifiers-unconditional-{primary,confirm}.jsonl`. Each result
retains individual export CPU/wall observations. RSS counters are not used
as evidence because forked process peak can inherit parent's prior peak.

Reproduce in separate baseline/candidate checkouts by concatenating
production `src/trace.rs` with `benchmarks/trace-identifiers-fixture.inc.rs`
in the same temporary Cargo example layout as `trace-delta-encoding.md`,
using `trace-identifiers.rs` with the optional repeat argument. In each checkout:

```sh
mkdir -p examples/trace-identifiers
cat src/trace.rs benchmarks/trace-identifiers-fixture.inc.rs > examples/trace-identifiers/trace-identifiers-production.rs
sed 's@path = "trace-identifiers-production.rs"@path = "trace-identifiers/trace-identifiers-production.rs"@' benchmarks/trace-identifiers.rs > examples/trace-identifiers.rs
cargo build --locked --release --no-default-features --features mimalloc --example trace-identifiers
# Copy target/release/examples/trace-identifiers to /tmp/trace-base or /tmp/trace-candidate.
rm examples/trace-identifiers.rs examples/trace-identifiers/trace-identifiers-production.rs
```

Measured fixtures were built with direct rustc against release dependencies
with equivalent flags. For final conditional variant:

```sh
python3 benchmarks/compare-trace-identifiers.py /tmp/trace-base /tmp/trace-candidate --cand-group 8192 --rows 524301 --pairs 6 --reps 3 --modes h1 unique interleaved wide bursty generation-random
python3 benchmarks/compare-trace-identifiers.py /tmp/trace-base /tmp/trace-candidate --cand-group 8192 --rows 1048589 --pairs 6 --reps 3 --candidate-first --seed 74321 --modes bursty generation-random
python3 benchmarks/compare-trace-identifiers.py /tmp/trace-base /tmp/trace-base --cand-group 8192 --rows 524301 --pairs 4 --reps 3 --modes h1 wide bursty
python3 benchmarks/compare-trace-identifiers.py /tmp/trace-base /tmp/trace-base --cand-group 8192 --rows 1048589 --pairs 4 --reps 3 --candidate-first --seed 74321 --modes bursty generation-random
```

Final fixture binary SHA-256: baseline
`dbe69e6e3ccd09b790b2f804ba4df2511031400105d2032de526ce5730460a9e`, candidate
`f1aed0a3c77f922f432d07d7199146ec5accd285e9bb607d94a3f1bf579b8fb6`.

## Validation

Debug and release polling suites each passed 798 unit and 121 integration
cases (2 pre-existing ignored). The independent Parquet row oracle now
checks worker/stream/generation delta encodings, including nulls and
unsigned values across the signed boundary, along with all earlier columns
and two full/partial row groups. All existing paced/unpaced trace accounting,
shutdown, error and timeout tests pass. Default-feature all-target check,
strict Clippy, format and diff checks pass. The cloud VM blocks io_uring_setup;
real default Linux CI is required before merging.

## Real traffic controls and file sizes

Identical immutable polling client builds with `cargo build --locked --release
--no-default-features --features mimalloc --bin shb --example h3-header-peer`.
One worker on CPU 6. H1 raw Rust peer 64 connections, 52-byte fixed response
(CPUs 0–3); H2 native cohort peer one connection ×128 streams and no repeated
SETTINGS (CPU 0); H3 native Quinn peer (CPUs 0–3) 1×64 and 8×8, 24-byte
fixed HEADERS/DATA response. One warmup pair, four measured balanced
randomized pairs per case; traced 131,072 or untraced 262,144 requests.
Confirmation doubles the count and reverses/randomizes starts. Extra
triple-count comparisons use eight randomized pairs for controls with
potential regressions; A/A uses four pairs and the double count. Every
trial checks exact request count/status/sample/budget/error counts, exact
independent peer counts and wire bytes (H1), SETTINGS ACKs (H2) or normal
QUIC close/response bytes/FIN counts (H3). Traced runs also read every row
with PyArrow, validate unique IDs and exact derived durations, clocks and
outcomes, agree with aggregate mean to within 2 ns. Actual trace clocks and
sizes vary with network timing. CPU is the whole client process including
post-run export; RPS refers to shb's measured request interval.

| Case | Primary RPS / CPU | Double-count RPS / CPU | Triple-count RPS / CPU | File size primary / double / triple |
|---|---:|---:|---:|---:|
| H1 traced | +1.34 / -0.44% | -3.25 / +2.39% | — | -0.18 / +0.01 / —% |
| H2 traced | -5.08 / -8.17% | -5.86 / +5.98% | -1.41 / +0.57% | -41.75 / -41.74 / -41.85% |
| H1 untraced | +3.35 / -3.55% | -5.14 / +5.45% | +8.52 / -6.84% | — |
| H2 untraced | -10.93 / +4.26% | +11.86 / -6.48% | — | — |
| H3 traced 1×64 | +8.62 / -17.20% | -2.90 / +3.87% | -2.90 / -3.34% | -32.54 / -33.07 / -34.25% |
| H3 traced 8×8 | -10.21 / +10.88% | +1.97 / -3.29% | +3.61 / -4.24% | -5.18 / -8.43 / -8.53% |
| H3 untraced 1×64 | +4.68 / -5.01% | +5.72 / -1.55% | — | — |
| H3 untraced 8×8 | -3.63 / -2.04% | -5.94 / +5.78% | +4.18 / +1.09% | — |

A/A identical-baseline medians (RPS/CPU): H2 traced +13.95/-5.62%,
H1 traced +21.24/-16.55%, H1 untraced -4.96/+5.38%, H2 untraced
+2.37/-1.97%, H3 traced 1×64 -0.90/+1.79%, H3 traced 8×8 +6.32/-2.58%,
H3 untraced 8×8 +11.44/-3.09%. The initially unfavorable H2 traced and H1/H3
controls do not establish sustained meaningful regressions in the longer
randomized comparison: H2 traced long CPU has four faster/four slower pairs
and RPS/CPU medians near zero; H1 untraced CPU improves in seven of eight;
H3 traced 8×8 and untraced 8×8 change direction. H3 traced 1×64 has six of
eight lower client CPU in the long comparison but inconsistent RPS. We
claim no general throughput or whole-process CPU gain. Instead, the real
H2 and H3 trace file size reductions persist at all three request counts,
and the deterministic equivalent-row export CPU gains are strongest for
unique/interleaved identifiers. Untraced traffic and H1 writer encoding are
unchanged in the source. No io_uring performance claim.

Raw data `trace-identifiers-traffic-{primary,confirm,aa,long}.jsonl` and
`trace-identifiers-h3-{primary,confirm,aa,long}.jsonl`. Reproduce:

```sh
rustc --edition=2024 -O benchmarks/h1-header-server.rs -o /tmp/h1-peer
rustc --edition=2024 -O benchmarks/h2-unchanged-settings-server.rs -o /tmp/h2-peer
# Build clients with identical flags and copy the immutable baseline h3-header-peer example.
python3 benchmarks/compare-trace-active-traffic.py /tmp/shb-base /tmp/shb-candidate /tmp/h1-peer /tmp/h2-peer --pairs 4 --seed 124 --cases h1-traced h2-traced h1 h2
python3 benchmarks/compare-trace-active-h3.py /tmp/shb-base /tmp/shb-candidate /tmp/h3-peer --pairs 4 --seed 124 --cases trace1 trace8 plain1 plain8
python3 benchmarks/compare-trace-active-traffic.py /tmp/shb-base /tmp/shb-candidate /tmp/h1-peer /tmp/h2-peer --pairs 4 --scale 2 --reverse --seed 521 --cases h1-traced h2-traced h1 h2
python3 benchmarks/compare-trace-active-h3.py /tmp/shb-base /tmp/shb-candidate /tmp/h3-peer --pairs 4 --scale 2 --reverse --seed 521 --cases trace1 trace8 plain1 plain8
python3 benchmarks/compare-trace-active-traffic.py /tmp/shb-base /tmp/shb-base /tmp/h1-peer /tmp/h2-peer --pairs 4 --scale 2 --reverse --seed 521 --cases h2-traced h1-traced h1 h2
python3 benchmarks/compare-trace-active-traffic.py /tmp/shb-base /tmp/shb-candidate /tmp/h1-peer /tmp/h2-peer --pairs 8 --scale 3 --seed 571 --cases h2-traced h1
python3 benchmarks/compare-trace-active-h3.py /tmp/shb-base /tmp/shb-base /tmp/h3-peer --pairs 4 --scale 2 --reverse --seed 521 --cases trace1 trace8 plain8
python3 benchmarks/compare-trace-active-h3.py /tmp/shb-base /tmp/shb-candidate /tmp/h3-peer --pairs 8 --scale 3 --seed 936 --cases plain8 trace1 trace8
```

Binary SHA-256: baseline `fa87fa2f388c68d7b2e4c33e3d3a5a2cfefead3c59713752520ec38d46ff5402`,
candidate `e3550a28647c52f52cc014195f3aa072a6a5aee636fef8637c8b4fa1e9151fbd`,
H1 peer `d5876a50b07eb679897f368a6acdef0017dde7530d34cf0e9ced6b72c609ab7b`,
H2 peer `6bab6db5c2cfda57413ed3b27fdb45296c46434d07e8c5a68ece9be0047cb100`,
H3 peer `f35a24280c2b9bd7c9b1732dbf373356db2296dc9eb762f3daf066733135073e`.

The documented temporary Cargo example was smoke-tested against the baseline
at 8,205 rows, two repeated exports per observation, for H1, mixed reordered,
and wide random stream IDs. All file/table checks passed.
