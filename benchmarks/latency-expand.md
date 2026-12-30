# Bulk materialization of mixed latency samples

Baseline: `de7d85131a13a2f7e6de468fb4ab0876745193b8`. Some HTTP/2 and
HTTP/3 receive batches record identical status/start/end timestamps as a
single stored observation with a repeat count. When the extra observations
are no more numerous than the stored observations, summary uses the dense
expanded samples. Previously this path walked the expanded flat-map iterator
one sample at a time, including long spans of singleton observations.

The new materialization consumes the sorted repeat indices and walks the
existing chunk directory. Copy contiguous singleton spans with
`extend_from_slice`, and fill the repeated value with `resize`. One exact
reservation, the expanded order, sample count, all values, and post-run
summary results are unchanged. The weighted report path and uncompressed
chunk transfer are unchanged. Neither the worker recording path nor any
request timing, budget, or network behavior changes. This is **post-run
report generation**, not a request throughput improvement.

## Measurement

The standalone harness records the actual production `Stats::record_successes_at`
and merges three workers. It measures either `make_contiguous` alone or the
entire production `LatencySamples::summary` (including materialization when
applicable, rank selection/sort, mean and extrema). Allocation, expansion and
deallocation of the old chunks are inside the timed region; recording, cloning
the original storage, validation and printing are outside. A separate
full-sort/u128 oracle checks every output float bit; materialization checks
the complete original sample sequence, and summary checks the entire
multiset. The materialization fixture asserts exactly one allocation of
`expanded_len * 8` bytes, including the dense control.

Each group has a seeded, high-cardinality latency. Distributions:
- dense: all singletons;
- sparse: one group in 64 has weight 8;
- mixed: one group in 8 has weight 4;
- boundary: one group in 3 has weight 4;
- heavy: every group has weight 8.

The primary boundary corpus (131,072 groups) ends with an extra repeat
and takes the original weighted-summary branch; the larger confirmation
(262,143 groups, exactly divisible by 3) has extra == stored and takes the
dense expansion branch. The heavy summary is a weighted-path control;
heavy expansion is a direct materialization stress fixture, not a claim
about the normal weighted-summary path.

Linux x86-64 VM, Intel Xeon Platinum 8573C, Rust 1.101.0, fat LTO, one codegen
unit, system counting allocator, CPU 4. Eight alternating process pairs,
three warmups and five measured calls per process; larger reversed-order
confirmation with another seed. Paired CPU percentage changes are medians
of the individual paired process medians (negative means faster).

| Fixture | Primary CPU ms baseline → candidate | Primary change | Larger reversed change |
|---|---:|---:|---:|
| sparse expansion | 1.519 → 0.346 | -76.87% | -93.44% |
| mixed expansion | 1.893 → 0.120 | -93.77% | -91.88% |
| boundary expansion | 2.424 → 0.239 | -90.96% | -89.64% |
| heavy expansion | 8.474 → 0.767 | -90.57% | -90.41% |
| sparse summary | 2.482 → 1.221 | -55.71% | -48.91% |
| mixed summary | 2.818 → 1.517 | -49.14% | -46.63% |
| boundary summary | 2.315 → 2.332 | -3.54% (weighted) | -41.31% (dense) |
| dense expansion | 0.464 → 0.363 | -26.71% | -0.36% |
| dense summary | 0.817 → 0.732 | -8.36% | +0.59% |
| heavy summary (weighted) | 1.800 → 1.804 | -2.25% | +0.69% |

Sparse and mixed complete summaries improved in every pair in both series.
At the larger size, sparse summary CPU was 5.163 → 2.523 ms and mixed was
5.793 → 3.029 ms; individual paired changes were -58.12% to -36.79% and
-50.66% to -41.18%, respectively. Dense and weighted controls do not show a
repeatable meaningful change. The VM had large outliers, including +513%
on one small dense expansion pair. Six baseline/baseline process pairs at
the larger size returned median changes -2.94% (dense expansion), -2.07%
(dense summary), -1.18% (weighted summary), with individual dense summary
changes -22.26% to +36.10%. Do not interpret small control differences as
gains or regressions. Full per-process measurements, allocator counts,
binary digests and oracle bits are in `latency-expand-results.json`.

### Production allocator confirmation

Also replaced the backing System allocator in the counting fixture with
the release-build mimalloc 0.1.52 (no_thp) from the locked dependency tree.
Six alternating pairs, reversed initial order, 262,143 groups, seed 12347,
CPU 4, three warmups and five observations. The same ordered/multiset,
float-bit, and allocation checks apply.

| Fixture | CPU ms baseline → candidate | Paired change |
|---|---:|---:|
| sparse expansion | 2.625 → 0.181 | -92.23% |
| mixed expansion | 3.177 → 0.258 | -91.73% |
| boundary expansion | 4.206 → 0.519 | -88.37% |
| sparse summary | 4.202 → 1.508 | -62.58% |
| mixed summary | 5.626 → 2.230 | -58.66% |
| boundary summary | 7.989 → 3.576 | -55.29% |
| dense expansion | 0.156 → 0.150 | -6.04% |
| dense summary | 1.509 → 1.562 | -0.72% |
| heavy summary (weighted) | 3.707 → 3.722 | +4.92% |

All mixed/sparse/boundary summary pairs improved by at least 49%. Six further
mimalloc control pairs with the initial process order reversed returned
+1.65% dense expansion, -1.65% dense summary and +2.97% heavy summary.
Six mimalloc baseline/baseline pairs returned -0.08%, +6.68% and +1.18%
respectively. Individual heavy-summary candidate changes ranged from
-17.99% to +32.16% in the first series and -18.73% to +22.10% in
confirmation; the weighted path is unchanged and these small median
differences are not a demonstrated material regression. All controls
are retained.


## Reproduction

Copy the identical harness into each checkout and build separate binaries:

```sh
rustc --edition=2024 -O -C lto=fat -C codegen-units=1 \
  benchmarks/latency-expand.rs -o /tmp/latency-expand-base
# Candidate checkout, same command but output /tmp/latency-expand-cand
patterns="dense-expand sparse-expand mixed-expand boundary-expand heavy-expand dense-summary sparse-summary mixed-summary boundary-summary heavy-summary"
python3 benchmarks/compare-latency-summary.py \
  /tmp/latency-expand-base /tmp/latency-expand-cand /tmp/primary.jsonl \
  --cpu 4 --pairs 8 --repeats 5 --sizes 131072 --patterns $patterns
python3 benchmarks/compare-latency-summary.py \
  /tmp/latency-expand-base /tmp/latency-expand-cand /tmp/confirm.jsonl \
  --cpu 4 --pairs 8 --repeats 5 --sizes 262143 --candidate-first --seed 73073 --patterns $patterns
python3 benchmarks/compare-latency-summary.py \
  /tmp/latency-expand-base /tmp/latency-expand-base /tmp/aa.jsonl \
  --cpu 4 --pairs 6 --repeats 5 --sizes 262143 --seed 73073 \
  --patterns dense-expand dense-summary heavy-summary
```

The size argument is stored groups, not expanded samples. The archived JSON
packs each successful process into arrays with the column labels specified in
the file. Timing includes allocator work (identical backing allocator per comparison).
To repeat the mimalloc confirmation, build the locked release polling binary
and substitute the allocator import in a temporary copy of the harness:

```sh
cargo build --release --locked --no-default-features --features mimalloc
sed 's/use std::alloc::{GlobalAlloc, Layout, System};/use std::alloc::{GlobalAlloc, Layout}; use mimalloc::MiMalloc as System;/' \
  benchmarks/latency-expand.rs > benchmarks/latency-expand-mi.rs
# Cargo 1.101 puts built dependencies in target/release/build/*/*/out.
# Supply their -L dependency/-L native paths and the mimalloc rlib.
mapfile -t dirs < <(find target/release/build -type d -name out)
args=()
for d in "${dirs[@]}"; do args+=("-L" "dependency=$PWD/$d" "-L" "native=$PWD/$d"); done
mi=$(find "$PWD/target/release/build/mimalloc" -name 'libmimalloc*.rlib' | head -1)
rustc --edition=2024 -O -C lto=fat -C codegen-units=1 "${args[@]}" \
  --extern "mimalloc=$mi" benchmarks/latency-expand-mi.rs -o /tmp/latency-expand-mi-base
# Repeat in candidate checkout with the same dependency build, output /tmp/latency-expand-mi-cand
python3 benchmarks/compare-latency-summary.py \
  /tmp/latency-expand-mi-base /tmp/latency-expand-mi-cand /tmp/mimalloc.jsonl \
  --cpu 4 --pairs 6 --repeats 5 --sizes 262143 --candidate-first --seed 12347 \
  --patterns dense-expand sparse-expand mixed-expand boundary-expand dense-summary sparse-summary mixed-summary boundary-summary heavy-summary
python3 benchmarks/compare-latency-summary.py \
  /tmp/latency-expand-mi-base /tmp/latency-expand-mi-cand /tmp/mi-control.jsonl \
  --cpu 4 --pairs 6 --repeats 5 --sizes 262143 --seed 12347 \
  --patterns dense-expand dense-summary heavy-summary
python3 benchmarks/compare-latency-summary.py \
  /tmp/latency-expand-mi-base /tmp/latency-expand-mi-base /tmp/mi-aa.jsonl \
  --cpu 4 --pairs 6 --repeats 5 --sizes 262143 --seed 12347 \
  --patterns dense-expand dense-summary heavy-summary
```

These are report-stage CPU results, not network throughput.

## Correctness

The new regression covers runs at the first and last positions of partial
and full chunks, adjacent repeats, sparse repeats, empty and nonempty workers,
repeat-index offsets from worker merges, values near u64::MAX, same-pointer
re-materialization, and further compressed recording after expansion.
The existing exact weighted-summary, chunk rollover and independent report
accounting tests remain unchanged.


Polling debug and release each passed 793 unit and 121 integration tests
(two pre-existing ignored). Default-feature all-target check, strict Clippy,
format, diff, standalone harness compilation with warnings denied, and the
10-test independent Python exact latency-summary oracle passed. The VM
cannot run io_uring; default runtime validation remains for Linux CI.

The release polling CLI also completed independent native H2 fixed cohorts
of 4 x 32,768 (131,072 requests) and 32 x 8,192 (262,144 requests), each
with exact successful/status/latency-sample/budget counts, zero errors and
zero unresolved, and identical request/response counts at the peer. Those
were correctness checks, not paired RPS benchmarks. The complete integration
suite additionally exercises all three protocols and uneven worker budgets.
