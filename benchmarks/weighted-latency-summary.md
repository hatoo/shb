# Select exact weighted latency percentiles

Baseline: `20428f5aa899d56d545c9bfbe37fb92f12605dac`. The compressed-report
path is used when the number of extra repeated observations exceeds that of
stored observations. It already computes a weighted mean without expansion,
but previously sorted every stored (value, weight) pair. For large,
high-cardinality unordered inputs, partition by the median stored observation
and sum the weights on the lower side. That places the pivot in the expanded
rank space, letting the selection recurse only into partitions containing
requested ranks. The weight of the pivot may satisfy several ranks. Coincident
values on either side remain exact. The recursion is bounded by the number
of stored observations, even if an individual weight dominates.

A fixed 64-value probe selects the original sort for ordered or low-cardinality
inputs and small slices; the probe changes the choice of algorithm only.
The original sort is also retained for short selection partitions. Min/max,
u128 weighted mean, f64 conversion, percentile ranks, observation order and
allocation count are unchanged. No worker hot path or benchmark duration
calculation is changed. This improves **post-run report generation**, not
HTTP request throughput, latency measurement, or rate accuracy.

## Measurement

The standalone fixture uses the real `Stats::record_successes_at` and
`LatencySamples::summary`, including allocation, group materialization,
selection/sort, mean, min/max and output. It records groups of varied
weight (mostly 4–16, with periodic singletons), checks all twelve output
float bit patterns against an independent expanded full-sort/u128 oracle,
and confirms the complete observation sequence is unchanged. Both paths
must make exactly one allocation of the stored-pair buffer. Every warmup
and timed call is validated; generation, validation and output are outside
the measured interval.

Linux x86-64 Dot cloud VM, rustc 1.101.0, `-O -C lto=fat -C codegen-units=1`,
separate built binaries, CPU 4. Eight alternating process pairs, three
warmups and five measured calls per process. Reversed confirmation
uses a larger group count and another seed. The table shows median CPU
milliseconds and median paired relative changes (negative means faster).

| Input | 131,072 groups baseline → candidate (ms) | Primary change | 524,288 groups reversed change |
|---|---:|---:|---:|
| random | 6.225 → 3.114 | -49.32% | -55.28% |
| runs | 4.607 → 3.584 | -37.42% | -30.43% |
| skewed | 3.206 → 3.141 | -17.16% | -7.37% |
| sorted | 1.275 → 0.707 | -16.06% | -2.26% |
| reverse | 1.344 → 1.072 | -4.63% | -1.83% |
| equal | 0.876 → 0.939 | +0.66% | +0.37% |
| duplicates | 1.963 → 1.917 | +6.73% | +4.89% |

Random improves in every pair; at the larger size median CPU time goes from
28.059 to 14.562 ms, with paired changes -60.08% to -38.17%. Runs also show
substantial repeated reductions. We make no timing claim for the remaining
patterns. The VM is noisy: an earlier A/A measurement on the identical
baseline binary (524,288 groups, six alternating pairs, before adding the
counting allocator) varied from +5.2% paired median for duplicates to +26.0%
for reverse. The equal and duplicates cases remain on the original sort path;
their small paired median differences are not evidence of a speedup or
reproducible regression. In early trials selecting all unordered distributions
slowed low-cardinality inputs, so the bounded probe retains that sort path.
A separate split-u64-block summation experiment for dense reports was
rejected due to inconsistent results.

Full measured pair records, allocation counts and output bits are retained in
`benchmarks/weighted-latency-results.json`.

## Reproduction

Copy the identical harness into the baseline checkout, preserving its path
relative to `src/stats.rs`, then compile each:

```sh
rustc --edition=2024 -O -C lto=fat -C codegen-units=1 \
  benchmarks/weighted-latency-summary.rs -o /tmp/weighted-baseline
# Same command in candidate checkout, output /tmp/weighted-candidate
python3 benchmarks/compare-latency-summary.py \
  /tmp/weighted-baseline /tmp/weighted-candidate /tmp/weighted-primary.jsonl \
  --cpu 4 --pairs 8 --repeats 5 --sizes 131072 \
  --patterns random sorted reverse equal duplicates runs skewed
python3 benchmarks/compare-latency-summary.py \
  /tmp/weighted-baseline /tmp/weighted-candidate /tmp/weighted-confirmation.jsonl \
  --cpu 4 --pairs 8 --repeats 5 --sizes 524288 --candidate-first --seed 73073 \
  --patterns random sorted reverse equal duplicates runs skewed
```

In this harness the size argument denotes stored groups, not expanded samples.

## Validation

Three new regressions exercise the partition algorithm directly with large
weights, coincident ranks and values near u64::MAX; a compressed multiworker
report is independently expanded and full-sorted, compared bit for bit twice,
and checked for unchanged sample order/storage. The probe's cutoff, ordered
and low-cardinality fallback decisions are checked as well.

Polling debug and release each pass 790 unit and 121 integration tests, with
two pre-existing ignored tests. The first unrestricted-thread debug run had
one timing-sensitive HTTP/3 timeout/drain test fail before receiving any
handshake bytes; that test passed three isolated retries, and the full debug
and release reruns with four test threads passed. Default-feature all-target
check, strict all-target Clippy and formatting pass. The independent Python
dense-summary corpus/oracle suite passes all ten tests. The integration tests
exercise loopback H1/H2/H3; no network RPS comparison is claimed for this
post-report optimization. Default io_uring execution is not available in
the VM and must be checked by CI.
