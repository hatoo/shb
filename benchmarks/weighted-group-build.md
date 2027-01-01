# Construct weighted latency report pairs sequentially

Baseline: bf5c4a4d4dfd0df54bdf90a3fbc15fbb040406ed. In the compressed
weighted-report path, the old loop checks a repeat-index iterator for every
stored sample to determine its count. Initialize the pairs with weight one
in contiguous spans per chunk and accumulate those singleton contributions.
Then add the extra weights by their existing sparse indices, with their
weighted u128 contributions. All values, weights, order, rank selection,
allocation count, and output conversion order are retained. The sum remains
an exact integer; its two positive passes cannot exceed the same final sum.
Dense reports, repeat expansion and recording callbacks are unchanged.

## Production report replay

Linux x86-64 Dot cloud VM, Rust 1.101.0, -O -C lto=fat -C codegen-units=1,
system allocator with only timed allocation counting, pinned to CPU 4.
The new fixture records real Stats groups across three workers of uneven
length, combines them, then measures the complete LatencySamples::summary
including pair-buffer allocation, exact weighted mean, sorting/selection,
and conversion. Every iteration is checked against an independent expanded
full-sort/u128 oracle for all 12 float bit patterns and original sample sequence.
Both variants must allocate exactly one buffer of stored pairs. Generation,
cloning, oracle and output are outside the timed interval. Each process has
three warmups and five measured calls. Six pairs have balanced randomized
starts and varying deterministic seed; confirmation reverses starts with
a different seed at four times the stored count. The longer series uses
eight pairs at 1,048,576 stored samples.

Weight distributions: periodic is mostly 4–16 plus every seventh singleton;
all uses 4–16 for every group; sparse is one weight-128 run per 64 singleton
indices; boundary is weight five every third index; alternating is weight four
every second. All of these reach the weighted path. Value distributions
are random, sorted, reverse, equal, 32-value duplicates, runs and skewed.

| Workload | 131,072 groups | 524,288 groups | 1,048,576 groups |
|---|---:|---:|---:|
| random-periodic | -15.88% | -2.47% | -5.31% |
| random-all | -18.71% | -0.46% | -14.63% |
| random-sparse | -20.51% | -14.82% | -17.71% |
| random-boundary | -4.55% | -10.00% | — |
| random-alternating | -14.41% | -16.99% | — |
| sorted-periodic | -25.74% | -30.36% | — |
| reverse-periodic | -35.25% | -14.42% | — |
| equal-periodic | -54.99% | -19.74% | -8.58% |
| duplicates-periodic | -41.54% | -37.82% | — |
| runs-periodic | -18.95% | -8.83% | -3.06% |
| skewed-periodic | -20.81% | +25.70% | -15.90% |
| sorted-sparse | -57.02% | -53.82% | — |
| equal-sparse | -51.15% | -52.24% | — |
| duplicates-sparse | -28.04% | +9.46% | -20.87% |

A/A on the unchanged baseline at 524,288 groups: random-periodic -6.54%, random-all -12.63%, skewed-periodic -7.42%, duplicates-sparse -4.70%, runs-periodic +1.37%, equal-periodic +7.54%. The initial skewed-periodic and duplicates-sparse timing increases at the larger count did not reproduce at 1,048,576: all eight longer pairs are faster for both. Random-sparse also improves at all three counts. Low-cardinality or ordered sparse reports reduce CPU the most; no claim for every input distribution. No general RPS claim: this work happens after the request interval.

## Dense controls

The existing latency-expand fixture separately exercises the unchanged dense summary and expansion paths. The same pairing protocol and output oracle apply.

| Workload | Primary | Confirmation | Longer |
|---|---:|---:|---:|
| dense-summary | -2.05% | +3.39% | -7.07% |
| sparse-summary | -5.47% | +0.16% | — |
| mixed-summary | +3.43% | -8.59% | — |
| boundary-summary | -9.54% | -12.42% | — |
| dense-expand | -2.63% | -5.57% | — |
| sparse-expand | -3.09% | -9.78% | — |
| mixed-expand | -0.28% | +8.32% | -1.57% |

A/A dense-summary +0.86%, mixed-expand +12.11%. The latter's apparent confirmation increase did not recur at the larger count. The boundary-summary case can enter the weighted path when the repeat count just exceeds the stored count.

## Default allocator control

Compile the identical fixture using mimalloc through its counting allocator (report still must make exactly one allocation). Same CPU, six paired observations at 524,288 and 1,048,576 groups; longer control uses eight pairs and a different random seed.

| Workload | Primary | Confirmation | Longer |
|---|---:|---:|---:|
| random-periodic | -15.25% | -13.55% | — |
| random-all | -16.08% | +2.16% | -11.42% |
| random-sparse | -20.11% | -16.69% | — |
| random-boundary | -14.36% | — | — |
| random-alternating | -27.50% | — | — |
| sorted-periodic | -17.73% | — | — |
| reverse-periodic | -15.16% | — | — |
| equal-periodic | -11.31% | — | — |
| duplicates-periodic | -5.27% | — | — |
| runs-periodic | -3.34% | — | — |
| skewed-periodic | +15.36% | -7.82% | -6.56% |
| sorted-sparse | -40.95% | -46.23% | — |
| equal-sparse | -49.78% | -36.37% | — |
| duplicates-sparse | -16.74% | -23.58% | — |

A/A random-all -9.89%, skewed-periodic +5.14%. Their apparent increases were not repeated in the independent longer run. With mimalloc, the sparse random pattern reduces full report CPU 16.7–20.1%, sorted sparse 41.0–46.2%, and equal sparse 36.4–49.8%. The most important claim concerns the compressed-report path after the measured interval, not HTTP throughput.

## Observed report-path exposure and uniform cohorts

A separate observer-only executable (never used for timing) added one line
at entry to LatencySamples::summary:

```rust
eprintln!("GROUP_EXPOSURE stored={} extra={} repeats={} weighted={}",
    self.stored_len(), self.extra, self.repeats.len(), self.extra > self.stored_len());
```

On four exact independent native trials each, H1 at 262,144 requests
had 262,144 stored samples and zero repeats; H2 at 524,288 requests
had 4,097 stored groups and 520,191 extra samples in every trial.
H3 1×64 at 262,144 requests had 4,099–4,111 stored groups;
H3 8×8 had 32,771–32,776 stored groups. All eight H3 observations
used the weighted report path. The observer output, exact request budget,
status and sample counts (not timings) are retained separately.
The uniform weight-128 cohort is an approximation of that H2 group
distribution, not a captured timing trace. Mimalloc measurements of the
complete report using this weight distribution:

| Value distribution | 4,097 groups | 32,768 groups |
|---|---:|---:|
| random-cohort | -9.04% | -19.36% |
| sorted-cohort | -33.16% | -27.74% |
| duplicates-cohort | -23.09% | -9.19% |
| equal-cohort | -34.05% | -24.04% |

This isolates report CPU for a group distribution directly motivated by the native observations. No throughput or whole-process CPU claim follows.

## Native protocol regression controls

Uninstrumented clients built with identical command and frozen peers:

```sh
cargo build --locked --release --no-default-features --features mimalloc --bin shb --example h3-header-peer
```

Client SHA-256 baseline 37f15ab2073affa98ecfc940e15c9dea83c445813fa73cd57e4369747ec7682a,
candidate 63dfd9a0b2cfab3f45f586f01513780b03dbfef946f27f5b17f270d010dbe091.
H3 peer f35a24280c2b9bd7c9b1732dbf373356db2296dc9eb762f3daf066733135073e.
One client worker pinned CPU6, peers pinned CPU0–3 (H2 CPU0).
Native H1 has 64 persistent connections and an exact byte/request ledger.
Native H2 has one connection, 128 streams, exact cohort/SETTINGS ACKs.
Native Quinn H3 clean peer uses 1×64 and 8×8, complete response bytes and
normal closes. All report request/status/sample/budget/error counts and
peer ledgers are independently validated. Primary four balanced randomized
pairs, one warmup; doubled request count confirmation reversed and
randomized, longer H2 eight pairs. Percentages are paired medians; p95/p99
changes positive are slower. No general throughput claim.

| Case | Primary RPS / CPU / p95 / p99 | Confirmation |
|---|---:|---:|
| h1 | -0.34% / -1.11% / -4.02% / -4.15% | +5.32% / -4.72% / -7.33% / -10.49% |
| h2 | -3.63% / +1.56% / +2.92% / +6.42% | -5.92% / +0.35% / +12.10% / +6.64% |
| plain1 | -2.69% / -2.12% / +10.13% / +2.98% | -1.09% / +0.49% / +1.02% / +4.71% |
| plain8 | +5.29% / -1.05% / -1.66% / -6.89% | +15.19% / -2.41% / -12.70% / -6.19% |

| Longer H2 (RPS / CPU / p95 / p99) | Change |
|---|---:|
| h12-aa | +20.54% / -10.30% / -30.59% / -21.84% |
| h12-long | -7.64% / +4.30% / +12.86% / +4.54% |
| h2-long-aa | -7.14% / +4.14% / +12.57% / +6.14% |
| h2-v1-extra-long | +8.81% / -4.13% / -8.08% / -6.54% |
| h2-v10-primary | +2.53% / -3.79% / -6.75% / -11.91% |
| h2-v10-confirm | -7.63% / +2.28% / +4.06% / +0.86% |
| h2-v10-long | +4.78% / -0.94% / -3.96% / -5.22% |

H2 showed a concern at the triple-size comparison, RPS -7.64%,
CPU +4.30%, p95 +12.86%. A subsequent **identical baseline A/A**
at that same count and randomized seed exhibited the same substantial
changes (-7.14%, +4.14%, +12.57%). At quadruple count with different
reversed randomized starts the tested candidate did not reproduce the
regression (+8.81% RPS, -4.13% CPU, -8.08% p95, -6.54% p99).
The alternate V10 out-of-line helper similarly changed direction across
the triple and quadruple counts. Keep simpler V1, not a code-layout
variant selected from noisy throughput controls. H3 and H1 do not
show sustained regressions. Treat these as guards, not an RPS claim.

## Reproduction

Copy the same fixture into the baseline checkout. The original screen used
the standalone weighted-latency-summary fixture and nine alternate
implementations; V1 retained after multiworker/weighted controls.
System-allocator builds use the following command. The final fixture adds
a selectable mimalloc counting allocator and uniform-cohort case;
those cases were introduced after the system screen.

```sh
rustc --edition=2024 -O -C lto=fat -C codegen-units=1 benchmarks/weighted-group-build.rs -o /tmp/weighted-base
# Same command with candidate source and /tmp/weighted-candidate.
python3 benchmarks/compare-weighted-group.py /tmp/weighted-base /tmp/weighted-candidate --pairs 6
python3 benchmarks/compare-weighted-group.py /tmp/weighted-base /tmp/weighted-candidate --pairs 6 --size 524288 --reverse --seed 73073
python3 benchmarks/compare-weighted-group.py /tmp/weighted-base /tmp/weighted-candidate --pairs 8 --size 1048576 --seed 991 --patterns random-periodic random-all skewed-periodic duplicates-sparse random-sparse runs-periodic equal-periodic
python3 benchmarks/compare-weighted-group.py /tmp/weighted-base /tmp/weighted-base --pairs 6 --size 524288 --reverse --seed 73073 --patterns random-periodic random-all skewed-periodic duplicates-sparse runs-periodic equal-periodic
```

The previous latency-expand fixture is built with identical rustc flags,
and the comparison script accepts the same options with patterns
dense-summary, sparse-summary, mixed-summary, boundary-summary,
dense-expand, sparse-expand, mixed-expand. Controls at the same sizes,
seeds and pair counts as above, with the longer and A/A focusing on
dense-summary and mixed-expand.

For default allocator fixture build, use the released mimalloc dependency
from the same polling release build in each worktree:

```sh
native=()
while IFS= read -r dir; do
  native+=(-L "native=$dir" -L "dependency=$dir")
done < <(find target/release/build -type d -name out)
lib=$(find target/release -name 'libmimalloc-*.rlib' | head -1)
rustc --edition=2024 --cfg 'feature="mimalloc"' -O -C lto=fat -C codegen-units=1 \
  -L dependency=target/release/deps "${native[@]}" --extern "mimalloc=$lib" \
  benchmarks/weighted-group-build.rs -o /tmp/weighted-mimalloc-base
# Same command with candidate source and /tmp/weighted-mimalloc-candidate.
python3 benchmarks/compare-weighted-group.py /tmp/weighted-mimalloc-base /tmp/weighted-mimalloc-candidate --pairs 6 --size 524288 --seed 441
python3 benchmarks/compare-weighted-group.py /tmp/weighted-mimalloc-base /tmp/weighted-mimalloc-candidate --pairs 6 --size 1048576 --reverse --seed 591 --patterns random-periodic random-all random-sparse sorted-sparse equal-sparse duplicates-sparse skewed-periodic
python3 benchmarks/compare-weighted-group.py /tmp/weighted-mimalloc-base /tmp/weighted-mimalloc-base --pairs 6 --size 1048576 --seed 591 --patterns random-all skewed-periodic
python3 benchmarks/compare-weighted-group.py /tmp/weighted-mimalloc-base /tmp/weighted-mimalloc-candidate --pairs 8 --size 1048576 --seed 991 --patterns random-all skewed-periodic
python3 benchmarks/compare-weighted-group.py /tmp/weighted-mimalloc-base /tmp/weighted-mimalloc-candidate --pairs 8 --size 4097 --seed 741 --patterns random-cohort sorted-cohort duplicates-cohort equal-cohort
python3 benchmarks/compare-weighted-group.py /tmp/weighted-mimalloc-base /tmp/weighted-mimalloc-candidate --pairs 6 --size 32768 --reverse --seed 591 --patterns random-cohort sorted-cohort duplicates-cohort equal-cohort
```

The system weighted fixture binaries before optional allocator/cohort:
c7ae5cdbc93ca670be718cfaaf3e505fafafa643401ec06e08f8cc83ac3c87dc
and 4b154074ea93889a460ecb769f4420795d27e0c847f8e9a1ca2aecbc466cfe55.
Dense controls: 6a39a7de040805ffa0345c1fc3122bfc4b1292029b6153f38ec4cdbfcd5bd0f7
and 7b1cee787771280d7fe42f23912113053f033d36944c33959901ced3b3dbc8cf.
Mimalloc before uniform-cohort mode:
fd9dfe766be5bffd68ca6764dd74bb38d6b72ccd476a07723a267811fe8a790b
and ffb0fedd1ef49b1ea272022dad7e512b071a15b210ca1cca04fa32eb907ea2bd.
Final cohort fixture:
9d7691170d57cbc6c54c4e0a1ee709f7acbcfb375b68d4dcdd7409c01e10683a
and 13bde02b4e253f2b12dad1d76ad933dd6d2c948e10630a09744d42e1c1e31835.

Protocol controls use the existing peer scripts:

```sh
rustc --edition=2024 -O benchmarks/h1-header-server.rs -o /tmp/h1-peer
rustc --edition=2024 -O benchmarks/h2-unchanged-settings-server.rs -o /tmp/h2-peer
python3 benchmarks/compare-quic-padding-controls.py /tmp/shb-base /tmp/shb-candidate /tmp/h1-peer /tmp/h2-peer --pairs 4 --seed 124
python3 benchmarks/compare-quic-padding-controls.py /tmp/shb-base /tmp/shb-candidate /tmp/h1-peer /tmp/h2-peer --pairs 4 --scale 2 --reverse --seed 521
python3 benchmarks/compare-quic-padding-controls.py /tmp/shb-base /tmp/shb-base /tmp/h1-peer /tmp/h2-peer --pairs 4 --scale 2 --reverse --seed 521 --cases h2
python3 benchmarks/compare-quic-padding-controls.py /tmp/shb-base /tmp/shb-candidate /tmp/h1-peer /tmp/h2-peer --pairs 8 --scale 3 --seed 571 --cases h2
python3 benchmarks/compare-quic-padding-controls.py /tmp/shb-base /tmp/shb-base /tmp/h1-peer /tmp/h2-peer --pairs 8 --scale 3 --seed 571 --cases h2
python3 benchmarks/compare-quic-padding-controls.py /tmp/shb-base /tmp/shb-candidate /tmp/h1-peer /tmp/h2-peer --pairs 8 --scale 4 --reverse --seed 991 --cases h2
python3 benchmarks/compare-quic-reassembly-traffic.py /tmp/shb-base /tmp/shb-candidate /tmp/h3-peer --pairs 4 --seed 124 --cases plain1 plain8
python3 benchmarks/compare-quic-reassembly-traffic.py /tmp/shb-base /tmp/shb-candidate /tmp/h3-peer --pairs 4 --scale 2 --reverse --seed 521 --cases plain1 plain8
```

The weighted-group JSONL evidence compacts repeated output bits into one
common exact value per pair, retaining every CPU/wall/allocation observation,
median, seed and order, with hash of original full log. Traffic data retains
each pair and its exact verified ledger and tail metrics. The compact scripts
reproduce these from raw output; all observations are retained, including
unfavorable results. The observer never supplies any timed observation.

## Validation

The new test covers huge weights across multiple workers and chunk
boundaries, near u64::MAX including sparse repeat indices, independent
sorted rank oracle and exact sum conversion, and no source-buffer
mutation on repeated reports. Debug and release polling each pass
800 unit + 121 integration tests (two existing ignored). Default-feature
all-target check, strict Clippy, fmt/diff successful. Independent Python
summary corpus suite: 10/10 passed. Default io_uring execution must be
verified in CI because io_uring_setup is blocked by this VM.

Final-fixture replication (same binary as uniform cohort, with the additional
cohort weight arm compiled in) on the strongest and representative mimalloc
patterns at 524,288 and 1,048,576 groups:

| Workload | Primary | Confirmation |
|---|---:|---:|
| random-periodic | -19.62% | -4.87% |
| random-sparse | -18.49% | -6.33% |
| sorted-sparse | -56.92% | -20.20% |
| equal-sparse | -53.75% | -38.23% |

The magnitude varies substantially with VM and distribution; this replicated
the direction of the earlier strongest cases without claiming a fixed
universal CPU improvement. Reproduce with the same mimalloc comparator
commands above and `--patterns random-periodic random-sparse sorted-sparse equal-sparse`.
