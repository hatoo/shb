# Record exact latency nanoseconds without a Duration round trip

The production change maps `checked_duration_since` to nanoseconds inside
`Some`, returning zero for `None`. This preserves the old saturating-duration
result, clock, timestamp acquisition position, counters and every latency
sample. In the measured release build, LLVM removes the conversion from total
nanoseconds into seconds/subsecond nanoseconds and back. No inline attributes
are added.

Tests compare the recorded value exactly with the old expression around the
one-second boundary, at day/year durations, and with equal/reversed timestamps.
The live-clock path also checks that a future start still records zero.

Validation on the PR base: stats tests 24 passed; E2E 119 passed;
`cargo fmt --check`, clippy for all targets with `-D warnings`, and diff checks
passed.

## Measurements

Baseline: `eb3b9c1` (#132 before merge). The PR is based on master after #132;
measurements predate that rebase. Both measured binaries used the same
worktree, lockfile, compiler, release fat LTO and default features.

Exactly 1 million successful requests per run, both versions warmed with
100,000 requests. Five alternating pairs per throughput series; three separate
alternating pairs for `perf stat -e instructions:u,cycles:u`. All requests
succeeded with zero request/connect errors. Counter totals and resource usage
include startup, teardown, aggregation and reporting.

| Environment / server | User instructions | User cycles | Initial RPS | Repeat RPS |
|---|---:|---:|---:|---:|
| WSL / hfast | -1.82% | -6.13% | +0.42% | +0.19% |
| WSL / nginx | -1.18% | -3.22% | +1.17% | +0.47% |
| Native Linux / hfast | -1.39% | -0.59% | -0.75% | +0.02% |
| Native Linux / nginx | -1.59% | +0.97% | -0.58% | +0.30% |

Numbers are medians of paired percentage changes. The repeat used a build with
ordinary inline hints whose entire executable `.text` section was byte-identical
to the mapping-only build (SHA256
`b3f8f3826dbd0a8a2580a5619ecdbea775686fa43c25ddccc3992ec2c4824565`).
The hints did not remove the calls and are omitted from this PR.

This is a small instruction-count optimization. Native throughput improvement
was not established: the small initial regressions did not reproduce
consistently. Native cycles also did not improve consistently; OS-accounted
user seconds were noisy. No reliable cross-environment CPU-time or RPS gain is
claimed. Forced inlining was separately tested and is not included.

WSL hfast: server CPU2, client CPU8, t1/c64. WSL nginx: 16 workers, t16/c1000,
unpinned. Native: server CPU0, client CPU2, t1/c64, nginx 1 worker. Nginx returns
13 bytes. This measures HTTP/1; statistics are shared by all protocols but no
HTTP/2 or HTTP/3 performance claim is made.

Per-run data, counters and binary hashes are in `stats-duration-nanos.json`.
Complete local experiment files remain under `measurements/` in the
`shb-h1-usercpu-next` worktree; native originals are under
`/home/hatoo/shb-native-usercpu-next/`.
