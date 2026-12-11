# HTTP/1 exact-body completion

Baseline: `3edcb7e`. Release fat LTO, default features, same worktree/toolchain
and lockfile for both binaries. Only `src/http1/parse.rs` changes.

Complete `Body::Exact(n)` directly when the received input contains all remaining
bytes. Return immediately when the input is exhausted. This avoids a second
state-machine iteration through `Exact(0)` and an empty next-header scan.
Partial bodies and subsequent responses still use the existing parser. No
bounds checks, validation, samples, timestamps or statistics are removed.

HTTP/1 tests: 72 passed, including reference comparisons over receive splits.
E2E: 119 passed. Formatting and diff checks passed.

## Measurements

Parser replay uses `benchmarks/h1-headers.rs`, with identical dependencies and
fat LTO for both versions. Native Linux CPU2, 2 million responses/run, five
alternating pairs: CPU time median changes were -10.76% (small response),
-6.17% (256-byte headers), -6.03% (16-byte receives), and -2.80% (1 KiB headers).
Callgrind for 10,000 small responses in `measured_headers`: 5,630,036 to 5,090,036
instructions, -9.59%. These are parser-only measurements.

Whole clients process exactly 1 million requests/run, after warming both
versions with 100,000 requests. Five alternating AB/BA pairs for throughput;
three separate alternating pairs for `perf stat -e instructions:u,cycles:u`.
All requests succeed with zero request/connect errors. Counter totals include
startup, teardown, aggregation and reporting.

| Environment / server | RPS | User instructions | User cycles |
|---|---:|---:|---:|
| WSL / hfast | -0.22% | -4.64% | -4.43% |
| WSL / nginx | +2.05% | -3.63% | -3.41% |
| Native Linux / hfast | +0.46% | -3.69% | -2.30% |
| Native Linux / nginx | +0.52% | -3.08% | -3.13% |

Entries are medians of paired percentage changes, not ratios of median RPS.
Native RPS improved in every pair for both servers. WSL hfast is neutral within
observed variation; nginx had one negative pair. These are small throughput
changes, not a large RPS claim. OS-accounted user seconds were too noisy to
establish a consistent decrease; user hardware cycles are a different metric.

WSL hfast: server CPU2, client CPU8, t1/c64. WSL nginx: 16 workers, t16/c1000,
unpinned. Native: server CPU0, client CPU2, t1/c64, nginx 1 worker. Nginx serves
13 bytes. The comparison uses the same immutable client/server binaries on
each machine. Background WSL builds finished before network measurements.

Per-run measurements and binary hashes are included in
`h1-exact-completion.json`. Raw runs, binaries and scripts are retained in
`measurements/` in the `shb-h1-usercpu` worktree; native originals are in
`/home/hatoo/shb-native-usercpu/`. No network pipelining, clock approximation
or statistics sampling is introduced.
