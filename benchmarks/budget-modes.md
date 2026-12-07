# Specialize counted and timed workers

The CLI still uses `Budget` to represent `-n` or `-z` and split it across
workers. Each H1/H2/H3 entry point first applies `Pacer::budget`, then selects
`Counted` or `Timed` once. The generic worker and its admission/reconnect helpers
carry that concrete type. There is no trait object or enum dispatch in the loop.

`Counted` checks started/completed counts; `Timed` admits requests until the
existing deadline stops the worker. The final started/unresolved ledger remains
in both modes. No new per-request clock read is introduced. H2's optional drain
clock checks and QUIC timers retain their existing behavior.

Fixed-rate schedules already convert duration to an exact arrival count. They
therefore select `Counted` even with `-z`; schedule deadlines remain in the pacer.
Tracing and rate specializations remain independent of the unrestricted worker.
The former runtime budget policy is available only to tests, including a
boundary equivalence check for zero and maximum counts/durations.

## Generated code

With rustc 1.100.0 / LLVM 23.1.5, `nm -S -C` shows six worker instantiations per
protocol: Counted/Timed for Unlimited and Traced<Unlimited>, and Counted for
FixedRate and Traced<FixedRate>. There is no production worker with `Budget`.

In the baseline H1 completion/reissue path, `cmp $0xffffffff,%r15d; sete %al`
tests the enum discriminant and combines it with the started/count comparison.
The candidate Counted path retains only the count comparison; the Timed path
retains neither. Optional response-timeout tests remain.

GNU `size` reports text increasing from 3,663,140 to 3,770,020 bytes
(+106,880 bytes, +2.92%). The executable grows from 4,305,776 to 4,417,720 bytes.
This is the cost of additional worker instantiations, not a throughput result.

## Measurements (2026-12-07)

Base: `a12a31b` (full revision and binary hashes in [budget-modes.json](budget-modes.json)).
Release builds use the same locked dependencies and Cargo release profile
(full LTO, one codegen unit), without PGO. WSL2, Ryzen 9 3950X; client CPU 0,
nginx worker CPU 2, runner CPU 6. Nginx 1.31.8, one worker, repository
`benchmarks/nginx.conf`, localhost, HTTP/1.1 and h2c on TCP, HTTP/3 on QUIC.
Client: `-j -t 1 -c 4`; H2/H3 add `-p 32`; default batching. No rate or trace
in the timing comparisons. Count runs use `-n 200000`; timed runs use `-z 3s`.
Three trials per combination, baseline/candidate order reversed on trial 2.
No competing build/test workload. No separate warmup pass; earlier H1 screening
had already run, so these are short end-to-end observations, not precise
microbenchmarks. Every run checks zero errors, exact counted completions,
latency sample counts, and the final request-budget ledger.

| Protocol | Mode | Baseline median req/s | Specialized median req/s | Difference |
| --- | --- | ---: | ---: | ---: |
| h1 | count | 105,404 | 102,829 | -2.44% |
| h1 | time | 102,287 | 107,219 | +4.82% |
| h2 | count | 87,542 | 88,806 | +1.44% |
| h2 | time | 85,893 | 88,644 | +3.20% |
| h3 | count | 190,342 | 188,987 | -0.71% |
| h3 | time | 186,084 | 184,302 | -0.96% |

These mixed results do **not** establish a reproducible speedup or prove zero
regression. Individual runs vary substantially (for example candidate H1 count:
97,400–108,503 req/s). An earlier H1-only prototype, with five longer paired
trials per mode (1,000,000 requests / 8 seconds), had median differences of
-0.41% counted and +0.10% timed. The final all-protocol binary has different code
layout, so that prototype result is not a measurement of the final binary.
Whole-process user CPU measurements also include startup and reporting.

The change is retained to remove runtime mode checks and make the distinction
explicit in the worker types; no throughput improvement is claimed.

## Validation

- `cargo fmt --check`
- `cargo clippy --locked --all-targets -- -D warnings`
- `cargo test --locked`: 714 unit and 108 integration tests passed; 2 existing ignored.
- `cargo test --release --locked`: the same 822 tests passed; 2 existing ignored.
- Existing integration coverage includes cutoff/unresolved ledgers, refused
  connections, timeouts, H2 drain/GOAWAY, TLS, rate duration/count, and Parquet traces.
- Final release binary against nginx: all three protocols, `-t 3 -c 4`,
  `--rate 1000 --latency-from scheduled --request-trace ...`, with either
  `-n 1001` or `-z 1s`. All six runs had zero errors and exactly 1001/1000
  successful requests. Reading each Parquet file independently confirmed the
  same number of rows. Timing comparisons did not enable tracing.

Raw JSON reports, logs, plan files, runner, patches, compiler details, and
assembly excerpts are retained in the worktree's `diagnostics/` directory.
Generated build trees and copied binaries are cleaned after validation.
