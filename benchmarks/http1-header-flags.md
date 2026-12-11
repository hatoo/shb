# Group HTTP/1 header metadata flags

This change groups five header booleans into a u8:
HTTP/1.0, Transfer-Encoding presence, final chunked coding, Connection close,
and Connection keep-alive. Content-Length retains its original Option<u64>.
This reduces separate metadata loads/stores in the parser's generated code.
Parsing, repeated-field semantics, validation and receive fragmentation remain
unchanged; no unsafe code is added.

This is a user-instruction reduction, not an established RPS improvement or a
CPU-time improvement in every environment. See the WSL hfast limitation below.

## Generated code

Against master `11853a4`, with rustc 1.100.0 and release fat LTO/codegen-units=1:

| Version | Parser::run bytes | Stack reservation |
|---|---:|---:|
| Baseline | 6,241 | 280 bytes |
| Retained flags only (`bits`) | 5,765 | 248 bytes |

The function becomes 7.6% smaller. Its entry no longer loads each of the five
booleans separately. This motivated the experiment; binary size alone was not
used to infer a speedup.

## Method

Identical release settings and lockfile, immutable binaries, and no builds/tests
overlapping the benchmarks on the same host. Native is an i7-1065G7, server CPU0/client CPU2,
t1/c64 and nginx one worker. WSL is a Ryzen 9 3950X, hfast server CPU2/client
CPU8 t1/c64, nginx 16 workers/client t16/c1000 unpinned. Nginx returns 13 bytes.

Each network run makes exactly 1 million successful requests; each binary is
warmed with 100,000 requests. Five alternating pairs measure ordinary RPS.
Three separate alternating pairs collect whole-process perf user instructions
and cycles, including startup, aggregation and reporting. All request/connect
error counts were zero. CPU seconds are retained but noisy for these short runs.

Changes are medians of paired percentage changes; no outliers were removed.
Repeat throughput series were triggered by initial hfast regressions. Both
initial and repeat results are reported, rather than selecting the better one.

## Whole client

| Host/server | User instructions | User cycles | Initial ordinary RPS | Repeat ordinary RPS |
|---|---:|---:|---:|---:|
| WSL/hfast | -4.38% | +1.59% | +0.18% | — |
| WSL/nginx | -3.56% | -3.86% | +2.46% | — |
| Native/hfast | -4.18% | -3.74% | -0.71% | +0.57% |
| Native/nginx | -3.80% | -0.95% | +0.20% | — |

User instruction reduction is consistent across these four conditions.
Native hfast's ordinary RPS regression did not repeat, but this does not prove
regression-free throughput. WSL hfast cycles increased by 1.59%; its separate
perf-instrumented RPS fell 5.04% (all three pairs negative), whereas ordinary RPS
was nearly neutral. This discrepancy remains unresolved. The candidate is
retained for review as an instruction-count optimization, not described as a
universal CPU-time or throughput gain. The other perf-instrumented RPS changes
were WSL nginx +1.85%, native hfast +0.01%, native nginx -0.49%.

## Parser-only native measurements

Five alternating pairs, the same standalone production-parser harness and fixed
fixtures used in preceding experiments. CPU time is measured only around the
parsing loop; responses are black-boxed and completion counts asserted.

| Fixture | CPU time | Instructions | Cycles |
|---|---:|---:|---:|
| Actual hfast response | -9.24% | -8.04% | -9.34% |
| nginx-shaped response | -5.47% | -6.31% | -4.98% |
| Chunked response | -12.80% | -6.80% | -11.61% |
| nginx-shaped, 16-byte receives | -12.83% | -6.62% | -13.12% |
| 4 KiB header line | -14.09% | -4.89% | -13.91% |
| 20 dense short fields | +0.58% | -5.45% | +0.59% |

Dense fields are effectively neutral/slightly worse in time despite fewer
instructions. Do not generalize the parser microbenchmarks to total client CPU.

## Validation and artifacts

The change passed all 72 HTTP/1 tests, including reference-parser,
fragmentation and repeated header checks; E2E 119 passed. All-target clippy with
`-D warnings`, formatting and diff checks passed.

`http1-header-flags.json` contains every measured row, counters and binary hashes.
Local raw files, source snapshots, scripts and binaries are in
`/home/hatoo/workspace/shb-h1-parser-next/measurements/bits/` and
`measurements/parse-bits.rs`. Native originals remain under
`/home/hatoo/shb-native-parser-next/bits/`.
