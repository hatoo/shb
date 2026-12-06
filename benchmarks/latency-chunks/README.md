# Chunked latency samples

The confirmed pause was the worker's growing `Vec<u64>` allocation: moving millions of previous samples blocks that worker's event loop. All protocols now store samples in 8,192-element (64 KiB) buffers. A linked list owns sealed buffers so its directory cannot trigger another growing-array copy. Count-based startup reservations are bounded as well. The normal per-success path still records one exact `u64`; no clocks, filtering, sampling or histogram approximation were added.

Worker aggregation transfers buffer ownership without copying samples. JSON/text reporting materializes a contiguous vector once, after `main` captures elapsed benchmark time, and uses the existing exact percentile/mean/min/max implementation. Reporting temporarily needs space for both the input chunks and the final vector (up to about twice sample storage); long runs still retain every sample. Each active worker may have up to 64 KiB of unused sample capacity.

Regression tests verify pointer stability across chunk rollover and merging, bounded initial reservation, every sample and worker ordering, flattening, and recording after flattening. Existing accounting, rate/scheduled-latency, and exact-percentile tests remain in place.

The controlled comparison uses matching production dependency/compiler/profile/feature fingerprints; see build-inputs.json. These are loopback measurements on WSL2, not hard real-time bounds. This change removes the confirmed sample-copy pause, not arbitrary OS scheduling, server or network delays.

## Comparison (2026-12-06)

Each range is the minimum–maximum of the three run maxima, not a percentile range. Throughput is the median of three runs. One thread, four connections; 32 streams per connection for HTTP/2 and HTTP/3, no HTTP/1 pipelining. Two-second warmups, ten-second trials, alternating order.

| Protocol | Baseline max (ms) | Chunked max (ms) | Baseline req/s | Chunked req/s | Difference |
|---|---:|---:|---:|---:|---:|
| H1 | 1.394–2.620 | 1.199–4.228 | 31,028 | 29,898 | -3.64% |
| H2 | 7.475–7.771 | 2.516–4.671 | 321,853 | 317,701 | -1.29% |
| H3 | 14.687–16.096 | 1.546–1.633 | 566,311 | 562,636 | -0.65% |

All 18 runs had zero request errors, only status 200, and one latency sample per successful response. HTTP/1 did not reproduce the large multi-million-sample growth pause at this lower request count; its remaining tail does not consistently improve. HTTP/2 throughput has a low candidate outlier (226k req/s versus 318–325k in the other candidate trials). These short trials establish the large H2/H3 tail improvement, not a zero-cost or hard real-time guarantee.

Reproduce with `python3 benchmarks/latency-chunks/measure.py BASELINE CANDIDATE NGINX CERT KEY NEW_OUTPUT_DIRECTORY`. Matching production inputs and raw JSON outputs are retained alongside this report.

## Validation

- Debug: 706 unit tests and 99 integration tests passed (2 ignored).
- `cargo clippy --locked --all-targets -- -D warnings` and `cargo fmt --all --check` passed.
- Production release binary: all six H1/H2/H3 × send/scheduled combinations, two workers, 10,000 req/s, 40,000 requests each; zero errors and exactly 40,000 samples per run (`rate.json`). These cross multiple chunk boundaries in each worker.

- Independent exact-summary corpus: all 10 Python oracle tests passed, exercising debug and optimized Rust fixtures.
- Release: 706 unit tests and 99 integration tests passed (2 ignored).
