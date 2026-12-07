# Allocator-related request gaps

The default mimalloc build requests transparent huge pages (THP) on Linux. With append-only request histories, repeated allocation/first-touch stalls are visible in the request start timeline. Enable mimalloc’s `no_thp` build feature to avoid that request. The admission, timing, tracing and unpaced event loops are unchanged.

This fixes the recurring buffer-boundary stalls observed below, **not every pause**. The candidate still has isolated long gaps, and its worst gaps were larger than the baseline in this matrix. Do not interpret fewer outliers as a proven improvement in worst-case latency.

## Inputs and method

- Baseline: `13ed2be` (merged request tracing, PR #99). Candidate: the same source with the mimalloc feature change recorded in `build-inputs.json`.
- Rust release build, locked dependencies, full LTO and one codegen unit. `build-inputs.json` records compiler, kernel, manifest diff and immutable binary hashes.
- WSL2, Linux 6.18.58.1, system THP policy `madvise`. One shb worker on CPU 0, one nginx worker on CPU 2, loopback, 13-byte response, four connections. HTTP/2 and HTTP/3 use 32 parallel streams per connection.
- HTTP/1.1 first, followed by HTTP/2 and HTTP/3. Each condition runs for 5 seconds, three baseline/candidate pairs with order reversed in the middle pair. Paced runs use 10,000 req/s and scheduled latency. Separate unpaced runs disable request tracing to check the ordinary path.
- Analyze adjacent non-null `start_ns` values per worker; omit intervals beginning in the first 0.5 seconds. No steady-state outliers are removed. The final interval from the last start to shutdown is excluded. Scheduled spacing is 100µs.
- All 54 measured processes exited successfully and reported zero request errors. JSON reports retain request, sample, unresolved and rate counts; Parquet retains individual attempts.

## Recorded gaps

Counts sum three runs (13.5 seconds analyzed per variant/condition). Maxima are the largest observed gap across those runs, in milliseconds. “Boundary” counts gaps containing the end timestamp of an attempt that opens an 8192-record chunk. Both tracing and ordinary latency samples use chunks, so this correlation does not isolate either collection on its own.

| Protocol / mode | >1ms baseline → candidate | Boundary baseline → candidate | Max baseline → candidate (ms) |
|---|---:|---:|---:|
| h1 / paced | 9 → 3 | 3 → 0 | 3.882 → 7.576 |
| h1 / unlimited | 54 → 2 | 28 → 0 | 1.746 → 19.879 |
| h2 / paced | 10 → 5 | 2 → 0 | 4.140 → 8.776 |
| h2 / unlimited | 31 → 3 | 17 → 0 | 1.621 → 14.178 |
| h3 / paced | 5 → 4 | 2 → 0 | 4.864 → 8.313 |
| h3 / unlimited | 119 → 3 | 73 → 0 | 1.557 → 26.436 |

## Unpaced throughput with tracing disabled

Median requests/second across three runs. These loopback measurements do not establish a general speedup or prove zero overhead; they found no throughput regression in the tested ordinary path.

| Protocol | Baseline | Candidate | Change |
|---|---:|---:|---:|
| h1 | 105,217 | 106,975 | +1.67% |
| h2 | 84,666 | 88,302 | +4.29% |
| h3 | 181,164 | 185,726 | +2.52% |

## Diagnosis and limits

Before changing the build, the same baseline executable was run with `MIMALLOC_ALLOW_THP=0`. Two 5-second HTTP/1.1 paced runs changed from 13.896/14.427ms maximum start gaps to 0.534/0.758ms; 8192-record-boundary outliers also disappeared from unpaced runs. That environment option disables THP for the process, whereas the selected `no_thp` build feature suppresses mimalloc’s explicit THP advice. They are related experiments, not identical configurations.

The build-feature matrix above confirms the disappearance of the recurring boundary-associated >1ms gaps for all three protocols. It also exposes isolated larger gaps, often around two seconds after startup. Their frequency and size vary with instrumentation. No fix to a pacing race is claimed from these results.

A diagnostic-only HTTP/1.1 build recorded a 3473µs wait with 17µs of thread CPU, one voluntary context switch and no minor faults. A separate perf recording matched a baseline 5.187ms request-start gap to a 5.133ms off-CPU interval. In a second recording using context-switch events without periodic CPU samples, candidate gaps of 3.143ms and 4.201ms matched 3.081ms and 4.087ms off-CPU intervals. Perf’s recorded realtime/monotonic reference was used to align the clocks. These are evidence that some remaining outliers occur while the worker is not executing; they do not establish the cause of every unprofiled maximum. Diagnostic code is not part of the candidate.

Filtered strace (`--seccomp-bpf`, memory-related syscalls only) found no mmap/madvise/mprotect/munmap call longer than 0.5ms in four diagnostic runs, including a candidate paced run with a 13.179ms gap. Page faults and scheduling delays are not fully explained by that syscall trace.

Trace starts/ends are application timestamps, not packet timestamps. OS/VM scheduling, server response time and allocator faults can all contribute. `no_thp` suppresses allocator advice; it does not change the machine’s THP policy or guarantee zero huge pages when the system forces them. The results are one-worker clean-path tests, not a guarantee for all networks, concurrency levels or machines.

## Reproduction

Keep immutable baseline/candidate executables, then edit `plan.json` binary paths as needed. The runner needs nginx with HTTP/2 and HTTP/3 support, `cert.pem` and `key.pem` under its root, free ports 3013/3456, and CPUs 0/2. Run from the repository root. The plan filename determines a new output directory which must not already exist.

```sh
python3 benchmarks/request-gaps/measure.py benchmarks/request-gaps/plan.json /path/to/nginx-root
python3 -m venv /tmp/shb-gap-reader
/tmp/shb-gap-reader/bin/pip install duckdb==2.0.1
/tmp/shb-gap-reader/bin/python benchmarks/request-gaps/analyze.py benchmarks/request-gaps/plan/*.parquet > gap-analysis.json
```

`results.json` retains all commands, hashes and aggregate reports. `gaps.json` retains per-file gap statistics. Raw Parquet and diagnostic perf/strace outputs remain in the local investigation directory; generated binaries and build directories are cleaned after validation.

## Validation

- `cargo fmt --check` and `cargo clippy --locked --all-targets -- -D warnings` passed.
- `cargo test --locked` and `cargo test --release --locked`: each passed 713 unit tests and 108 integration tests, with two ignored tests.
- `cargo check --locked --no-default-features` passed.
- Every benchmark run reported exact successful-request/latency-sample counts; all paced matrix runs issued and completed 50,000 requests without queued leftovers.
- The checked-in analyzer replayed a recorded trace with identical results.
