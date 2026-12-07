# Request trace validation

`--request-trace FILE` records attempts in worker-local 8,192-record memory chunks
and writes Parquet in the main thread after capturing benchmark elapsed time.
There is no writer thread or in-run disk I/O. A record occupies 80 bytes before
chunk slack, the live-attempt index and existing statistics. Aggregate latency
and the trace share the completion clock in traced mode. The existing untraced
`record_success` path is retained.

`Traced<Unlimited>` and `Traced<FixedRate>` wrap admission policies without
changing whether pacing is enabled. Normal `Unlimited`/`FixedRate` instances
keep their existing layouts and empty inline trace hooks. The release assembly
has no trace policy calls in those six worker instantiations. Some TLS/parser
and timer-iteration helpers are compiler-folded across instantiations and carry
a traced type in their canonical symbol name; they do not execute recording
callbacks. See `assembly-check.txt` and `build-inputs.json`.

## Measurements

Baseline: merged #98 (`15b7e56`, same source tree as `813b41a`). Both builds use
`cargo build --release --locked`, default mimalloc, fat LTO, GNU Linux and no PGO.
Candidate additionally links Parquet with default features disabled and Snappy
enabled. Compiler, source and binary hashes are recorded in `build-inputs.json`.

One nginx worker pinned to CPU 2, client to CPU 0, loopback, 13-byte response;
one shb worker, four connections, 32 H2/H3 streams. Three alternating three-second
trials per unlimited variant, one three-second 10k req/s scheduled-latency trial
per paced variant, following warmups. The host is WSL2. Results include commands,
full JSON reports, whole-process CPU/wall time and peak RSS (`results.json`).

| Unlimited | Baseline req/s | Trace off req/s | Off vs baseline | Trace on req/s | Peak RSS MiB off / on |
|---|---:|---:|---:|---:|---:|
| H1 | 110,250 | 111,852 | +1.45% | 110,128 | 18.1 / 59.0 |
| H2 | 90,034 | 89,368 | -0.74% | 89,807 | 18.3 / 61.1 |
| H3 | 186,894 | 192,819 | +3.17% | 203,922 | 23.0 / 95.2 |

These short server-limited trials do not measure the maximum possible recording
cost or prove zero performance difference. Higher trace-on throughput is not
claimed as an optimization. Whole-process CPU and peak RSS also include the
post-run Parquet export; they cannot isolate in-run recording cost. Memory and
process CPU usage increase when records are retained/exported, even when the
server keeps request throughput similar. All runs had zero request errors;
all paced trials completed all 30,000 scheduled requests.

## Correctness

- Debug and release: 713 unit tests and 108 integration tests passed in each
  profile (2 ignored). Clippy with warnings denied, formatting and diff checks
  passed.
- HTTP/1/2/3 with tracing on, paced/unpaced, multiple workers, and both latency
  origins; trace-derived mean agrees with the JSON report to clock rounding.
- Connection failures with more connections than the request budget do not
  invent attempts or send timestamps. Timeout, queued, unresolved and Ctrl-C
  records retain distinct outcomes and nulls for missing times.
- HTTP/1 retains a partial response status but never copies the preceding
  keep-alive response's status into an unanswered request.
- Zero records and chunk-boundary output are readable. Retries have distinct
  request IDs; repeated retirement does not duplicate records. Worker errors
  retain aborted active attempts. Existing output files are not overwritten;
  write errors propagate.
- A SIGINT integration test verifies the file stays empty during the run and
  becomes readable Parquet after shutdown, for all protocols and both modes.
- DuckDB independently read all 12 final measured trace files, checked outcome
  counts against the report, checked derived durations and nulls, and matched
  elapsed-time metadata to the report (`duckdb-check.json`).

Reproduce with:

```sh
python3 benchmarks/request-trace/measure.py BASELINE CANDIDATE NGINX_ROOT NEW_OUTPUT
python3 benchmarks/request-trace/check_parquet.py NEW_OUTPUT  # requires duckdb
```

`NGINX_ROOT` contains `sbin/nginx`, `cert.pem` and `key.pem`. CPUs 0/2 and ports
3013/3456 must be available. Measured traces remain in the output directory.
Build artifacts are removed after validation; source and measurement results
remain.
