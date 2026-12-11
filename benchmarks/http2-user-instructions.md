# Reduce HTTP/2 request-start and event-processing instructions

This change reduces work in two common HTTP/2 paths:

- Emit a single HEADERS frame directly when the request header block fits the
  peer's frame limit and no HPACK table-size update is owed. Large blocks and
  pending table-size updates keep the original prefix/CONTINUATION path.
- Emit response Status events only when the worker has request tracing enabled.
  The worker ignores them otherwise. End events still contain the final status,
  and response validation, accounting, reset handling and trace behavior remain
  intact. Standalone Connection callers retain status events by default.

No parsing validation is removed and no unsafe code is added.

## Method

Measurements predate the rebase onto `9816835` (#135, HTTP/1-only changes).
Measurement base: master `11853a4`, rustc 1.100.0, same lockfile/default features/release fat
LTO and one codegen unit. Every binary was built in the same worktree and copied
unchanged to native Linux. Compilation/tests did not overlap measurements on
the same machine. All measurements use h2c GET, nginx, and a 13-byte response;
these are not TLS, large-upload or tracing performance claims.

| Host | Server | Client | Cases |
|---|---|---|---|
| WSL, Ryzen 9 3950X | nginx 16 workers | t16, unpinned | c32/p32, c100/p100 |
| Native, i7-1065G7 | nginx 1 worker on CPU0 | t1 on CPU2 | c8/p32, c32/p100 |

Independent candidates were screened with three rotating blocks, each run
completing 3 million requests under `perf stat -e instructions:u,cycles:u`.
Each binary/case was warmed with 100,000 requests. The final combination has
three alternating counter pairs plus separate ordinary throughput pairs:
WSL uses 3 million requests/run and five throughput pairs; native uses 1 million
requests/run and three throughput pairs. Percentages are medians of paired
changes. All raw rows and outliers are retained in the accompanying JSON.

Counters cover the whole client, including startup, aggregation and reporting.
User instructions are the primary acceptance metric. RPS and CPU cycles do not
necessarily improve with instructions, and the results must not be described
as a universal throughput gain. Short fixed-count runs are sensitive to worker
completion imbalance and scheduling; no causal explanation for the observed
RPS differences has been established.

## Independent candidates: user instructions

| Host/case | Single-frame send | Skip unused Status events | Fixed-width cache comparison |
|---|---:|---:|---:|
| WSL c32/p32 | -5.38% | -2.45% | -0.40% |
| WSL c100/p100 | -5.59% | -2.06% | -0.68% |
| Native c8/p32 | -5.25% | -1.88% | -0.15% |
| Native c32/p100 | -5.55% | -1.61% | +0.13% |

The cache experiment compared 32–64-byte blocks using overlapping first/last
32-byte windows. Disassembly confirmed inline SSE2 comparisons; all bytes were
still checked, and lengths outside that range used the existing equality.
It did not meaningfully reduce whole-client instructions and is not retained.
A focused test covered all lengths through 129, length mismatches, and mutation
of every byte; it passed. The nginx response observed during inspection had a
49-byte header block, but this was not assumed as a protocol invariant.

## Final combination

| Host/case | User instructions | User cycles | Ordinary RPS |
|---|---:|---:|---:|
| WSL c32/p32 | -6.98% | -2.04% | -4.83% |
| WSL c100/p100 | -6.68% | -4.35% | +0.04% |
| Native c8/p32 | -6.55% | -7.89% | +0.14% |
| Native c32/p100 | -6.27% | -4.52% | +0.25% |

This optimization targets user instructions. Both changes reduce that metric
independently, and the combined binary reduces it in all four conditions.
The initial WSL c32/p32 ordinary RPS result was -4.83%. The follow-up below
did not reproduce that paired median, but throughput remains uncertain;
these results do not demonstrate regression-free performance.
The other ordinary throughput conditions are essentially unchanged.
Separate perf-instrumented RPS changes were -11.02%/-2.05% on WSL and
+0.65%/+0.17% on native. Those runs are not substituted for ordinary RPS.

Across all 104 measured runs, responses were HTTP 200, request/connect errors
were zero, exact requested counts completed, latency sample counts matched
request counts, and no requests were unresolved.

The omitted Status events are not used to decide whether to process a receive,
refresh control state, refill streams or flush output. Only their trace callback
was conditional on P::TRACE; removing event creation avoids appending and later
visiting those unused events. Actual completion events and timestamps retain
the original processing path.

## WSL repeat

The saved binaries were verified against their recorded SHA256 hashes and
retested under the same conditions: 3 million requests, nginx/shb 16 workers,
100k warmups, five ordinary throughput pairs and three separate counter pairs.
This series starts with the candidate and alternates order thereafter.

| Case | Ordinary paired RPS change | User instructions | User cycles |
|---|---:|---:|---:|
| c32/p32 | +0.38% | -7.25% | -3.95% |
| c100/p100 | +2.28% | -7.14% | -2.50% |

The instruction reduction repeats. The initial -4.83% c32/p32 paired RPS median
does not repeat, but paired differences range from -11.50% to +20.05%.
For c100/p100 they range from -3.48% to +3.03%. Throughput improvement is not
established. Independently computed RPS medians are 688,638 base / 665,117 final
for c32/p32 and 957,441 base / 948,719 final for c100/p100; their ratios differ
from the medians of paired changes in the table. All rows are preserved so that
neither aggregation nor run order is hidden.

The separate perf-instrumented paired RPS changes were -6.43%/-0.51%; they are
not used as ordinary throughput results. All 32 repeat runs had zero request/
connect errors, only HTTP 200 responses, exactly 3 million requests and latency
samples, and no unresolved requests. Raw repeat artifacts are under
`measurements/wsl-repeat-throughput/` and `measurements/wsl-repeat-counters/`.

## Validation

- HTTP/2 tests: 145 passed, including the new test that disables/enables Status
  events across separate HEADERS/DATA receives and verifies End retains 200.
- E2E: 119 passed, including HTTP/2 TLS/body/header cases and request tracing.
- All-target clippy with `-D warnings`, formatting and diff checks passed.
- Both independent retained candidates passed the original 144 HTTP/2 tests.

Per-run request counts, errors, counters, timing data and binary hashes are in
`http2-user-instructions.json`. Local scripts, binaries, discarded source
snapshots and logs remain under
`/home/hatoo/workspace/shb-h2-usercpu/measurements/`; native raw runs remain under
`/home/hatoo/shb-native-h2-usercpu/`.
