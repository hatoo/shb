# Avoid redundant clock reads

Baseline: d5337dd (#133). Release fat LTO, default features, same worktree and toolchain for both binaries.

## Changes

- Initialize HTTP/1 request_start with Instant::ZERO while unsent; mark_sent still acquires the actual send timestamp.
- Return from Traced::trace_clear before acquiring a timestamp when there are no records to clear. Successful completions already removed their records.
- In FixedRate::ready, use one fresh timestamp for expiry and scheduled-arrival checks. This removes one clock read on the normal eligible path of duration-based rate runs. Each readiness check still reads a fresh clock; no loop-wide cache is used.

Ordinary unpaced/untraced HTTP/1 still acquires send and completion timestamps separately. Its steady-state clock count is unchanged. Constructor placeholders save one read per connection. Successful traced HTTP/1 requests save one empty-clear read each.

## Validation

Unit tests: 754 passed, 2 existing ignored. E2E: 119 passed. fmt, clippy(all targets, -D warnings), and diff checks passed. The added regression covers empty trace clearing around completed requests and nonempty timeout clearing; existing E2E covers rate scheduling and request traces across protocols.

## Measurements

hfast, t1/c64. WSL server CPU2/client CPU8; native server CPU0/client CPU2. plain and trace use 500k successful requests per run. trace exports Parquet after the benchmark interval. rate uses 3s at target 2M requests/s and drain 0s, intentionally above capacity. Five alternating throughput pairs and three separate perf counter pairs. All runs have zero request/connect errors and matching sample/success counts.

Whole-process CPU counters include setup, teardown, reports and Parquet export. Counters are normalized per completed request, including variable counts in rate mode. RPS uses the benchmark interval, excluding trace export.

| Environment | Mode | RPS | User instructions/request | User cycles/request |
|---|---|---:|---:|---:|
| WSL | plain | +1.78% | -0.39% | -1.67% |
| WSL | trace | +3.66% | -1.94% | -14.02% |
| WSL | rate | +3.38% | +0.11% | -6.60% |
| Native | plain | -0.31% | -0.01% | -0.73% |
| Native | trace | +0.94% | -1.49% | -2.72% |
| Native | rate | -0.46% | -0.83% | -4.59% |

Entries are medians of paired changes. WSL plain RPS varied substantially despite no meaningful steady-state change, so the full WSL improvement cannot be attributed to this patch. Native trace has a small throughput improvement; native rate RPS remains mixed despite fewer clock reads and lower user cycles. No general normal-mode RPS gain is claimed. OS user seconds remain noisy, and native thermal/frequency drift remains a limitation.

Per-run rows, counter output and binary hashes are in clock-reads.json. Raw scripts, reports and Parquet files remain in measurements/ in the shb-clock-reads worktree; native originals are in /home/hatoo/shb-native-clock-reads/. No measurements overlapped compilation/testing on the same machine.
