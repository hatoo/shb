# Shared compact Huffman validator (C496)

Status: **AWAITING_PERFORMANCE_VALIDATION**. This is an experimental resource
optimization, without a verified throughput or latency improvement. Baseline:
`981b21684f3896fe7845e7a002c205336fef5c41`, including required QPACK validation.
The earlier H2-only C491 experiment is a design reference, not the baseline.

Ignored HPACK/QPACK strings need validation but no decoded symbols. Compile-time
subtree merging reduces 257 states to 51, retaining padding acceptance and the
distinct absorbing EOS state. One byte transition replaces two nibble transitions.
There is no initialization work, allocation, additional connection state, or
change to numeric decoding, public visibility, error strings, or callers.
Attribution to xdp-http and the earlier construction is retained in the source.

The single emitted shared table grows from 8,482 to 13,107 bytes (+4,625).
Both production and resource binaries were checked for exactly one table.

## Correctness

- Debug and release each pass 687 unit tests and 84 end-to-end tests; two
  unrelated external opt-ins remain ignored. Format, strict all-target Clippy,
  and Rust 1.91 checks pass.
- Two new tests cover all 65,792 original state/byte transitions, acceptance,
  EOS identity, and EOS versus incomplete-padding error classification.
  Existing code-pair, padding-boundary and independent hpack corpus tests pass.
  An independent python-hpack 4.2.0 rerun matches the stored short/long oracles.
- In each profile, 88 TCP/TLS H2 cases reconcile 54 samples and 210 expected
  errors; 56 aioquic QPACK cases reconcile 252 samples and 420 expected errors.
  These include malformed strings, long/fragmented fields, trailers and resets.
- Release H2/H3 finalization, duration drain, status-name, critical-stream and
  response-recovery peers pass. The duration drain reconciles 4,006 samples.
  Five Python test modules pass 28 tests.
- Forty native guard processes cover H1/H2/H3 and two frozen H3 Huffman fixtures
  with one/two workers: 27,824,576 shb samples, 32,941,205 fixed-xdp samples,
  11,497 explicit unresolved shb duration budgets, zero unexpected errors/drops.

## Complete-parser resource comparison

Separate allocation and instruction binaries use the same release/fat-LTO/
one-codegen-unit settings and allocator. Eighty processes run in reversed AB/BA
order through the production ResponseReader feed/status/complete/drop cycle,
with 64 live readers. Inputs, completion hashes, allocations, requested/retained
bytes and final live allocations match. ResponseReader remains 64 bytes.

| Workload | Responses per process | Software instruction change | Allocations, both |
|---|---:|---:|---:|
| Static | 6,400 | -0.487% | 1 |
| Raw literals | 6,400 | -0.670% | 1 |
| Small Huffman | 6,400 | -9.673% | 1 |
| Split small response | 6,400 | -6.242% | 12,801 |
| Byte-fragmented response | 6,400 | -1.069% | 19,201 |
| Long Huffman | 640 | -36.723% | 1 |
| Long raw control | 640 | -0.356% | 1 |
| Varied valid Huffman | 640 | -36.269% | 1 |
| Frozen small H3 fixture | 6,400 | -10.146% | 1 |
| Frozen bounded H3 fixture | 6,400 | -30.605% | 1 |

Eight additional reversed Callgrind cache-model runs use 32KiB/8-way/64-byte
I1/D1 and 8MiB/16-way/64-byte LL. Long-field D1 read misses are 48,202 → 44,142;
varied-field misses are 2,783–2,784 → 2,836. This model does not measure hardware
cache misses, CPU cycles, RSS, kernel work, throughput or latency. Whole-process
instruction counts include setup and layout effects, including raw controls.

## Actual worker exposure and limits

Frozen response-only hfast fixtures based on `8629036` emit 42/244 wire bytes,
including 14/214 Huffman bytes. Their independent aioquic wire/credit verification
is retained in C495; binary and wire hashes were rechecked before reuse.
A separate instrumented candidate records 9,064,337 calls across eight native
shb processes, exactly one call per completed response and 777,883,918 encoded
bytes. All samples and 3,196 unresolved budgets reconcile, with no unexpected
errors; eight fixed-xdp controls also pass. This observer is never a timing binary.
The fixture size remains below hfast's existing u8 response-recovery limit.

All native runs use fresh WSL/veth namespaces, generic/SKB XDP and copy mode,
disabled offloads, client physical CPUs 17/19, disjoint server CPUs 0/2/4/6,
four server workers and one/two AF_XDP queues. xdp default `99e2161` and hfast
default `8629036` are fixed counterparts. Explicit binary paths exercise this
candidate; the installed shared smoke entry point cannot select it.

C491 H2 and C495 H3 identical-binary controls already failed in WSL. No unchanged
control campaign, affinity sweep or acceptance timing was repeated. These native
runs establish accounting and exposure only. A stable environment, passing
controls, repeated own-baseline primary and independent throughput/latency
confirmation remain required before a performance PR or merge.

Local commands, source/binary/wire hashes, immutable binaries, full ledgers and
raw resource counts are retained under
`optimization-results/c496-shared-huffman-20261204/`; large artifacts are not
committed. Main checkouts, the shared runner and earlier candidates are preserved.
