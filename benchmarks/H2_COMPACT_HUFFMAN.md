# C491: compact Huffman validation candidate

Status: **AWAITING_PERFORMANCE_VALIDATION**. This branch is experimental;
no end-to-end throughput improvement is claimed. Baseline: shb
`0d841777780b49de19da49fce31acb322ced8749` (merged correctness PR86).

The ignored-string validator merges equivalent symbol-insensitive Huffman
subtrees at compile time. Matching children and padding acceptance reduce 257
states to 51, allowing one u8 transition per byte instead of two u16 nibble
transitions. Root and absorbing EOS remain distinct. Complete-tree assertions,
EOS errors, padding checks and every input byte are preserved. There is no
runtime initialization, allocation or additional per-connection state.

The shared table grows from 8,482 to 13,107 bytes (+4,625). A compact nibble-only
alternative needs 867 bytes but barely changes instruction counts. The byte
design is retained for further validation; its larger table remains a cache
footprint tradeoff.

## Deterministic resource evidence

Release builds with fat LTO and one codegen unit, Rust 1.100.0, separate Cargo
targets and immutable binaries. Whole-response cycles include 64 connections
and 6,400 short or 640 long responses, each with status 200, content-length 13
and a complete 13-byte DATA body. Two reversed process orders; allocation and
instruction binaries are separate.

| Workload | Instruction change vs own baseline |
|---|---:|
| Static fields | +0.194% |
| Raw fields | +0.448% |
| Small Huffman fields | -13.911% |
| Small Huffman plus CONTINUATION | -12.378% |
| Byte-fragmented Huffman | -2.211% |
| Long Huffman | -33.206% |
| Long raw fields | -0.011% |
| Diverse ASCII/obs-text Huffman | -36.045% |

All 96 resource processes preserve input bytes, output hashes, completions,
allocation calls, requested and retained bytes, and post-drop live bytes.
Connection remains 208 bytes. Callgrind cache simulation (32 KiB, 8-way I1/D1;
8 MiB, 16-way LL; 64-byte lines) records the cost: small-field D1 misses
7,295 → 7,550; diverse-field misses 10,747 → 16,336. These are simulated counts,
not hardware counters or RSS measurements. The final compile-time complete-tree
assertion is the only post-resource source change; the final release binary's
generated table is byte-identical to the measured probe.

## Correctness

Debug and release: 681 unit and 84 end-to-end passes per profile; two existing
external opt-ins remain ignored. Format, strict all-target Clippy and Rust 1.91
pass. Two added tests cover all 65,792 original-state/byte equivalences
(including acceptance and distinct EOS) and EOS/error classification. Existing
independent python-hpack exhaustive short-string and random long-string oracles
and every code pair pass.

Actual TCP/TLS peers: 88 cases per debug/release profile, 54 valid samples and
210 expected errors each. Final frozen release independently repeats all 88
cases. Existing finalization (148 cases), frame-size (100 cases) and duration
drain (3,856 samples) pass with exact ledgers. Fixed hfast/xdp H1/H2/H3 native
guards: 24 processes, 20,925,193 shb and 23,957,230 xdp samples, 8,005 explicit
unresolved shb duration budgets, zero unexpected errors or drops. Physical
client CPUs 17/19 versus server CPUs 0/2/4/6; 1/2 queues, four server workers,
WSL/veth SKB/copy, offloads disabled, fresh namespaces.

## Throughput gate

New isolated hfast `8629036` response fixtures expose fixed 48/747-byte encoded
Huffman blocks with 32/1,024-byte values. The 13-byte body and all DATA/credit
behavior are preserved. Independent hyper-h2 verifies 512 responses in 16 cases
across one/two server workers, zero/default table size, partial credit and final
PING-fenced drain. The shared runner and main checkouts are unchanged.

Three predeclared identical-binary pairs use the 747-byte fixture, one client
worker, 64 connections, 32 streams, batch-linger 1, normal latency collection
and ten-second samples, with separate warmups and alternating labels. Paired
differences: −3.3831%, −0.0293%, −0.5801% (median −0.5801%). The first pair violates
the 3% per-pair gate (median limit 1.5%). The campaign stopped before candidate
timing, with no retry, threshold reduction, PR or merge. This does not establish
a candidate regression.

Remaining verification: a stable environment, the same frozen own-baseline and
candidate against the same fixed Huffman peer, primary and independent repeated
comparisons with passing controls, exact errors/samples/drain, and gains
exceeding uncertainty (default 3%). Preserve the static/raw costs and cache
tradeoff. Detailed local evidence and reproduction scripts are retained under
`shb/optimization-results/c491-h2-compact-huffman-20261204/` in the shared workspace.
