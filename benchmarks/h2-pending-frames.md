# Retained HTTP/2 frame parser replay

Baseline: `80979b2022975d9d3fb116e4361764d947e9a8d0` (#254).
The pending receive buffer contains at most the prefix of one frame. When its
nine-byte header is already present on entry to `feed`, the earlier `run`
has passed the preface and local frame-size checks, and an incomplete unpadded
DATA frame would have entered `data_tail` rather than this buffer. The prior
code reparsed that same header before and after every addition to the buffer.
The candidate appends only the bytes needed, returns without dispatch while the
payload is incomplete, and invokes the existing frame parser when it is whole.
A split header still takes the old early validation path; for that path the
second parse can be skipped only while the length remains incomplete.
No additional stored state or allocation, no change to HPACK, flow credit,
error ordering, completion timestamp or the DATA tail fast path.

## Replay

The fixture compiles actual production connection, HPACK, ring, timestamp
and status modules for both source revisions, with mimalloc and fat LTO, then
feeds the same HTTP/2 response sequence to the actual connection. The timed
region includes only `feed` and the identical completion sink, not frame
construction or stream admission. Each replay checks all completion IDs,
statuses, the exact count and an accumulated digest. CPU time is measured with
Linux's thread CPU clock; client pinned to CPU 6. Rust 1.101.0, x86-64 Dot VM,
no concurrent build during the replay. Warmup pair excluded; balanced,
randomized process order; six pairs (scale 4) and eight reverse-start pairs
(scale 8). A/A uses the identical baseline and same schedule.

```sh
python benchmarks/compare-h2-pending-replay.py 80979b2022975d9d3fb116e4361764d947e9a8d0 --candidate working --pairs 6 --scale 4 --seed 124
python benchmarks/compare-h2-pending-replay.py 80979b2022975d9d3fb116e4361764d947e9a8d0 --candidate working --pairs 8 --scale 8 --seed 521 --reverse
python benchmarks/compare-h2-pending-replay.py 80979b2022975d9d3fb116e4361764d947e9a8d0 --candidate 80979b2022975d9d3fb116e4361764d947e9a8d0 --pairs 8 --scale 8 --seed 521 --reverse
```

Observed paired median CPU change (negative is faster) for V8, all retained
source logic in this patch:

| Response | Receive chunk | Primary | Confirmation |
|---|---:|---:|---:|
| 8 KiB literal header | 127 B | -68.55% | -72.99% |
| 8 KiB literal header | 1024 B | -35.57% | -38.08% |
| 8 KiB literal header | 4096 B | -11.72% | +1.49% |
| 8 KiB padded DATA | 127 B | -73.46% | -71.75% |
| 8 KiB padded DATA | 1024 B | -35.08% | -37.41% |
| Mixed headers | 1024 B | -9.17% | -13.28% |
| Minimal HEADERS | 16 KiB | +1.37% | -0.45% |
| Minimal HEADERS | 127 B | -2.55% | +3.07% |
| HEADERS + DATA pair | 16 KiB | +2.71% | +0.30% |
| HEADERS + DATA pair | 127 B | +1.70% | +2.06% |
| Unpadded DATA | 127 B | -7.71% | +4.11% |
| Unpadded DATA | 4096 B | +8.87% | +3.28% |

Every measured pair is faster for the large header and padded DATA at 127
and 1024 bytes. The ordinary/large-chunk cases vary; no general parsing gain
is claimed for them. Some same-binary comparisons are highly variable, e.g.
unpadded DATA at 4096 B has -19.15% and +9.24% medians for the two A/A series.
Mixed header A/A is -9.22% / -7.11%, so mixed gain alone is not conclusive.

Eight variants were screened:
V1 skip only the redundant second parse; V2 additionally skip the first parse
when a retained header is complete; V3/4/5 move V2/V1/original pending logic to
an out-of-line helper; V6/7 skip intermediate receive copying of Vec metadata
via an early accumulate branch; V8 split the complete and partial header paths,
append into the original buffer until full. V2 was faster on fragmented data
but the longer ordinary 16 KiB replay was 12.10% slower. V8 preserved the
ordinary and paired paths in confirmation and was selected. Raw screen, V2,
V8 and A/A results are in `h2-pending-replay-results.jsonl`.

## Native traffic controls

Build baseline and candidate with the *same* invocation and freeze both
binaries plus all peers:

```sh
cargo build --locked --release --no-default-features --features mimalloc --bin shb --example h3-header-peer
rustc --edition=2024 -O benchmarks/h2-pending-peer.rs -o /tmp/h2-pending-peer
python benchmarks/compare-h2-pending-traffic.py BASE CAND /tmp/h2-pending-peer --pairs 4 --seed 124
python benchmarks/compare-h2-pending-traffic.py BASE CAND /tmp/h2-pending-peer --pairs 4 --scale 2 --reverse --seed 521
python benchmarks/compare-h2-pending-traffic.py BASE BASE /tmp/h2-pending-peer --pairs 4 --scale 2 --reverse --seed 521
python benchmarks/compare-h2-pending-traffic.py BASE CAND /tmp/h2-pending-peer --pairs 8 --scale 3 --reverse --seed 991 --cases headers chunked padded padded-chunked
python benchmarks/compare-h2-pending-traffic.py BASE BASE /tmp/h2-pending-peer --pairs 8 --scale 3 --reverse --seed 991 --cases headers chunked padded padded-chunked
python benchmarks/compare-h2-pending-traffic.py BASE CAND /tmp/h2-pending-peer --pairs 8 --scale 8 --seed 1717 --cases padded-chunked
python benchmarks/compare-h2-pending-traffic.py BASE BASE /tmp/h2-pending-peer --pairs 8 --scale 8 --seed 1717 --cases padded-chunked
```

Fixed h2c peer independently validates client preface, settings, ascending
stream IDs, exact repeated request block, response count, settings ACK and
shutdown. The client report must have exactly the expected received wire bytes,
all status 200, all expected latency samples, and no error or unresolved budget.
Peer at CPU 0 (verified process affinity), client at CPU 6; 128 streams, one
connection, one worker, peer chunks sent in 1024-byte writes where specified.
TCP can coalesce writes; they are not assumed to equal read boundaries.
Client CPU is measured from child rusage before reaping the peer; RPS is from the
client report. The two initial series showed noise and some apparent reductions
in RPS or increases in CPU. Longer randomized results:

| Case | A/B RPS | A/B CPU | Same-condition A/A RPS | Same-condition A/A CPU |
|---|---:|---:|---:|---:|
| 8 KiB HEADERS | -0.03% | -1.26% | +2.78% | -2.60% |
| 8 KiB HEADERS / 1024 writes | +1.73% | -4.50% | +4.15% | -0.12% |
| Padded DATA | -2.71% | -3.25% | -1.02% | +0.11% |
| Padded DATA / 1024 writes | -0.84% | +7.21% | -3.17% | -6.83% |
| Padded DATA / 1024 writes, 8x count | -2.05% | +0.65% | -2.14% | +2.18% |

The extra 8x run resolves the apparent padded/chunked CPU difference; the
header case did not reproduce initial 4–8% RPS reductions at triple count.
Ordinary minimal H2 showed +8.39%/-5.94% RPS and +0.15%/+7.87% CPU in short
series, but a separate unchanged-settings peer yielded +1.21% RPS/+1.42% CPU.
Independent H1 and Quinn H3 controls (same exact request, wire and report
ledgers) showed H1 +0.96% RPS/-4.63% CPU; H3 plain1 +2.00%/+1.68%, plain8
+3.51%/-5.75%, body4k +8.99%/+4.09%. These are controls, not improvements
attributed to this H2 parser change. This VM's loopback throughput is variable.
No sustained meaningful regression was established, and no native RPS
improvement is claimed. The measured gain is CPU cost of repeated fragmented
frame parsing only, not a claim about io_uring performance.

All per-pair exact accounting, CPU, RPS, latency and wire observations are
retained in `h2-pending-traffic-primary.jsonl`,
`h2-pending-traffic-long.jsonl`, and `h2-pending-protocol-controls.jsonl`.

An independent run of the checked-in build/replay script on the final source
(seed 817, scale 8, six reverse-start pairs) reproduced the gains: long header
127/1024 B -73.70%/-37.29%, padded DATA -74.39%/-32.09%, ordinary -5.58%,
paired +2.29%, unpadded DATA 127 B -3.84%.

## Correctness

The new Rust test fragments a SETTINGS, dynamic-index response HEADERS and
CONTINUATION, padded DATA, dynamic status reference and PING at every fixed
fragment width, inserts empty receives, and checks exact events, credit,
ACKs, pending state and early frame-size/preface errors at each header split.
The existing reference, stream lifetime, continuation, budget and finalization
tests remain unchanged. Local debug/release polling each passed 801 unit +
121 integration tests (two existing ignored). Default all-target build check,
strict Clippy, format and diff checks passed. The independent hyper-h2 4.3.0
wire checks against the frozen polling candidate passed 100 frame-size
cases and 148 finalization cases across TCP/TLS and one/two workers; their
four and eight fixture unit tests also passed. Actual default Linux io_uring
validation is performed by CI. The initial added test used dynamic index 63
for the sole entry instead of 62; the fixture was corrected and both full
suites then passed. No production test or assertion was weakened.

A disposable, untimed observer increased two atomic counters at entry to
the retained-complete-header branch and at its incomplete-payload return,
printing only powers of two. Four independent 8192-request native trials
passed exact wire/response/status/sample/budget checks. Lower bounds on
branch entries / still-incomplete returns: large headers (bulk) 4096/0,
large headers (1024 writes) 8192/4096, padded DATA (bulk) 4096/1,
padded DATA (1024 writes) 8192/4096. These are lower bounds from the
observer prints, not exact event counts. This confirms the target branch is
exercised by real loopback traffic; no timing from this instrumented binary
was used. The observer was removed before publishing.

The post-observer rebuild with the exact final source and identical invocation
reproduced the tested candidate binary SHA-256
`8e6b70a0f8a4c3936f41c7df1935aca06c80371ae162e0f059bbae616be2d088`
(baseline `ff8bbd49182280485ad35fd73a8f6f100d1668c9ff599e83cdb64609422ebcc7`).
