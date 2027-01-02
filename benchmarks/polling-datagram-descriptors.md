# Linux polling UDP receive descriptors

Base: `cdfc35c09904cdea70c16c0aad44942c9868be2d`. Linux x86-64 cloud VM,
Rust 1.101.0, fat LTO, one codegen unit, mimalloc, polling only
(`--no-default-features --features mimalloc`). Identical release builds
(`--bin shb --example h3-header-peer`). CLI SHA-256:

- Base: `4a1ca659323b54fc0a4fd4b2e6693ab8d52c082c6383021bf515afa978b1c7f9`
- Candidate: `9b2d9661a9e865dd335eabbf7ac0fcc47ce9555ab33ab74ebcc84084f1347afc`

A Linux polling worker uses `recvmmsg` with up to eight distinct receive
buffers. Reuse the small boxed descriptor array after its first datagram
receive. The constant vector count is initialized once. Each syscall gets
fresh payload, control and iovec pointers; the ancillary capacity and name
length are reset every time. The kernel writes the length and flags for each
returned message, and only those entries are read. No buffer pointer is reused
or accessed after its syscall. Kernel batching, fairness, GRO boundaries,
timeouts, bytes, flags and CQE accounting are unchanged. TCP-only workers
never allocate the datagram batch.

## Exposure and isolated measurement

Counting preload, independent Quinn peer and exact request/response ledgers:
at c8/p8, the unmodified client offered eight descriptors per receive attempt,
about 1.36 attempts per request, 81% returning EAGAIN/EINTR. At c1/p64
it was only 0.077 attempts/request. A separate 131,072-request observation of
c32/p1 showed about 2.04 attempts/request with two offered descriptors and
essentially no empty calls. The c8/p8 counts vary with scheduling (base 1.14,
candidate 1.21 attempts/request in that separate observation). These are
instrumented counts, **not** timing measurements or evidence of fewer syscalls.

The replay extracts the actual production receive routine and uses the same
libc rlib. The candidate lazily creates the same boxed descriptor storage
as the worker. The separate opaque C stub returns zero instead of calling the
kernel: this isolates descriptor preparation plus the empty-return path,
not the cost of the real receive syscall. Twenty million attempts per run;
six balanced triplets (all launch orders, two identical baseline launches
per candidate), CPU 6, independent reversed confirmation CPU 8. Changes
compare the candidate to the geometric mean of its two nearby baselines.

| Offered descriptors | Isolated CPU primary / confirmation | Median ns saved per attempt | Baseline placebo A/A |
|---|---:|---:|---:|
| 8 | -20.67% / -33.69% | 5.81 / 10.62 | -16.22% / -0.13% |
| 2 | -37.14% / -41.45% | 7.34 / 8.82 | -6.33% / -5.39% |

The real UDP replay includes kernel calls, sender work for nonempty cases,
and exact payload/prefix checks. Eight-descriptor EAGAIN CPU changes
were +0.99% / -3.36% (placebo +5.03% / +6.18%); one-datagram -5.73% in
one series (placebo -2.75%); eight-datagram burst +4.75% (placebo -10.25%)
and +0.31% in a doubled alternate-core confirmation (placebo -2.30%).
There is no established improvement or regression in the total kernel-call
replay. The isolated setup reduction is the claimed result.

## Native polling traffic controls

Native independent Quinn/TCP peers; exact responses, status counts, zero
request/connect errors, latency sample counts and request budget. For
triplets, every block includes two baseline runs; A/A exposes drift on this
VM. H3 plain8 target is 524,288 requests per run; other regular controls
use 262,144 H1/H3 requests or 524,288 H2 requests. Client pinned to CPU 6,
reversed control series CPU 8; peers pinned to their specified other CPUs.

| Workload | RPS change | Total client CPU change | Placebo RPS / CPU |
|---|---:|---:|---:|
| H3 c8/p8 plain CPU6 | +0.53% | -1.47% | +0.54% / +0.49% |
| H3 c8/p8 plain CPU8 | -5.05% | +1.45% | -5.63% / +3.74% |
| H3 c8/p8 padded | +7.61% | -4.91% | -0.39% / +3.35% |
| H3 c1/p64 | +4.10% | -8.40% | +1.30% / -4.36% |
| H3 c32/p1 | +0.38% | -0.38% | -1.17% / +0.39% |
| H1 c64 CPU6 | +3.99% | -1.43% | +9.56% / -5.02% |
| H1 c64 CPU8 | +3.27% | -5.22% | +8.39% / -5.25% |
| H2 c1/p128 CPU6 | -2.23% | +3.13% | +3.05% / +0.16% |
| H2 c1/p128 CPU8 | +1.24% | -7.76% | -1.31% / +4.69% |

H1/H2 user/system components are noisy (including in A/A); the total CPU
and RPS adverse signal in the first H2 series was not reproduced in the
independent reverse series. An additional exact H3 c8/p8 16-KiB response
DATA workload (4,096 requests, three alternating pairs) measured -0.63%
RPS / -9.50% total client CPU, mixed pair CPU values. No general RPS or
io_uring performance claim. All series including the less favorable pairs
are retained in the compressed evidence.

## Reproduction

Use two source trees, immutable binaries from identical release builds,
and the same independently built peer. `LIBC_RLIB` is the matching release
libc rlib. No compile or other benchmarks overlap measurements.

```sh
python3 benchmarks/build-polling-datagram-replay.py BASE_TREE CAND_TREE LIBC_RLIB REPLAY
python3 benchmarks/compare-polling-datagram-replay.py REPLAY/stub-base REPLAY/stub-cand --scale 10 --cases empty8 empty2
python3 benchmarks/compare-polling-datagram-replay.py REPLAY/stub-base REPLAY/stub-cand --scale 10 --cases empty8 empty2 --cpu 8 --reverse --seed 723
python3 benchmarks/compare-polling-datagram-replay.py REPLAY/native-base REPLAY/native-cand --scale 2 --cases empty8 one8 burst8
python3 benchmarks/compare-polling-datagram-replay.py REPLAY/native-base REPLAY/native-cand --scale 4 --cases empty8 --cpu 8 --reverse --seed 723
python3 benchmarks/compare-polling-datagram-replay.py REPLAY/native-base REPLAY/native-cand --scale 4 --cases burst8 --cpu 8 --reverse --seed 771
python3 benchmarks/compare-quic-padding-traffic.py BASE CAND H3_PEER --triplets --pairs 6 --scale 2 --cases plain8 --seed 124 --client-cpu 6
python3 benchmarks/compare-quic-padding-traffic.py BASE CAND H3_PEER --triplets --pairs 6 --scale 2 --cases plain8 --seed 723 --reverse --client-cpu 8
python3 benchmarks/compare-quic-padding-traffic.py BASE CAND H3_PEER --triplets --pairs 6 --cases pad8 plain1 plain32 --seed 927
python3 benchmarks/compare-quic-padding-traffic.py BASE CAND H3_PEER --pairs 3 --requests 4096 --body-bytes 16384 --cases plain8 --seed 412
python3 benchmarks/compare-quic-padding-controls.py BASE CAND H1_PEER H2_PEER --triplets --pairs 6 --seed 124 --client-cpu 6
python3 benchmarks/compare-quic-padding-controls.py BASE CAND H1_PEER H2_PEER --triplets --pairs 6 --seed 723 --reverse --client-cpu 8
cc -shared -fPIC -O2 benchmarks/polling-datagram-count.c -o count.so -ldl
python3 benchmarks/compare-quic-padding-traffic.py BASE CAND H3_PEER --pairs 1 --requests 131072 --cases plain8 plain32 --recv-count count.so
```

The release replay/peer binary hashes are recorded in the per-series JSONL
metadata, and the replay source/compiler fingerprints in `replay-build.json`. Unpack `polling-datagram-descriptors/*.jsonl.gz`
with `gzip -dc`. Exposure logs retain counts and accounting, not instrumented
timings. CPU is process CPU for native traffic, thread CPU for the isolated
and kernel replay.

## Validation

Local debug polling suite: 815 unit and 121 integration tests passed, two
existing ignored. The new test exercises reuse across an empty receive,
ancillary-data capacity reset, a truncated datagram, and the following normal
datagram with changed slots/count. Existing UDP boundary/fairness tests passed.

Release polling suite: 815 unit and 121 integration tests passed, with two
existing ignored. After a test-only portability cast cleanup requested by
Clippy, the new regression test passed in both debug and release.
Default-feature `cargo check --locked --all-targets`, strict
`cargo clippy --locked --all-targets -- -D warnings`, formatting and diff
checks passed. This VM does not permit io_uring setup, so runtime io_uring
validation remains with the Linux CI jobs.
