# Complete HEADERS responses without expanding request batches

Baseline: `2db4aa660ed0ae063b8064e11aa02e2fd1c5464f` (#256).

HTTP/2 already remembers the common initial state of a batch of requests whose
body bytes have all been queued. An ordered HEADERS + final DATA pair can
finish a request in that batch directly. A response ending in HEADERS,
however, previously expanded every surviving request into individual
stream state before applying the final status and removing the stream. A
HEAD/204 response and an ordinary empty-body response do not need that copy.

The new path only handles complete HEADERS carrying END_STREAM, after the
existing stream ID, size, padding and priority checks. It uses the same
decoder exactly once, preserves the table even for unusual streams, and
consumes the first batch member only for an unambiguous final status.
Non-final, malformed, duplicate, out-of-order and trailer cases continue
through ordinary header application. CONTINUATION, response body handling,
flow credit, GOAWAY and the existing HEADERS + DATA fast path are unchanged.
The original batch start time and status/completion event order are retained.

## Diagnosis and methods

On the x86-64 Dot VM (Rust 1.101.0, mimalloc, release fat LTO, one codegen
unit, polling backend), a disposable 1ms SIGPROF sampler on the executable
captured two native h2c runs of 3,145,728 minimal HEADERS-only requests each.
The paired samples attributed to `OpenStreams::individual` (8/8),
`apply_headers` (5/10), `complete_response` (9/15) and `Connection::run`
(8/18) were a visible userspace cost, among 179/196 total samples.
Other shared-library and syscall-return addresses are not identified by
this sampler. Instrumented runs checked exact independent peer counts but
are **not** benchmark timings.

The production-parser fixture in `h2-pending-replay.rs` builds both sources
from the same locked dependencies, generates identical wire frames and
counts completion IDs, status and digest. Each process times thread CPU
inside parser feed (excluding workload setup). The comparison runs one
warmup pair followed by eight ordered-randomized pairs. Both series are
independent process runs with reversed starting order in the second;
a matching identical-binary A/A series estimates layout-independent VM
noise.

Native traffic uses the independent h2c peer in `h2-pending-peer.rs`,
which checks the consecutive client stream IDs, invariant request headers,
SETTINGS acknowledgements, and exact response count. The client is checked
for success/status/budget/sample counts and exact received wire bytes.
Client CPU is user + system CPU, not the peer's CPU. Peers use CPU 0 and
the client CPU 6. Longer and identical-binary comparisons distinguish
host noise from a possible regression. The VM cannot run io_uring_setup
(EPERM); this is not evidence about io_uring throughput.

## Production parser replay

Median changes in thread CPU time; negative is faster.

| Workload | Primary | Independent | A/A |
|---|---:|---:|---:|
| HEADERS-only, complete cohort | -45.92% | -51.24% | +1.35% |
| HEADERS-only, 127-byte fragments | -36.32% | -34.84% | +13.91% |
| HEADERS-only, 10-byte receives | -38.10% | -36.72% | +2.90% |
| Alternating HEADERS-only / HEADERS + DATA | -44.06% | -43.86% | -3.75% |
| Alternating, 127-byte fragments | -9.79% | -4.93% | +5.21% |
| Mixed long and short HEADERS | -32.16% | -41.65% | +6.72% |
| Long HEADERS, 127-byte fragments | +1.82% | +3.89% | -3.69% |
| Long HEADERS, 1024-byte fragments | -6.00% | -6.78% | +8.28% |
| Long HEADERS, 4096-byte fragments | -10.79% | -1.31% | -1.87% |
| Padded DATA, 127-byte fragments | +4.93% | +5.93% | -0.89% |
| Padded DATA, 1024-byte fragments | +6.14% | +1.46% | -1.29% |
| HEADERS + DATA pair | +0.12% | -12.94% | -1.91% |
| HEADERS + DATA, 127-byte fragments | -3.46% | +1.23% | +4.83% |
| Unpadded DATA, 127-byte fragments | +2.97% | +0.18% | -3.22% |
| Unpadded DATA, 4096-byte fragments | +12.77% | +2.83% | +19.51% |

The target ordinary and fragmented HEADERS-only cases improved in 15/16,
15/16 and 16/16 respective pairs. Alternating and mixed complete responses
improved in 16/16 pairs. Other workloads were noisier; in particular,
short-fragment padded DATA had a small local adverse signal. Native guards
are necessary, not just the isolated parser result.

## Exact native H2 traffic

Changes below are paired medians (request throughput / client CPU).
The original target H2 results are smaller than A/A variation, so
**the claim is parser CPU reduction, not a measured increase in application
RPS or a reduction in total CPU/request**. The long-body and pair guards
also have variable CPU and throughput. In the independent large-header
series CPU increased in all six pairs, but this did not reproduce at the
larger sample size. There is no claim of performance equivalence.

| Workload | Primary | Independent | A/A | Long | Long A/A |
|---|---:|---:|---:|---:|---:|
| HEADERS-only | +3.55/-3.81 | +5.26/-6.16 | +7.23/-6.95 | +2.20/-4.27 | +6.32/-5.64 |
| Alternating | +4.82/-0.80 | -1.93/+1.03 | +1.05/+0.74 | — | — |
| HEADERS + DATA pair | +1.11/+1.87 | -2.73/+1.05 | -0.10/-7.47 | -3.31/+4.91 | -5.18/+1.68 |
| Long HEADERS | +4.26/-0.04 | -4.71/+7.03 | -2.24/-0.49 | -2.25/+0.64 | +0.98/-2.44 |
| Padded DATA, chunked | -1.67/+0.05 | -4.37/+0.97 | +2.75/+1.53 | +1.55/+1.08 | -7.42/+4.13 |
| Unpadded DATA, chunked | -1.42/+0.26 | +5.44/-8.94 | +3.08/-0.53 | +1.38/+1.97 | +4.61/-1.39 |

The pair CPU median was modestly adverse across all three candidate series,
while the long pair RPS change was smaller than A/A noise. These are guards,
not proof that all other traffic is faster.

## Reproduce

Use a clean current checkout. Freeze exact baseline and candidate shb
binaries with the same command:

```sh
cargo build --locked --release --no-default-features --features mimalloc \
  --bin shb --example h3-header-peer
rustc --edition=2024 -O benchmarks/h2-pending-peer.rs -o /tmp/h2-peer

base=2db4aa660ed0ae063b8064e11aa02e2fd1c5464f
python benchmarks/compare-h2-pending-replay.py "$base" --pairs 8 --scale 4 --seed 124
python benchmarks/compare-h2-pending-replay.py "$base" --pairs 8 --scale 6 --reverse --seed 521
python benchmarks/compare-h2-pending-replay.py "$base" --candidate "$base" --pairs 8 --scale 4 --seed 124

python benchmarks/compare-h2-pending-traffic.py BASE CAND /tmp/h2-peer \
  --pairs 6 --scale 3 --seed 124 --cases ordinary mixed pair headers padded-chunked data-chunked
python benchmarks/compare-h2-pending-traffic.py BASE CAND /tmp/h2-peer \
  --pairs 6 --scale 4 --reverse --seed 521 --cases ordinary mixed pair headers padded-chunked data-chunked
python benchmarks/compare-h2-pending-traffic.py BASE BASE /tmp/h2-peer \
  --pairs 6 --scale 3 --seed 124 --cases ordinary mixed pair headers padded-chunked data-chunked
python benchmarks/compare-h2-pending-traffic.py BASE CAND /tmp/h2-peer \
  --pairs 8 --scale 8 --reverse --seed 991 --cases ordinary headers pair padded-chunked data-chunked
python benchmarks/compare-h2-pending-traffic.py BASE BASE /tmp/h2-peer \
  --pairs 8 --scale 8 --reverse --seed 991 --cases ordinary headers pair padded-chunked data-chunked
```

Replace BASE/CAND with frozen binary paths. SHA256: baseline
`3fe0d4e697eba0f230e8ae4605317177759ec0d436ddda693d942db73309053f`,
candidate `1fa22553503add429866b839d1458c3fc1e1575f4c4959caee17af2edb5936b1`,
peer `12cc822eba7069ce270852a8e9d1da7353ec05c63560a5ad9bc57cf976ee9fbf`.
Commands, pair details and report accounting are recorded in the compact
evidence JSONL.

### HTTP/1 and HTTP/3 guards

| Workload | Primary / long | Independent | A/A |
|---|---:|---:|---:|
| H1 64 connections | +1.50/-1.13 | -0.65/+1.00 | +6.55/-7.37 |
| H3 c1/p64 small | +5.16/+1.92 | — | +14.68/-10.11 |
| H3 c8/p8 small | +6.51/-4.62 | — | +1.01/-0.97 |
| H3 c1/p64 4KiB | +2.76/+1.93 | — | -3.13/+12.96 |

H1 uses the unchanged independent header-server peer and H3 the unchanged
native Quinn receipt peer. No sustained adverse result beyond observed
same-binary noise was established. These are not claims of gains.

```sh
rustc --edition=2024 -O benchmarks/h1-header-server.rs -o /tmp/h1-peer
rustc --edition=2024 -O benchmarks/h2-unchanged-settings-server.rs -o /tmp/h2-guard
python benchmarks/compare-quic-padding-controls.py BASE CAND /tmp/h1-peer /tmp/h2-guard \
  --pairs 4 --scale 1 --seed 124 --cases h1
python benchmarks/compare-quic-padding-controls.py BASE CAND /tmp/h1-peer /tmp/h2-guard \
  --pairs 4 --scale 2 --reverse --seed 521 --cases h1
python benchmarks/compare-quic-padding-controls.py BASE BASE /tmp/h1-peer /tmp/h2-guard \
  --pairs 4 --scale 2 --reverse --seed 521 --cases h1
python benchmarks/compare-quic-reassembly-traffic.py BASE CAND H3PEER \
  --pairs 6 --scale 3 --seed 571 --cases plain1 plain8 body4k
python benchmarks/compare-quic-reassembly-traffic.py BASE BASE H3PEER \
  --pairs 6 --scale 3 --seed 571 --cases plain1 plain8 body4k
```

H1 peer SHA256
`d5876a50b07eb679897f368a6acdef0017dde7530d34cf0e9ced6b72c609ab7b`;
H3 peer SHA256
`f35a24280c2b9bd7c9b1732dbf373356db2296dc9eb762f3daf066733135073e`.
[Pair-level evidence](h2-terminal-batch-results.jsonl) includes frozen hashes,
request counts, timing, digest or report accounting and peer ledgers, with
unrelated report fields omitted. Seventeen alternative layouts were screened
before selecting the conservative terminal-header path; other variants
were not retained.

### Validation

Three focused regression tests cover every receive boundary, batch retention
and exact timestamps/status event order, out-of-order and duplicate IDs,
malformed interim or repeated finals, trailer completion, dynamic-table
insertion/reference and an HPACK failure at the stream-ID limit.
Both final debug and release polling suites passed 808 unit tests and
121 integration tests; two existing tests remain ignored. Default-feature
all-target check, strict Clippy, formatting and diff checks passed.
