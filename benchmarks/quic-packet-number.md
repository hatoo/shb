# Short-header packet-number writes

Baseline: `241e1612d7da0159b163d749167ea948cb4ab62e`. The encoding window
and packet-number length selection are unchanged. The writer previously
computed a masked, truncated number, converted it to eight big-endian
bytes and copied a variable-length suffix. Select only the width and
write the low bytes directly: one push for one byte, constant-size
big-endian writes for two, three and four bytes. This is the same byte
sequence for every legal packet number and ACK window, including full
62-bit numbers. Header protection, packet encryption, AAD, packet
number recovery, ACKs, padding, congestion/idle timers, accounting and
the worker clock are untouched. The helper is also used for long headers.

## Production header assembly replay

Linux x86-64 Dot cloud VM (Xeon Platinum 8573C), rustc 1.101.0,
release fat LTO, codegen units 1, mimalloc, CPU 6. The fixture calls
the actual width calculation and short-header append operations.
32,768 deterministic packet/ACK/key-phase inputs and preallocated
output vectors, three warmups and five measured intervals per process.
Each measured interval writes every header, and after the interval
checks every emitted byte, including CID, flags, and the low packet
number bytes, against an independent byte-at-a-time reference.
Eight alternating process pairs at 100 repetitions per interval,
then eight reversed-start pairs at 150 repetitions with a different
seed. Negative CPU changes are faster. CPU time includes header
assembly loop overhead, not cryptography or network I/O.

| Input | Primary CPU ns/header, baseline → candidate | Primary paired change | Confirmation paired change |
|---|---:|---:|---:|
| 1-byte number | 11.38 → 10.30 | -9.53% | -9.09% |
| 2-byte number | 11.13 → 10.59 | -6.06% | -6.76% |
| 3-byte number | 11.22 → 10.43 | -10.03% | -4.10% |
| 4-byte number | 11.18 → 10.52 | -6.46% | -10.01% |
| Mixed widths | 11.01 → 10.43 | -4.56% | -7.76% |
| No ACK yet (mixed widths) | 11.28 → 10.58 | -5.98% | -4.56% |

Ratios are medians of paired process medians, not ratios of pooled
medians. One-byte and two-byte header assembly show repeated gains,
as does the mixed-width workload. In the longer confirmation mixed
and two-byte inputs improved in all eight pairs; one-byte in seven.
The three-byte control is noisier; no universal gain is claimed.
A/A on the identical baseline (60 repetitions, six pairs) produced
paired CPU changes +1.87% (1 byte), +1.52% (2), +2.06% (3), +0.28% (4),
+1.36% (mixed), -2.80% (no ACK). The host still has substantial
per-pair variance; all measurement rows are retained.

## Independent real loopback traffic

One polling client worker on CPU 6; native Quinn peer on CPUs 0–3,
four threads. H3 static response is the existing 24-byte response
fixture; large case adds one valid 4096-byte uncompressed ignored QPACK
field while preserving status and 13-byte DATA. One warmup pair and
six alternating measured pairs. H3 524,288 requests for normal
responses and 262,144 for large headers, doubled with reversed-start
order for confirmation. H1 raw peer 64 connections, 262,144 requests;
H2 native peer 1 connection × 128 streams, zero repeated SETTINGS,
524,288 requests. Each measurement starts a fresh peer. The client
report must independently reconcile requests, status, budget and
latency samples with zero errors; peer verifies exact request bytes
and stream IDs, response/FIN counts, bytes and normal QUIC close.
The H1 peer ledger and exact wire bytes and H2 counts/SETTINGS ACKs
are checked. Entire client process user+system CPU is measured; RPS
uses the existing benchmark interval.

| Traffic | Primary RPS / CPU change | Longer reversed RPS / CPU change |
|---|---:|---:|
| H3 1 × 64 | -2.63% / +1.35% | -2.47% / -4.79% |
| H3 8 × 8 | +7.71% / -0.28% | -0.82% / -0.87% |
| H3 1 × 64, large headers | +3.22% / -1.14% | +1.45% / -2.63% |
| H1 | -0.65% / +0.91% | — |
| H2 | -0.78% / +0.94% | — |

A/A identical baseline at the longer sizes: H3 1 × 64 RPS +2.06%,
CPU -1.07%; H3 8 × 8 +3.15%/-1.78%; H3 large +0.88%/-0.84%
(the latter two measured earlier during the same optimization pass).
For H3 1 × 64 A/A individual RPS changes ranged from -18.96% to +21.00%.
Thus the small single-connection RPS differences, with CPU improvement
in the long comparison, are not evidence of a meaningful regression,
and the larger short-series 8 × 8 gain did not repeat. Do not claim a
general RPS or whole-client CPU gain. Acceptance is based on the repeated
header assembly CPU reduction with exact wire semantics and no sustained
material regression in real traffic controls. This VM prohibits
io_uring_setup; no io_uring performance extrapolation.

Other implementations were rejected: width-only elision (mixed and
4-byte slowdown), match-based constant appends (despite a micro gain,
real H3 1 × 64 RPS regressed 14.59% and 7.23% in successive trials),
specialized 1/2 bytes with generic fallback (3-byte replay +9.15% in
longer confirmation), 1-byte-only specialization (no strong benefit).
Separate receive-side direct sample borrowing and fixed packet-number
read experiments also failed controls. None are part of this change.

## Reproduction

Copy the identical `benchmarks/quic-packet-number.rs` to a temporary
`examples/quic-packet-number.rs` in each worktree. Build with locked
release dependencies and `--no-default-features --features mimalloc`.
Use the baseline cfg only in the baseline worktree: it selects the
original API and variable-length append, otherwise the harness selects
the new API. The measured harness was built directly with rustc and
the release dependency artifacts (`-O -C lto=fat -C codegen-units=1`),
using the corresponding original/new build function.

```sh
# baseline worktree
RUSTFLAGS="--cfg packet_number_baseline" cargo build --locked --release \
  --no-default-features --features mimalloc --example quic-packet-number
cp target/release/examples/quic-packet-number /tmp/number-base
# candidate worktree, same harness
cargo build --locked --release --no-default-features --features mimalloc --example quic-packet-number
cp target/release/examples/quic-packet-number /tmp/number-candidate
python3 benchmarks/compare-quic-packet-number.py /tmp/number-base /tmp/number-candidate
python3 benchmarks/compare-quic-packet-number.py /tmp/number-base /tmp/number-candidate \
  --pairs 8 --rounds 150 --seed 73073 --reverse
python3 benchmarks/compare-quic-packet-number.py /tmp/number-base /tmp/number-base \
  --pairs 6 --rounds 60 --seed 733 --reverse
```

For the independent traffic workloads: build both full clients
(`cargo build --locked --release --no-default-features --features mimalloc`),
the two Rust peers (`rustc --edition=2024 -O benchmarks/h1-header-server.rs`
and `h2-unchanged-settings-server.rs`), and
`cargo build --locked --release --example h3-header-peer`. Launch H1
as `h1-header-server 127.0.0.1:0 64 fields`; H2 native as
`h2-unchanged-settings-server 0 128 4096 0`. The H3 peer uses
`--streams P --threads 4 --max-live C+4 --response response.bin --ready ready
--events events.jsonl --stop stop` (use numeric values for P and C+4).
Generate response wire:
```python
block = bytes.fromhex("0000d954023133")
# large workload only:
# block += bytes.fromhex("2702") + b"x-ignored" + bytes.fromhex("7f811f") + b"x"*4096
length = bytes([len(block)]) if len(block) < 64 else (0x4000|len(block)).to_bytes(2,"big")
open("response.bin","wb").write(b"\x01"+length+block+b"\x00\x0d"+b"x"*13)
```
Read the peer's ready address after the file contains a complete
address; run e.g. `taskset -c 6 shb -j -t 1 -n 524288 -c 1 --http3
-p 64 -H 'Host: localhost' --timeout 10s https://ADDRESS/`.
Touch stop after normal client exit. Verify peer ledger as above.

Data files `quic-packet-number-{primary,confirmation,aa}.jsonl`: rows
compact tuples [CPU ns, wall ns, packets]; no timed observations omitted.
Traffic `quic-packet-number-traffic-{primary,controls,confirm,aa}.jsonl`:
each run keeps full command, CPU seconds, wall seconds, report tuple
[RPS, durationSeconds, ok, errors, status200, latencySamples, budgetUsed,
unresolved, bytesReceived, bytesSent], and peer connection tuples
[id, requests, finished, responseBytes, normalClose, seconds, lostPackets,
sentPackets, udpTxDatagrams, udpRxDatagrams, congestionEvents] or peer
H1/H2 count ledger. Warmups have pair -1. The earlier A/A long controls
for all cases were extracted from the same baseline binaries; the H3
single connection A/A record is included here.

Binary SHA-256:
- Replay baseline: 60f841334947cfa5dbd7c29837bbd04f782b6446dced63fc8906b0f86bf4c5f6
- Replay candidate: 45157067c2ab4daa94ed509eb24aa4bbdfb4809fb06528d353c211106df0a308
- Full baseline: 82ff1b9e4f3b9b151fbe61aed81b4d29b849b58db89b66a264a27ac23bb4724b
- Full candidate: c704c629ba7419ce49af20e78f34b262433ec073dfcacc6db488423b5a461c92
- Peer H1: d5876a50b07eb679897f368a6acdef0017dde7530d34cf0e9ced6b72c609ab7b
- Peer H2: 6bab6db5c2cfda57413ed3b27fdb45296c46434d07e8c5a68ece9be0047cb100
- Peer H3: 803d4892fd2533b418ad93ddaf1326189ba26607436959975e6cf914bfaf4ecc

## Validation

New boundary oracle tests the exact width and emitted bytes at each width
transition, both ACK and no-ACK paths, zero, large numbers near the 62-bit
limit, and an existing buffer prefix. Existing RFC 9000 example tests now
read the actual wire output. The existing independent encrypted QUIC wire,
retry, reordering, recovery, header protection and integration tests remain
intact. Debug and release polling suites each pass 795 unit and 121
integration tests (2 existing ignored), four test threads. Default-feature
all-target check, strict Clippy, formatting and diff checks passed. Both
cfgs of the documented replay harness were built against the release
dependencies and a paired smoke run of all six modes passed. Actual
default Linux execution and release PGO remain to be verified by CI.
