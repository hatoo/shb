# QUIC PADDING frame decoding

Baseline: `bcecd4b4eee9cbaf9fcab7d1fddc6813abcb5b2f`.
The frame iterator used to walk each zero byte after a PADDING type.
Leave the scalar tail and all other frame decoding unchanged. Only when
there are at least 32 successive zeros after the type, use an out-of-line
scan over 32-byte and then 8-byte zero chunks. This retains exact frame
boundaries, errors, the existing nonminimal type handling, ACK-elicitation,
authentication, accounting, timers and buffer ownership. There is no
architecture-specific unsafe code or new dependency.

## Production decoder replay

Linux x86-64 Dot cloud VM (Xeon Platinum 8573C), rustc 1.101.0,
optimization level 3, fat LTO, codegen units 1, CPU 6. The fixture uses the
actual `quic::frame::Iter` and includes a STREAM frame with an independently
chosen payload, a PADDING run of variable length, and optionally a PING.
An independently computed digest checks each packet and the entire loop;
the iterator does not allocate. 4096 packets, three warmup intervals,
five measured per-process intervals, eight alternating pairs per mode.
Primary 600 rounds per interval for none/tiny, 150 for long/mixed.
Confirmation reverses starting order, changes seed, and uses 800/200
rounds respectively. CPU time includes iteration, digest and loop
overhead and excludes encryption, network I/O and setup.

| Padding corpus | Primary ns/packet baseline → candidate | Paired change | Reversed confirmation |
|---|---:|---:|---:|
| none | 9.64 → 9.27 | -5.94% | -0.20% |
| 1–7 bytes | 22.76 → 22.46 | -3.15% | -7.59% |
| 1000–1200 bytes | 546.61 → 117.75 | -78.21% | -78.25% |
| mixed 0, 1–7, 8–71, 1000–1200 | 146.08 → 34.81 | -76.38% | -76.03% |

Changes are medians of paired process medians, not ratios of pooled
medians. All eight primary and eight confirmation long/mixed pairs
improved. Short/no-padding controls are noisy and show no repeated
degradation. An initial inline eight-byte scan was discarded: its
confirmation had +9.98% CPU on tiny padding, and its primary padded
8-connection native traffic had +17.38% whole-client CPU (not reproduced
in the reversed longer run). These rejected results are retained
separately rather than being attributed to the final implementation.

## Independent native H3 traffic

Same immutable Quinn peer for each build, four peer threads on CPUs 0–3,
single polling client worker on CPU 6. Each measurement starts a fresh
peer and uses the existing 24-byte static response (200, 13-byte DATA).
With `--pad-to-mtu`, Quinn pads application datagrams to its current
maximum UDP payload size. Peer counters show 1200-byte datagrams
throughout the padded cases; the unpadded cases average approximately
507 bytes (1 connection) or 150 bytes (8 connections). This establishes
that the padded workload is genuine encrypted QUIC traffic, not just a
synthetic zero scan. Six alternating pairs after one warmup pair at
262144 requests, then six reversed-start pairs at 524288 requests.
Four identical-baseline A/A pairs at 262144 requests gauge host noise.
Every report reconciles exact success, status, budget, and latency
sample totals; the peer independently verifies request bytes and
stream IDs, response count, bytes, FIN and normal close.

| Workload | Primary RPS / entire client CPU | Longer reversed RPS / CPU | Identical A/A RPS / CPU |
|---|---:|---:|---:|
| Padded 1 × 64 | -3.52% / +0.34% | +0.35% / -4.58% | -1.95% / +3.79% |
| Padded 8 × 8 | +2.17% / -5.39% | -0.14% / -2.31% | -8.45% / +8.73% |
| Unpadded 1 × 64 | -9.63% / +2.63% | +0.54% / -5.34% | -4.58% / +7.59% |
| Unpadded 8 × 8 | -6.37% / +2.68% | -0.48% / -2.09% | -2.32% / +5.37% |

Host variability is substantial; CPU and wall times vary even with
identical binaries. The long confirmation does not reproduce the
short primary unpadded RPS reductions. Padded 8 × 8 CPU is lower in
both runs, but no general throughput or whole-client CPU improvement
is claimed. The repeated 76–78% local replay gain on padding-rich
packets is the supported result. This VM blocks `io_uring_setup`
with EPERM; no io_uring performance claim is made.

## Reproduction

Build both source revisions in separate fresh worktrees with the same
command, retaining each binary under a separate name:

```bash
cargo build --locked --release --no-default-features --features mimalloc \
  --bin shb --example h3-header-peer
```

Use the modified peer executable (the `--pad-to-mtu` flag and UDP byte
ledger work independently of the shb executable) for both variants.
Copy the replay fixture to the baseline's `benchmarks/` directory.
With Rust 1.101's per-crate output directories, compile the replay in
both worktrees as follows, with separate output paths:

```bash
args=()
while IFS= read -r p; do
  args+=(-L "dependency=$p" -L "native=$p")
done < <(find target/release/build -type d -name out)
for crate in anyhow libc rustls; do
  lib=$(find target/release/build -name "lib${crate}-*.rlib" | head -1)
  args+=(--extern "$crate=$lib")
done
rustc --edition=2024 -C opt-level=3 -C lto=fat -C codegen-units=1 \
  "${args[@]}" benchmarks/quic-padding.rs -o /tmp/replay-CANDIDATE
```

On Cargo versions using `target/release/deps`, use the corresponding
dependency search path and matching extern libraries instead. Run on
an otherwise idle host with available CPUs 0–3 and 6, preserving
the same machine, compiler, peer, config and feature set between
comparisons:

```bash
python benchmarks/compare-quic-padding.py BASE CAND 600 8 0 none tiny
python benchmarks/compare-quic-padding.py BASE CAND 150 8 1 long mixed
python benchmarks/compare-quic-padding.py BASE CAND 800 8 1 none tiny
python benchmarks/compare-quic-padding.py BASE CAND 200 8 0 long mixed
python benchmarks/compare-quic-padding-traffic.py BASE CAND PEER --pairs 6
python benchmarks/compare-quic-padding-traffic.py BASE CAND PEER --pairs 6 \
  --scale 2 --reverse --cases pad8 pad1 plain8 plain1
python benchmarks/compare-quic-padding-traffic.py BASE CAND PEER --pairs 4 \
  --aa --cases pad8 pad1 plain8 plain1
```

SHA-256 of measured immutable executables:
- Baseline client: `131fac3f9d198470d6ec0e1d7fd89f2e2b6bc1f0df824cdf6b59b2c157d2dfdd`
- V1 (rejected): `fd2836c87c91ba3db7aacc1fed350fce825795aab2385a5a60792065bb592dd6`
- V2 client: `6369c09f37e573707938e8833ad25426caf9e599573d455df2c2147dba584a74`
- Peer: `f35a24280c2b9bd7c9b1732dbf373356db2296dc9eb762f3daf066733135073e`
- Baseline replay: `26c5acb12c974e9ce297c7b576e0b829064022a527275134898a8c4141644e81`
- V1 replay: `49fef3a2726ea3fb769ee8fcc6d6b00297de55bdc658eef3bb2ee88bf6d3958c`
- V2 replay: `f94bff259d26dfb14f05ea1a72a85231b05381e1e4c4f85a67d3a9ee1bf17945`

All process-pair observations, including warmups where measured and
accounting/peer summaries, are in the companion JSONL files. V1
micro-primary and micro-confirm are rejected-candidate results; files
named v2 are the accepted implementation. No timing pairs omitted.

## Other-protocol controls

Raw H1 peer (64 connections, 262144 responses) and independent native
H2 peer (1 connection × 128 streams, 524288 responses, no repeated
SETTINGS), same client CPU and exact report/peer ledgers. Six alternating
pairs, then doubled request counts in reverse order. Four same-binary
A/A pairs at original counts. The modest H1 CPU increases motivated a
third, longer 1048576-request confirmation: 8 balanced but randomized
pair starts (seed 7733), plus 6 A/A pairs at the same count and seed.

| Control | Primary RPS / CPU | Longer reverse | Identical A/A |
|---|---:|---:|---:|
| H1 | -0.59% / +2.59% | -2.01% / +2.21% | +1.38% / -1.09% |
| H2 | -12.50% / +7.30% | +3.43% / -5.49% | -3.20% / +0.16% |

The randomized longer H1 confirmation was +1.23% RPS / -1.37% CPU;
individual pairs were highly variable and the prior slight slowdown
was not reproduced. The randomized longer H1 A/A was +0.22% RPS / +0.76% CPU.
All control runs were valid, including every status, budget, sample,
and wire ledger check. No sustained, reproducible cross-protocol
regression is demonstrated.

```bash
rustc --edition=2024 -O benchmarks/h1-header-server.rs -o H1PEER
rustc --edition=2024 -O benchmarks/h2-unchanged-settings-server.rs -o H2PEER
python benchmarks/compare-quic-padding-controls.py BASE CAND H1PEER H2PEER --pairs 6
python benchmarks/compare-quic-padding-controls.py BASE CAND H1PEER H2PEER \
  --pairs 6 --scale 2 --reverse
python benchmarks/compare-quic-padding-controls.py BASE BASE H1PEER H2PEER --pairs 4
python benchmarks/compare-quic-padding-controls.py BASE CAND H1PEER H2PEER \
  --pairs 8 --scale 4 --cases h1 --seed 7733
python benchmarks/compare-quic-padding-controls.py BASE BASE H1PEER H2PEER \
  --pairs 6 --scale 4 --cases h1 --seed 7733
```

H1 peer SHA-256: `d5876a50b07eb679897f368a6acdef0017dde7530d34cf0e9ced6b72c609ab7b`.
H2 peer SHA-256: `6bab6db5c2cfda57413ed3b27fdb45296c46434d07e8c5a68ece9be0047cb100`.

## Validation

Added a deterministic oracle covering each padding length 1 through
1500, all eight initial byte offsets, end-of-packet padding, PING and
STREAM after padding and nonminimal type handling. Polling debug and
release tests each passed 796 unit and 121 integration tests (two
existing ignored unit tests). `cargo check --locked --all-targets`
with default features, strict all-target Clippy, formatting and
diff check passed. The existing native H3 Python fixture tests passed
all six after installing the pinned CI dependencies, and the
published replay source compiled and passed its digest smoke test.
Published comparison wrappers passed smoke runs; the one-pair padded
traffic smoke is retained separately and is not acceptance evidence.
Default Linux io_uring execution remains for CI.
