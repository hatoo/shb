# QUIC receive reassembly queue
Baseline eeda06b0bd785600c4fc2de6053d4601e8e87db7. Keep pending STREAM fragments in a VecDeque in ascending offset order; contiguous drain pops front instead of shifting all subsequent fragments. Ascending/equal-offset append keeps already-sorted queue without invoking sort; genuinely out-of-order appends make it contiguous and use the original unstable order by offset. Ready storage, validation, credit, final-size checks, duplicate suppression, direct delivery, and reset/pool semantics are unchanged. Move the uncommon buffered insertion out of line to avoid bloating direct paths.
Production replay: Linux x86-64 Dot VM, Rust 1.101.0, -O -C lto=fat -C codegen-units=1, mimalloc, client CPU 6. Three warmups/five timed observations, median each process, six randomized balanced pairs primary, doubled iterations with reversed starts for confirmation. Drain times bridge/prefix insertion; total includes all receive and delivery/accounting, excludes construction of deterministic body/spans. Direct and ordered have no drain interval. Each iteration checks exact bytes and final size. CPU timing includes clock overhead, especially small gaps. Duplicate case uses n copies of the same 960-byte suffix of 1KiB; reversed 512 case has 512 distinct 64-byte chunks behind a missing 64-byte prefix. Staged case releases alternating gaps; interleave inserts new out-of-order data with retained pending fragments after earlier drains. No end-to-end RPS claim.

| Case | Primary drain / total | Confirmation drain / total | Longer drain / total |
|---|---:|---:|---:|
| direct8 | — / +10.93% | — / -0.19% | — / -0.44% |
| ordered8 | — / +1.66% | — / -4.05% | — / — |
| gap1 | +5.69% / +9.37% | +0.52% / -1.01% | +3.32% / +0.33% |
| gap8 | -5.94% / -11.58% | -1.86% / -3.34% | — / — |
| reverse32 | +4.58% / +2.90% | -16.78% / -3.01% | — / — |
| reverse128 | -50.89% / +15.63% | -61.12% / -5.47% | -59.01% / -3.81% |
| reverse512 | -81.01% / -4.60% | -82.84% / -11.41% | — / — |
| duplicate512 | -89.53% / -80.64% | -88.79% / -80.14% | — / — |
| overlap128 | -55.94% / -2.37% | -55.36% / -0.62% | — / — |
| staged128 | -39.66% / -43.14% | -26.89% / -38.89% | — / — |
| reverse2048 | -93.94% / -4.82% | -93.49% / -2.79% | — / — |
| interleave127 | -2.22% / +1.31% | -8.90% / -4.96% | -1.12% / -0.22% |

Direct8 initial total +10.93% was not reproduced by doubled or tripled counts (-0.19%, -0.44%); gap1 and reverse128 initial total increases also vanished. Interleave same logical work near neutral across all three series. Prior variants 1–14 batch drain and 16–19 cold batch variants had reproducible concern in ordered or staged traffic; V15 untreated deque direct/interleave regressed at longer count. V20/V22–24 alternative deque forms screened, V21 retained. Identical baseline controls showed substantial noise. The only confident CPU claims are large pending-queue drain, duplicate and staged workloads, not ordinary RPS.

## Reproduce local callbacks

The fixture derives byte contents and delivery expectations independently of
the receive queue. Copy the same fixture and comparison driver to the baseline
checkout. Compile both against identical release dependencies, for example:

```sh
cargo build --locked --release --no-default-features --features mimalloc
native=()
while IFS= read -r dir; do
  native+=(-L "native=$dir" -L "dependency=$dir")
done < <(find target/release/build -type d -name out)
external=()
for crate in mimalloc libc anyhow smallvec; do
  lib=$(find target/release -name "lib${crate}-*.rlib" | head -1)
  test -n "$lib"
  external+=(--extern "$crate=$lib")
done
rustc --edition=2024 -O -C lto=fat -C codegen-units=1 \
  -L dependency=target/release/deps "${native[@]}" "${external[@]}" \
  benchmarks/quic-reassembly-drain.rs -o /tmp/reassembly-base
# Repeat in the candidate checkout with /tmp/reassembly-candidate.
python3 benchmarks/compare-quic-reassembly-drain.py /tmp/reassembly-base /tmp/reassembly-candidate --pairs 6
python3 benchmarks/compare-quic-reassembly-drain.py /tmp/reassembly-base /tmp/reassembly-candidate --pairs 6 --scale 2 --reverse --seed 881
python3 benchmarks/compare-quic-reassembly-drain.py /tmp/reassembly-base /tmp/reassembly-candidate --pairs 8 --scale 3 --seed 712 --cases direct8 gap1 reverse128 interleave127
python3 benchmarks/compare-quic-reassembly-drain.py /tmp/reassembly-base /tmp/reassembly-base --pairs 6 --scale 2 --reverse --seed 881 --cases direct8 gap1 reverse32 staged128 interleave127
```

Fixture executables SHA-256:
- Base: ad74b374d094bb98fc135e74a4da5e4e6be632eb307a50207be925ef44fefc15
- Candidate: 32c687bb82ce46bacdd6d07872f7e4fdefd6dd7de1fe01bbba6d096061bdbdc8

The four drain JSONL files retain every process observation and paired delta.
The screen JSON includes earlier alternative results; these are exploratory
data, not claims of improvement for discarded variants.

## Native traffic

Both uninstrumented polling clients use the same build command:

```sh
cargo build --locked --release --no-default-features --features mimalloc --bin shb --example h3-header-peer --example quic-timer-peer
```

Immutable executables SHA-256:
- base fda8edcd42fc507c0824e3fa09699d6c4bf0f47adb0e8b339c4eafc6e572253d
- candidate 2909061af53cf2958dc0cf15eb40260b427b1a6246694e3e42be1f5b39ff1d5d
- h3-header-peer f35a24280c2b9bd7c9b1732dbf373356db2296dc9eb762f3daf066733135073e
- native-reordering-peer 10123be9d028c60e44dd4427eea8e86594a28523ff261c49555159d84e8026d0

One worker on CPU 6, native peers pinned to CPUs 0–3 (H2 peer CPU 0).
The pinned reorder peer is built by the existing checksum-verifying fixture
builder from its fixed Git revision, private Quinn patch, and locked
dependencies. No observation/probe binary is a timing input. Ordinary loopback
was used in this cloud VM; this is not the isolated namespace correctness
suite. Every trial verifies exact client request/budget/status/sample
accounting, peer request/body-byte receipts, ACK fences where expected, and
zero change in VM UDP error counters. The CI namespace suite separately
validates actual queue exposure and independent application bytes.

For the three large reordering modes and ordered control, the body is 525312
bytes with 1024-byte chunks. Reversed and mixed modes send 512 suffix chunks
before the prefix. Duplicates mode sends two copies of each suffix chunk,
waiting for the same authenticated ACK fence; one connection, one stream.
Small reversed cases use 4096/256 and 16384/256 body/chunk bytes.
Six balanced randomized pairs and one warmup at scale 4 (256 requests,
128 duplicates, 2048 reverse4k, 1024 reverse16k), then scale 8 and reversed
randomized starts. Longer comparisons use eight pairs and scale 12.
CPU is whole-client processor time; RPS is the client's measured interval.
P95/P99 values below are paired percent changes; positive is slower.

### Native scheduled reordering

Each cell: RPS / CPU / p95 / p99.

| Case | Primary | Confirm | Long | Aa |
|---|---:|---:|---:|---:|
| reverse | -2.19% / +0.94% / +7.01% / +36.37% | -3.41% / -0.37% / +5.20% / +13.84% | +6.44% / -7.46% / -5.84% / -5.60% | -0.38% / +1.02% / -7.46% / -0.59% |
| mixed | -1.17% / -3.74% / +9.98% / +12.91% | +5.05% / -3.08% / -5.89% / -2.28% | — | — |
| duplicates | +8.55% / -13.86% / +11.89% / -6.96% | +6.67% / -15.83% / -0.13% / -10.85% | — | — |
| ordered | -12.99% / +8.73% / +19.33% / +3.28% | -4.66% / -4.38% / +1.41% / +0.65% | +4.29% / -3.39% / -5.57% / -2.90% | +15.76% / -18.34% / -7.40% / -8.66% |
| reverse4k | +1.02% / -1.62% / -3.66% / +3.73% | -4.72% / -0.13% / -0.13% / +0.02% | +0.22% / +1.15% / -4.10% / -0.16% | +3.33% / -7.61% / -2.65% / -2.99% |
| reverse16k | -6.68% / -1.16% / +5.18% / +7.85% | +0.87% / -10.20% / -4.12% / -0.82% | — | — |

### Ordinary H3 control

Each cell: RPS / CPU / p95 / p99.

| Case | Primary | Confirm | Long | Aa |
|---|---:|---:|---:|---:|
| plain1 | +4.38% / -11.50% / -9.55% / -12.04% | -1.37% / -3.04% / -2.66% / -7.80% | — | — |
| plain8 | +1.93% / +2.59% / -3.64% / +0.24% | -2.97% / +2.32% / +3.78% / +5.27% | -1.74% / -0.98% / +0.81% / +2.80% | +0.23% / -1.93% / -2.85% / +2.71% |
| body4k | -0.01% / +2.16% / -5.11% / +2.60% | -8.52% / +6.50% / +7.82% / +12.00% | +9.24% / -10.21% / -13.70% / -5.28% | +4.96% / -1.48% / -1.78% / -4.59% |
| body16k | -8.58% / +11.42% / +3.48% / -1.17% | +2.24% / -7.45% / -1.55% / +4.45% | +0.41% / +0.73% / -3.50% / -2.10% | +2.80% / -7.89% / -1.32% / +5.38% |

### Ordinary H1/H2 control

Each cell: RPS / CPU / p95 / p99.

| Case | Primary | Confirm |
|---|---:|---:|
| h1 | +1.26% / +2.06% / -1.31% / -2.81% | +7.51% / -3.43% / -9.60% / -13.90% |
| h2 | +4.17% / +0.50% / -8.84% / -3.72% | -1.89% / -2.34% / -2.03% / +2.49% |

In the duplicate-heavy real traffic case the candidate reduces client CPU
13.86–15.83% and increases RPS 6.67–8.55% in both cohorts, with p99 lower.
The confirmation's six pairs all show lower CPU and higher RPS. Do not
generalize this to normal loss-free traffic. The large reverse and ordered
initial tail/RPS concerns were not reproduced in the longer randomized
comparison; both had lower CPU and p95/p99 in that longer cohort. Similarly,
ordinary 4KiB and 16KiB concerns changed direction on independent longer
counts; plain8 CPU was near neutral. The A/A controls demonstrate that
short-pair variance can be substantial. No broad RPS or io_uring claim.

Reproduction (all runs record every pair, including warmup, exact reports,
and validated peer ledgers; use a new file for each series):

```sh
python3 benchmarks/build-native-reordering.py /tmp/native-peer
python3 benchmarks/compare-quic-reassembly-native.py /tmp/shb-base /tmp/shb-candidate /tmp/native-peer/native-reordering-peer --pairs 6 --scale 4 --seed 124 --cases reverse mixed duplicates ordered reverse4k reverse16k
python3 benchmarks/compare-quic-reassembly-native.py /tmp/shb-base /tmp/shb-candidate /tmp/native-peer/native-reordering-peer --pairs 6 --scale 8 --reverse --seed 521 --cases reverse mixed duplicates ordered reverse4k reverse16k
python3 benchmarks/compare-quic-reassembly-native.py /tmp/shb-base /tmp/shb-base /tmp/native-peer/native-reordering-peer --pairs 4 --scale 8 --reverse --seed 521 --cases ordered reverse reverse4k
python3 benchmarks/compare-quic-reassembly-native.py /tmp/shb-base /tmp/shb-candidate /tmp/native-peer/native-reordering-peer --pairs 8 --scale 12 --seed 571 --cases ordered reverse reverse4k
python3 benchmarks/compare-quic-reassembly-traffic.py /tmp/shb-base /tmp/shb-candidate /tmp/h3-peer --pairs 4 --seed 124
python3 benchmarks/compare-quic-reassembly-traffic.py /tmp/shb-base /tmp/shb-candidate /tmp/h3-peer --pairs 4 --scale 2 --reverse --seed 521
python3 benchmarks/compare-quic-reassembly-traffic.py /tmp/shb-base /tmp/shb-base /tmp/h3-peer --pairs 4 --scale 2 --reverse --seed 521 --cases plain8 body4k body16k
python3 benchmarks/compare-quic-reassembly-traffic.py /tmp/shb-base /tmp/shb-candidate /tmp/h3-peer --pairs 8 --scale 3 --seed 571 --cases body4k plain8 body16k
rustc --edition=2024 -O benchmarks/h1-header-server.rs -o /tmp/h1-peer
rustc --edition=2024 -O benchmarks/h2-unchanged-settings-server.rs -o /tmp/h2-peer
python3 benchmarks/compare-quic-padding-controls.py /tmp/shb-base /tmp/shb-candidate /tmp/h1-peer /tmp/h2-peer --pairs 4 --seed 124
python3 benchmarks/compare-quic-padding-controls.py /tmp/shb-base /tmp/shb-candidate /tmp/h1-peer /tmp/h2-peer --pairs 4 --scale 2 --reverse --seed 521
```

The first H1/H2 confirmation aborted during a concurrently-written stderr
partial JSON line, before collecting its complete series; the complete rerun
uses the comparator's newline-terminated record fix. No client failure or
discarded completed comparison. The H3/native/H1/H2 JSONL files retain every
pair's timing, exact accounting, tail statistics and aggregate validated wire
ledgers, with SHA-256 of the full original JSONL. The full per-request peer
arm/fence rows are omitted for size; the scripts reproduce those rows.
The compact evidence tool derives these records from the original logs without
changing timing or validation.

## Correctness

The new independent Vec reference test checks exact pending queue order and
ready data after every insertion, repeated partial drains, overlapping and
duplicate data over 12,288 steps. The buffer snapshot helper still compares
logical pending rows; receive credits and allocation reset checks remain intact.
Debug/release polling: each 799 unit plus 121 integration tests pass (two
existing ignored). Default-feature all-target check, strict Clippy, fmt and
diff checks pass. Independent encrypted QUIC reassembly adapter: 39/39 cases
including three negative detections, plus 24 Python oracle tests. CI must
still run default io_uring because this cloud VM blocks io_uring_setup.
