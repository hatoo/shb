# Faster complete chunk delimiter validation

Baseline `70f86753a6d2cae0063cbc0396c94ef19f09d663`. `Body::Chunk(n)`
includes the trailing CRLF in its remaining count. The previous loop used
`min(n, available)` and then derived the overlap of the receive with that
terminator. Split directly on whether the remaining chunk fits the receive.
In a partial chunk only a trailing CR can have arrived; validate it exactly
when one byte is still missing, including empty receives. In a complete
chunk validate the final pair or only the LF if a prior receive consumed CR.
All larger lengths remain u64 until validated against the received slice.
No body bytes are read as framing, no delimiter validation is removed,
size/header/trailer parsing and completion state are unchanged. This is
safe Rust, and uses no target-specific implementation.

## Production parser replay

Linux x86-64 Dot cloud VM, Rust 1.101.0, release fat LTO, one codegen unit,
mimalloc, CPU 6. Each process has three warmups and five measured
observations of the production `Parser::feed` with the same immutable wire
fixture and receive size. Each timed pass asserts exact completed count,
200 status, connection reuse and EOF behavior. Six process pairs per case,
balanced randomized starts; confirmation doubles request count with another
seed and reversed starts. Table is median paired CPU percent change;
negative is faster. `many` is 32 13-byte chunks, `twohex` spans one- and
two-digit hex lengths, `mixed` includes larger sizes and extensions, `big`
is four 4096-byte chunks, `extensions` is 13 one-byte chunks each with
an extension, `line` has a longer extension. `empty` has only the zero
chunk. `ordinary` and `nginx` use Content-Length and never enter the revised
state. The complete fixtures fit in the receive; fragmented fixtures use
the marked receive size.

| Fixture / receive | Primary | Double count confirmation | Faster pairs (total) |
|---|---:|---:|---:|
| Chunked, one chunk | -5.77% | -6.02% | 12/12 |
| Many | -14.60% | -15.46% | 12/12 |
| Two hex | -15.80% | -20.55% | 12/12 |
| Mixed | -14.16% | -13.93% | 12/12 |
| Big | -13.62% | -14.73% | 12/12 |
| Extensions | -14.01% | -11.98% | 12/12 |
| Empty | -4.22% | +3.62% | 5/12 |
| Line | -5.96% | -6.76% | 10/12 |
| Many / 17 bytes | -2.82% | -4.13% | 11/12 |
| Mixed / 1024 bytes | -9.18% | -9.47% | 12/12 |
| Ordinary | +3.93% | +0.62% | 4/12 |
| Nginx | +9.61% | +1.21% | 2/12 |
| Nginx / 16 bytes | +2.88% | +2.10% | 3/12 |

The initial nginx control increase did not repeat in the longer run;
identical baseline A/A medians for ordinary, nginx and fragmented nginx
were -0.31%, -0.11%, +2.40% respectively, with individual pairs varying.
The gains are consistently in chunked parsing. We do not claim improvement
for empty/Content-Length responses, and require real traffic controls below.

Numerous alternatives were screened and not retained: complete-chunk fused
loops (v1–v4), short hex parsing without fusion (v5), replacing the size-line
newline search inline or out-of-line (v6–v7), out-of-line short-size parsing
(v8–v9), scalar/word fast newline search (v10–v12), gated whole-chunk scan
after a full first chunk (v13–v14), and combining the accepted split with a
new newline search (v16). The v7 confirmation regressed empty +18.50%,
fragmented many +7.25% (all six slower), fragmented nginx +4.64% (all six
slower), despite gains for full chunks. The v16 screen regressed empty
and Content-Length controls. See `h1-chunk-screen.json` for all screening
paired medians. The retained v15 isolates complete-vs-partial delimiter
checks and retains the original size-line parser and search.

Raw measured replay rows: `h1-chunk-primary.jsonl`,
`h1-chunk-confirm.jsonl`, `h1-chunk-aa.jsonl`. To reproduce, temporarily copy
`benchmarks/h1-chunks.rs` to `examples/h1-chunks.rs` in both checkouts and
build `cargo build --locked --release --no-default-features --features mimalloc
--example h1-chunks`; preserve both binaries outside the checkout. The
measured binaries used direct rustc against the release dependency artifacts
with `-O -C lto=fat -C codegen-units=1`, the same fixture and each production
parser source. Then run:

```sh
python3 benchmarks/compare-h1-chunks.py /tmp/chunk-before /tmp/chunk-candidate --pairs 6
python3 benchmarks/compare-h1-chunks.py /tmp/chunk-before /tmp/chunk-candidate --pairs 6 --scale 2 --reverse --seed 927
python3 benchmarks/compare-h1-chunks.py /tmp/chunk-before /tmp/chunk-before --pairs 6 --scale 2 --reverse --seed 927 --cases ordinary:65536:2000000 nginx:65536:1500000 nginx:16:500000
```

SHA-256: baseline parser replay `97a55a573e6bcdd335ce3e78b19db82333ace948dbeec2277d1f16c10991f41d`,
candidate `913dee12f55a6be10abc856e1c70f0ee3dd64cb1609770b804370e246282eed4`.

## Real traffic controls

Both polling clients built with identical `cargo build --locked --release
--no-default-features --features mimalloc --bin shb --example h3-header-peer`.
Native raw H1 fixture peer (`h1-chunks serve`, baseline binary, CPU 0–3),
64 connections; exact received wire bytes and independent peer request
count. Native H2 cohort peer (CPU 0), one connection × 128 streams, no
repeated SETTINGS; exact request/response/SETTINGS ACK counts. Native Quinn
H3 peer (CPUs 0–3), 1×64 and 8×8, fixed 24-byte HEADERS/DATA wire fixture;
exact stream and response byte counts and normal close verified. One client
worker on CPU 6. Every run checks report request budget, responses,
status and latency sample counts, and zero errors. Each series has one
warmup pair before six measured pairs. H1 uses 131,072 requests for
many/mixed/extensions, 262,144 otherwise; H2 524,288 and H3 262,144.
Confirmation doubles request counts and reverses starts; H1/H2 randomize
balanced pair starts with fixed seeds. CPU is whole client process CPU;
RPS uses the timed request interval.

| Case | Primary RPS / CPU | Confirmation RPS / CPU |
|---|---:|---:|
| H1 chunked | +0.11 / -0.07% | -2.42 / +2.09% |
| H1 many | +7.01 / -4.41% | +2.52 / -2.79% |
| H1 mixed | +1.25 / -1.23% | +2.59 / -1.82% |
| H1 extensions | -7.50 / +5.94% | +2.79 / -3.36% |
| H1 empty | -4.11 / +2.65% | +0.10 / -0.10% |
| H1 ordinary | +0.30 / -0.64% | -0.29 / +0.51% |
| H1 nginx | +3.07 / -2.35% | +2.41 / -2.03% |
| H2 | -6.76 / +17.20% | +0.07 / +1.08% |
| H3 1×64 | +0.11 / +0.45% | +10.92 / -0.92% |
| H3 8×8 | +1.20 / -3.57% | -7.45 / +7.81% |

H1 extensions and H2 initial overhead do not recur in the larger test.
Identical-baseline A/A controls (four pairs at primary count, reversed
starts) show H2 +18.98% RPS / +9.63% CPU, H1 extensions +7.81% RPS /
-3.44% CPU. Individual H2 A/A ratios include -55% RPS and +49% CPU. Host
variability is substantial; these measures do not establish general RPS
or whole-process CPU improvements. Local chunked parser CPU is the claim.
H3 8×8 was also checked with four pairs of identical-baseline A/A at the
double count (+1.29% RPS / -0.44% CPU median, individual -24.40% RPS /
+29.08% CPU), plus four more candidate pairs at triple primary count
(-3.14% RPS / +2.25% CPU). Across the 16 candidate pairs, RPS increases
in eight and decreases in eight; CPU reduces in seven and rises in nine.
The longer trial does not reproduce the earlier 7–8% median changes.
No meaningful sustained protocol-wide regression is established. The
repeated H1 many-chunk medians are favorable, but not a general throughput
claim. The direct parser replay establishes the narrower benefit.

Reproduction, using the same immutable baseline H1 peer from the parser
fixture and the same binaries for both variants:

```sh
rustc --edition=2024 -O benchmarks/h2-unchanged-settings-server.rs -o /tmp/h2-peer
python3 benchmarks/compare-h1-chunk-traffic.py /tmp/shb-base /tmp/shb-cand /tmp/chunk-before /tmp/h2-peer --pairs 6 --seed 724
python3 benchmarks/compare-h1-chunk-traffic.py /tmp/shb-base /tmp/shb-cand /tmp/chunk-before /tmp/h2-peer --pairs 6 --seed 321 --scale 2 --reverse
python3 benchmarks/compare-h1-chunk-traffic.py /tmp/shb-base /tmp/shb-base /tmp/chunk-before /tmp/h2-peer --pairs 4 --seed 321 --reverse --cases h2 extensions
python3 benchmarks/compare-quic-padding-traffic.py /tmp/shb-base /tmp/shb-cand /tmp/h3-peer --pairs 6 --cases plain1 plain8
python3 benchmarks/compare-quic-padding-traffic.py /tmp/shb-base /tmp/shb-cand /tmp/h3-peer --pairs 6 --scale 2 --reverse --cases plain1 plain8
python3 benchmarks/compare-quic-padding-traffic.py /tmp/shb-base /tmp/shb-base /tmp/h3-peer --pairs 4 --scale 2 --reverse --cases plain8
python3 benchmarks/compare-quic-padding-traffic.py /tmp/shb-base /tmp/shb-cand /tmp/h3-peer --pairs 4 --scale 3 --cases plain8
```

Raw rows in `h1-chunk-traffic-{primary,confirm,aa}.jsonl` and
`h1-chunk-h3-{primary,confirm,aa,long}.jsonl`. SHA-256: shb baseline
`89efb6c64efc5c8a93def3bba9a12b2adcb665c8a520114177234eaa60ae0617`, candidate
`e76fd42e42004bcb10d9f6f54a45a867722e676bddb0e7fcd90ff057bf00ecd9`, H2 peer
`6bab6db5c2cfda57413ed3b27fdb45296c46434d07e8c5a68ece9be0047cb100`, H3 peer
`f35a24280c2b9bd7c9b1732dbf373356db2296dc9eb762f3daf066733135073e`.

## Validation

Debug and release polling suites each passed 798 unit and 121 integration
cases (two existing ignored). The added test checks every possible byte at
both split CRLF boundaries, including empty receives, and asserts malformed
delimiters fail on receipt. Existing reference parser comparisons cover all
three-part receive splits, seeded pipelines, malformed chunk sizes/CRLF,
trailers and large fragmented lines. Default-feature all-target check,
strict Clippy, formatting and diff checks passed. The cloud VM blocks
io_uring_setup; default Linux CI must pass before merging. No io_uring
performance claim is made.
