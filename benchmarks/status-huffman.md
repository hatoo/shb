# Bounded Huffman status-value decoding

HTTP/2 and HTTP/3 share the status-value reader. A valid literal Huffman
status has exactly three digit codewords (15–18 bits) and at most seven
EOS-prefix padding bits, so its serialized length is two or three bytes.
Decoding from a single bounded accumulator avoids the byte-at-a-time loop
and intermediate three-byte digit array. The indexed-status and plain
literal paths, accepted values, error behavior, and sample accounting
remain unchanged.

## Measurements

Baseline `e9aafccc40347aac726096c692d311161ef107ee`, Rust 1.101.0,
locked release profile (fat LTO, one codegen unit), Linux x86-64 cloud VM,
`--no-default-features --features mimalloc`. Each harness binary calls
the production status reader. Twelve alternating process pairs in each
of two orders, pinned to CPU 4; two warmups and one measurement per case
per process, 4,915,200 status decodes in each measurement. Every checksum
must match the independently calculated status sum.

| Workload | Baseline → candidate median ns (primary) | Median paired change | Reversed confirmation |
| --- | ---: | ---: | ---: |
| Mixed literal Huffman (all 000–999) | 13.758 → 5.975 | -56.41% | -56.90% |
| Common literal Huffman statuses | 13.793 → 5.480 | -59.86% | -60.41% |
| Plain literal control | 2.044 → 2.025 | -2.02% | -1.96% |

The first two reductions occur in all 24 verified pairs for each workload.
The inexpensive plain control is noisy and not claimed as an improvement.
An initial comparison accidentally reused an identical Cargo example
artifact across worktrees; its observations were discarded after hash
comparison. The verified harness binaries are distinct:

- baseline SHA-256: `f3085b6280f74e10829b36154ad35f33dc261fa70fa2397325172f8ed034642e`
- candidate SHA-256: `947a2950f7b05fd42431e6453e8ca7a65196eb3dd34080c4157e8281c502d939`

This is **literal Huffman decoder time, not overall HTTP throughput**.

A separate end-to-end polling guard used a fixed raw h2c peer derived from
`h2-unchanged-settings-server.rs`: for literal status 418, replace the
response's indexed `[0x88]` with `[0x08, 0x83, 0x68, 0x2f, 0x7f]`,
independently decoded by python-hpack. In the indexed control retain
`[0x88]`. Run fresh peers at 1024 streams × 256 cohorts, zero repeated
SETTINGS, client CPU 4/server CPU 3, one connection and one client worker.
Seven pairs per case in each order and a warmup both orders. All measured
requests reconcile with the peer/status counts and zero errors.
Literal RPS median paired changes were +2.32% and -1.33%; indexed control
+0.80% and -3.05%. Client CPU/request changes were -3.92% and +2.70%
(literal), -1.55% and +2.49% (indexed). End-to-end results are inconclusive:
there is no general throughput, CPU, latency, or io_uring speedup claim.

## Correctness

- The new independent digit-code oracle covers all 1000 valid values,
  every two-byte input, 65,536 seeded three-byte inputs, wrong padding
  and extra-byte cases.
- Debug and release polling suites each pass 787 unit + 121 integration
  tests, with two existing ignored tests. Default-feature compilation,
  strict all-target Clippy and formatting are checked separately.
- Independent QPACK status-name oracle: 45 cases pass on the release
  candidate (aioquic 1.3.0 and pylsqpack).
- The independent HPACK script in this tree accepts only GOAWAY after
  the response; the current baseline and candidate both additionally
  emit RST_STREAM(PROTOCOL_ERROR) for the same six malformed cases.
  With an isolated peer variant accepting exactly one such reset for
  malformed responses, both binaries pass all 59 cases, including
  expected errors and exact wire-byte accounting. The repository oracle
  is not changed by this optimization.

## Reproduction

Use separate target directories to avoid any artifact reuse. Copy the
candidate's `benchmarks/status-huffman.rs` and its `[[example]]`
declaration into a clean baseline worktree.

```sh
# In each worktree, with its own target directory
cargo build --locked --release --no-default-features --features mimalloc \
  --example status-huffman
# Freeze each example binary under a different path.

python3 benchmarks/compare-status-huffman.py /tmp/status-base /tmp/status-candidate \
  /tmp/status-primary.csv --cpu 4
python3 benchmarks/compare-status-huffman.py /tmp/status-base /tmp/status-candidate \
  /tmp/status-reverse.csv --cpu 4 --reverse
```

The runner rejects identical binaries and records hashes, timings, order,
and checksums. Raw local experimental evidence, including rejected
identical-artifact measurements, remains in the development workspace.
