# Validate ignored QPACK Huffman strings

A response on the original `0d841777780b49de19da49fce31acb322ced8749` could
contain an invalid Huffman name or value in an otherwise ignored field and
still earn a successful request and latency sample. This also affected
informational fields and trailers. QPACK uses HPACK's fixed Huffman encoding
([RFC 9204 §4.1.2](https://www.rfc-editor.org/rfc/rfc9204.html#section-4.1.2)).

The decoder now validates those strings without materializing decoded octets.
The accepted HPACK validator moves unchanged to `src/huffman.rs`, shared by
both protocols; its attribution remains. Recognized status/content-length
names and their existing numeric decoders retain their current paths. Errors
retain the existing connection scope, including error accounting for other
requests still in flight. There is no request, latency, wire, or buffer-limit
relaxation and no deferred compact-table optimization in this change.

## Correctness evidence

- The frozen original produced 360 false samples across 15 malformed cases
  with one/two workers. `python-hpack` rejects each malformed string and
  `pylsqpack` rejects each corresponding field section independently.
- The final release executable passes 56 actual aioquic cases: 672 requests,
  252 successful responses/samples and 420 deliberate errors, zero connect
  errors, zero unexpected timeouts, and no unresolved request budgets.
  Cases include indexed/literal names and values, EOS, excess/zero padding,
  incomplete codes, empty and long valid strings, split HEADERS, informational
  fields, trailers, mixed outcomes, reset, and partial body.
- Six new Rust regressions cover decoder representations, every input split,
  and connection-wide failure accounting without duplicate samples/errors.
  Four focused parser regressions fail on original production sources; the
  valid-string control passes. Two legacy tests now distinguish valid near
  misses from malformed strings instead of expecting malformed strings to pass.
- 685 unit tests and 84 end-to-end tests pass in each of debug and release,
  including existing QUIC loss/duplicate/reorder/timeout cases. Two external
  server opt-in tests remain ignored. Format, strict all-target Clippy and
  Rust 1.91 all-target checks pass.
- Existing independent peers pass: 58 H3 finalization, 45 literal-status,
  24 critical-closure, three response-recovery scenarios, and 88 H2 Huffman
  cases. The shared fixture keeps its exact emitted STREAM/FIN, cleanup,
  request-budget, status, and latency-sample audit; six new audit tests cover
  false successes, missing evidence and emitted reset validation.

The first release fixture run rejected a negative fragmented case correctly,
but two sibling responses were cancelled by the connection error before their
FIN was emitted. Its strict wire audit failed. That case now uses one live
request, preserving all bytes/assertions and allowing the full response to be
observed before the error. Original and candidate were checked again with the
same adjusted workload. Mixed requests and connection-wide failure accounting
remain separately covered; the original failed fixture output is retained.

Reproduce with pinned peer dependencies (hpack 4.1.0 in CI; local 4.2.0):

```sh
python3 -m venv /tmp/shb-qpack-peer
/tmp/shb-qpack-peer/bin/pip install aioquic==1.3.0 pylsqpack==0.3.24 hpack==4.1.0
cargo test --locked
cargo test --release --locked
cargo clippy --locked --all-targets -- -D warnings
cargo build --release --locked
/tmp/shb-qpack-peer/bin/python -m unittest discover -s benchmarks -p 'test_h3_qpack_huffman.py'
/tmp/shb-qpack-peer/bin/python benchmarks/h3_qpack_huffman.py \
  --shb ./target/release/shb --output /tmp/shb-qpack-candidate.json
```

`--baseline` requires the known original false successes and is never a
candidate acceptance mode. Output files must be new. CI runs the candidate
peer and retains its binary/source hashes, actual emitted wire and reports.

## Validation cost, not a throughput improvement

56 reversed baseline/candidate resource processes used separate release builds
with fat LTO and one codegen unit. The workload completes production
`ResponseReader::feed`, `status`, `complete` and drop cycles against identical
prebuilt valid responses. It does not include a network, QUIC decryption,
worker scheduling or real latency collection. Software instruction counts are
from Callgrind, not hardware counters or RPS measurements.

| Workload | Responses | Instruction change | Allocations (both) |
|---|---:|---:|---:|
| static | 6,400 | +0.216% | 1 |
| raw | 6,400 | +0.946% | 1 |
| small | 6,400 | +32.503% | 1 |
| split | 6,400 | +18.806% | 12801 |
| fragmented | 6,400 | +3.964% | 19201 |
| long | 640 | +30449.554% | 1 |
| raw-long | 640 | +0.431% | 1 |

The long case has a 40,960-byte decoded value (29,184 encoded bytes). Its large
relative cost reflects the original skipping that entire field. Allocator
calls, allocated/retained bytes, consumed wire, completion/status checks and
reader size (64 bytes) match in every case. The native executables each contain
one 8,482-byte shared Huffman table; no table or per-reader state is added.
No unchanged WSL timing controls were rerun and no throughput gain is claimed.

Detailed local evidence is in
`shb/optimization-results/c493-qpack-huffman-20261204/`: frozen binaries/source
bindings, decoder oracles, all peer packets/reports, negative original controls,
full test logs, allocator/instruction runs and native protocol guards. Large
raw artifacts are deliberately not committed.

The final native guards pass all 24 H1/H2/H3 client processes with one/two workers:
20,364,209 shb samples, 22,686,916 fixed xdp-http samples, 7,972 explicitly
reported unresolved shb duration budgets, and zero unexpected errors or
AF_XDP dispatch drops. Client CPUs17/19 and four hfast workers on CPUs0/2/4/6
use separate physical cores; one/two queues, fresh WSL/veth namespaces,
generic/SKB XDP with copy and offloads disabled. Counterpart revisions are
xdp-http `ec43cb6` and hfast `8629036`; all binary overrides are explicit.
These are correctness guards, not paired performance acceptance measurements.
