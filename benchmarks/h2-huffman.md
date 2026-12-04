# Ignored HTTP/2 Huffman fields and response accounting

A response containing an invalid Huffman-encoded field name or ignored value
previously earned a successful completion and latency sample. For example,
a valid `:status` and body followed by an ignored `server` value containing an
HPACK EOS code was accepted. Trailers had the same problem.

`decode_response` now validates ignored Huffman strings without materializing
the decoded bytes. A compile-time nibble DFA recognizes the complete code tree,
rejects EOS inside a string, and checks the final padding. Its code ranges come
from [RFC 7541 Appendix B](https://www.rfc-editor.org/rfc/rfc7541.html#appendix-B);
[section 5.2](https://www.rfc-editor.org/rfc/rfc7541.html#section-5.2) defines the
EOS and padding requirements. The validator and raw test fixtures are adapted
from hatoo/xdp-http C489, commit `ec43cb6`, with attribution in their sources.

Canonical Huffman `:status` and `content-length` names still use exact encoded
comparisons. Their numeric decoders and existing `ResponseHeaders::malformed`
stream-error behavior are unchanged. Ignored compression errors propagate as
connection errors, even after a bad numeric field or on an already-retired
stream. This does not add general HTTP field-name/value grammar validation.

## Correctness gate

The independent Python peer runs the actual io_uring client over h2c and TLS
(ALPN h2), with one and two workers. It records every request, raw response
write, final report, binary hash, source hash, and cleanup outcome. `hyper-h2`
decodes client controls; `hyperframe` and `python-hpack` independently audit
complete bodies, continuation framing and injected malformed field blocks.
Fixed large header blocks are encoded before starting clients and cached.

```sh
python3 -m venv /tmp/shb-huffman-venv
/tmp/shb-huffman-venv/bin/pip install h2==4.3.0 hpack==4.1.0
cargo test --locked
cargo test --release --locked
cargo clippy --all-targets --locked -- -D warnings
cargo build --release --locked
/tmp/shb-huffman-venv/bin/python -m unittest discover -s benchmarks -p 'test_h2_huffman.py' -v
/tmp/shb-huffman-venv/bin/python benchmarks/h2_huffman.py --shb ./target/release/shb --output /tmp/shb-huffman-candidate.json
```

Use a new output path for each run. `--baseline` explicitly requires the old
false-success behavior and is only for a binary from before this fix; it never
weakens the candidate gate. Against frozen default `dc01457`, the 88-case peer
records 264 successes, including 210 false successes. Debug and release
candidates each preserve the 54 valid successes and report 210 expected errors,
with no missing latency samples, unexpected timeouts, or connection failures.

Ten new Rust tests cover every code pair and padding boundary, independent
accept/reject digests for all 0–2-byte strings and 16,384 longer strings, ignored
names/values in all literal forms, long strings, malformed numeric prefixes,
every transport/CONTINUATION cut, trailers, and retired/reset streams. Five
selected regressions also fail with original production code. The existing
lookalike-name test now requires malformed padding to fail instead of be ignored.
The six Python tests include negative controls for the accounting auditor.

Local debug and release each pass 679 unit tests and 84 end-to-end tests; two
existing external-server opt-ins remain ignored. Format, strict all-target
Clippy and Rust 1.91 checks pass. Existing finalization (148 TCP/TLS cases),
frame-size (100 cases), and duration-drain gates also pass.

## Cost, not a throughput claim

This fix adds required validation work. It is not a performance optimization.
Local complete-response production `Connection` cycles compare frozen dc01457
sources with the candidate, using Rust 1.100, fat LTO, one codegen unit and
mimalloc. There are 64 connections, a complete 13-byte body, static/raw/Huffman
headers and identical request/response semantics. Seven workloads each use two
reversed baseline/candidate rounds in separate processes. Allocation-instrumented
binaries and uninstrumented Callgrind instruction binaries are separate (56
processes total). Both rounds produce identical instruction counts.

| Workload | Responses | Baseline allocations | Candidate allocations | Instruction change |
|---|---:|---:|---:|---:|
| static | 6,400 | 448 | 448 | +0.117% |
| raw | 6,400 | 448 | 448 | -0.136% |
| huffman | 6,400 | 448 | 448 | +52.484% |
| continuation | 6,400 | 576 | 576 | +44.141% |
| fragmented | 6,400 | 704 | 704 | +5.787% |
| long | 640 | 576 | 576 | +911.001% |
| raw-long | 640 | 576 | 576 | +0.014% |

All workloads preserve exact completion counts, input bytes, output hashes,
allocation calls, requested bytes and retained bytes. `Connection` remains
208 bytes; the validator adds 8,482 shared read-only bytes and no per-connection
state. Connection allocations return to their starting live-byte count after
teardown. Requested/retained allocation bytes are not RSS. The instruction
changes above include the complete protocol cycles, not just the validator.
No unchanged WSL throughput controls were retried, and no throughput or latency
gain is claimed. Raw local evidence and frozen binaries are indexed under
`optimization-results/c490-h2-huffman-20261204/` (not committed).

Fixed native H1/H2/H3 correctness guards also pass: 24 processes including
warmups, 21,040,452 shb samples, 23,504,558 fixed xdp-http control samples,
8,992 explicit unresolved shb duration-budget entries, zero unexpected errors
and zero dispatch drops. The native server stays fixed at hfast `8629036` and
the other client at xdp-http `ec43cb6`. These WSL/veth runs use generic/SKB XDP,
copy mode, disabled offloads, fresh namespaces, one/two queues, four server
workers, client physical cores on CPUs 17/19 and disjoint server CPUs 0/2/4/6.
838,995 packets are explicitly recorded as forwarded across xdp workers.
These are neither physical-NIC measurements nor evidence of a throughput gain.
