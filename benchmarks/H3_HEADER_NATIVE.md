# Native shared Huffman validation

C506 measures the shared HPACK/QPACK validator with a persistent HTTP/3
workload on WSL loopback. It ports the C496 implementation onto shb
`f4850501642da2b96ed49e7f6b83aba17570ce39`, retaining subsequent correctness
fixes. It does not combine other experimental optimizations.

The validator discards symbol identities but preserves prefix transitions, EOS
and padding acceptance. Equivalent subtrees are merged at compile time: 257
states become 51, and a byte transition replaces two nibble transitions. The
shared table grows from 8,482 to 13,107 bytes. Numeric decoding, error strings,
request counts, timestamps and latency sampling are unchanged.

## Results

| Decoded ignored value | Primary baseline → candidate RPS | Gain | Reversed confirmation gain |
| --- | ---: | ---: | ---: |
| 4 KiB Huffman | 67,466 → 104,933 | +55.53% | +62.11% |
| 16 KiB Huffman | 16,767 → 27,664 | +64.99% | +63.32% |
| Static control | 906,424 → 901,548 | -0.54% | +0.24% |
| 15-byte Huffman control | 866,316 → 873,801 | +0.86% | +2.11% |
| 16 KiB raw control | 64,619 → 64,891 | +0.42% | -1.59% |

All 83,080,240 measured/warmup responses across 80 processes reconcile
peer requests/FINs with successful responses, status counts and latency samples.
Zero request/connect errors, unresolved budgets or peer-reported lost packets.
Across affected measured trials, client CPU is 98.14–99.50%; the busiest peer
thread is at most 30.60%. The slowest affected candidate exceeds the fastest
baseline by at least 53.64% in each phase/workload. This clears the 3% gate
and the observed trial spread. It is not a statistical confidence interval.

Primary client CPU/request falls from 14.72 to 9.40 µs for 4 KiB and from
59.50 to 36.00 µs for 16 KiB. The JSON retains every trial and latency summary.
The claim is limited to these large ignored Huffman fields on this workload.
Static/short controls are less client-limited; small control differences do
not establish gains or regressions. In particular, raw 16 KiB changes from
+0.42% in primary to −1.59% in confirmation. No general H1/H2/H3 or tail-latency
gain is claimed. The 4,625-byte table growth remains a cache-footprint tradeoff.

[Per-trial results and binary hashes](H3_HEADER_NATIVE.json) accompany the
reproduction harness. Local full ledgers are under
`optimization-results/c506-long-huffman-20261205/`.

## Correctness

Debug and release each pass 697 unit and 85 end-to-end tests; two pre-existing
external opt-ins remain ignored. Format, strict all-target Clippy and Rust 1.91
checks pass. New exhaustive state/byte equivalence and EOS/padding tests accompany
the unchanged independent Huffman corpora. Six native ledger/oracle tests reject
64 semantic false-success mutations. Independent TCP/TLS H2 and aioquic H3
Huffman, finalization, reset, fragmented, trailer and partial-body suites pass.

The new peer passes five full-wire cases (95 responses), and both binaries
pass twenty one/two-worker native cases (81,980 samples), including partial
final waves. Ordinary 24 H1/H2/H3 guards reconcile 21,167,967 shb and 23,707,222
fixed xdp-http samples, 8,704 explicit shb duration budgets and zero unexpected
errors or dispatch drops. These guard runs are correctness evidence.

## Workload and independent qualification

The benchmark peer uses Quinn with four runtime workers, at most 64 live
connections and an 8 MiB send window per connection. Each connection has one
request handler; responses use a shared, prebuilt Bytes buffer. Stream credit
and backpressure remain enabled. There is no deliberate response hold or
GOAWAY, and there is no per-response QPACK encoding.

`h3_header_native.py` uses python-hpack to encode valid literal `x-ignored`
values, and pylsqpack to independently decode the complete sections. Its
aioquic oracle checks complete bytes, headers, body and FIN across 19 responses
with initial credit 8, including a partial last wave. Static and short headers
and a raw 16 KiB value are controls. All responses have status 200 and a 13-byte
body. Encoded Huffman values are 3,277 and 13,107 bytes for the 4/16 KiB fields;
complete field sections are 3,298 and 13,128 bytes, below the 32 KiB limit.

The native client uses 8 persistent connections, 32 concurrent streams each,
GET /, Host: localhost, batch-linger 1 µs, and a fixed request count. The ledger
requires every peer request and queued FIN to reconcile with a successful
client response and latency sample, normal connection closure, and zero
unresolved budget. Peer FIN queuing alone is not treated as delivery.

## Measurement method

Release fat LTO, one codegen unit, default mimalloc, rustc 1.100.0; separate
Cargo targets and frozen binaries. The baseline binary is reused only after
checking its revision, complete production-source hashes, compiler and digest.
The same frozen Quinn peer is used throughout. One client worker on CPU 16 (physical
core 8); server workers restricted to CPUs 0,2,4,6 (physical cores 0–3).
Their SMT siblings, CPUs 17 and 1,3,5,7 respectively, are not used.
Each trial has a new peer/socket and unique evidence directory.

Saturation screens precede comparisons. Each phase has separate warmups and
three independent runs per variant. Primary order is AB/BA/AB; confirmation
uses BA/AB/BA and reverses workload order. Counts are 400,003 for 4 KiB headers,
100,003 for 16 KiB, 3,000,003 for static/short controls, and 200,003 for raw 16 KiB.
There is no overlapping build or benchmark. The full run includes final drain,
all samples, exact error/budget accounting and packet-loss counters.

These are WSL loopback UDP results with the existing loopback offloads enabled.
They are not physical-NIC, AF_XDP or zero-copy measurements. Client CPU excludes
some kernel/softirq work; peer thread CPU measures utilization, not a general
server-performance result. Ordinary H1/H2/H3 correctness guards use a fixed
hfast and xdp-http on fresh WSL/veth SKB/copy namespaces with offloads disabled.

## Reproduction

Install aioquic 1.3.0, pylsqpack 0.3.24 and hpack 4.1.0 in a Python environment
(the local run used hpack 4.2.0). Build a separate candidate and keep the baseline
binary immutable. Choose disjoint physical CPU sets available on the machine.

```sh
cargo build --locked --release --bin shb --example h3-header-peer
python benchmarks/h3_header_native.py --oracle --count 19 --streams 8 \
  --case h16k --peer /absolute/path/to/h3-header-peer \
  --peer-cpus 0,2,4,6 --output /absolute/path/to/new-oracle-results
python benchmarks/h3_header_native.py --shb /absolute/path/to/frozen-shb \
  --peer /absolute/path/to/frozen-peer --case h16k --count 100003 \
  --client-cpus 16 --peer-cpus 0,2,4,6 --output /absolute/path/to/new-trial
```

Run both variants in the orders above with separate warmups. CI runs the five
wire oracles and 1/2-worker native cases as correctness checks, with no timing
claim for its shared hosted CPUs.
