# HTTP/2 SETTINGS window aggregation

Measured 2026-12-04 on WSL2. This improves the narrow workload where a peer
repeats unequal `SETTINGS_INITIAL_WINDOW_SIZE` entries within one frame while
many uploads are open. It is not a general HTTP/2 throughput claim.

## Change and bounds

The repaired baseline is shb `ef92eaacbedcd0147c7730c7775a29c45fa86b57` (PR89).
The candidate summarizes the maximum and final **changed** values in the valid
prefix of a SETTINGS frame, then traverses live streams once. For starting
setting I and stream window w, the window after entry v is w + v - I. Its
maximum therefore checks every intermediate upper bound; the final delta
preserves the exact upload credit. Negative credit, private WINDOW_UPDATE
grants, resets, unchanged entries and zero-final-delta excursions are retained.
An earlier overflow still wins over a later malformed setting. No ACK is emitted
on failure. Connection errors discard the connection; its partially mutated
private state is not required to match after a fatal error. Earlier response
events remain intact. No fields or allocations were added; Connection is 208 B.

## Matched native measurements

One shb worker on CPU17 (physical core8), one fixed peer on CPU0 (core0), one
connection, 16,384 streams, 1-byte POST body `x`, 3-byte response `ok\n`.
Each measured process completes 1,024 cohorts: 16,777,216 requests and latency
samples. A cohort receives one frame with 1,024 alternating initial-window
values 1/2; the peer waits for every exact byte and END_STREAM before responding.
It resets initial credit to zero before the next cohort. The control uses one
entry instead, with every other parameter unchanged.

Release builds use rustc 1.100.0, fat LTO and one codegen unit. Immutable own
baseline and candidate; identical fixed peer in all timed runs. Fresh user and
network namespaces with loopback per trial; no competing build or benchmark.
Separate 128-cohort warmups. Primary order B,C,C,B,B,C; independent confirmation
C,B,B,C,C,B. All configured latency collection remains enabled. These are WSL
loopback measurements, not physical-NIC or AF_XDP throughput measurements.

| Workload | Set | Baseline median RPS | Candidate median RPS | Change | CPU time change | p99 change |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 1,024 entries | primary | 936,701 | 3,466,245 | +270.048% | -78.722% | -69.060% |
| 1,024 entries | confirmation | 940,235 | 3,520,255 | +274.401% | -78.957% | -69.108% |
| One entry | ordinary | 3,482,190 | 3,460,561 | -0.621% | +2.000% | -2.984% |
| One entry | ordinary-confirmation | 3,468,378 | 3,487,434 | +0.549% | -1.412% | -2.136% |

All six repeated-entry pairs improve (+265.369% to +279.631%), beyond the spread
within either version. All 24 measured processes account for 402,653,184 exact
requests/samples with zero errors and zero unresolved budgets. Header fingerprints
and exact body/response ledgers agree within each workload. The single-entry
results do not establish a small speedup or precise latency equivalence. Client
CPU seconds include system time and final reporting; they exclude peer CPU and
some kernel work. The RPS interval is shb's unchanged reported run duration.

## Deterministic work and correctness

64 reversed Callgrind processes cover 0/1/64/16,384 streams, 1/1,024 entries,
and parser-only/full-cycle scopes, with two validated cohorts per process.
At 16,384 streams and 1,024 entries, parser instructions fall
335,606,086 -> 377,204 (-99.888%); full-cycle instructions fall approximately
397,348,006 -> 62,068,941 (-84.379%). Wire hashes, uploaded bytes, completions
and object size agree. Parser counts reproduce exactly; the full cycle includes
allocator variation (up to 12,515 baseline instructions, under 0.004%), retained
in the evidence. These are software instructions, not hardware cycles.
One changed entry adds 17 parser instructions per frame, independent of stream
count; full-cycle instructions are effectively unchanged.

695 unit tests and 84 end-to-end tests pass in each of debug and release; two
pre-existing external opt-ins remain ignored. Format, strict all-target Clippy
and Rust 1.91 checks pass. Four new tests include 2,400 sequential-model cases,
negative/private credit, sparse/reset slots, error order, zero-final-delta
excursions, fragmented delivery and exact body/completion checks. Existing
intermediate-overflow regressions remain enabled. Final-value-only and
zero-final-delta-skip mutants each fail six regression tests.

The independent bounds peer passes all 16 TCP/TLS cases in each profile:
36 valid samples and 36 expected errors, with no invalid successes. Complete
upload interop passes 13 client, 21 native-peer and 6 TLS rejection cases.
The standalone benchmark peer is qualified by hyper-h2 and the actual candidate
for both entry counts. Native H2 guards with frozen hfast `cb2be30` and xdp-http
`99e2161`, one/two client workers and four server workers, pass with 31,779,340
samples, 7,584 explicitly unresolved duration budgets, zero unexpected errors
and zero dispatch drops. Those guards use fresh WSL/veth SKB/copy namespaces,
client CPUs17/19 and server CPUs0/2/4/6, with offloads disabled; they are not
before/after performance comparisons.

## Reproduce

Build the client revisions into separate Cargo targets, and copy their release
binaries before editing. Compile the fixed peer once:

```sh
rustc --edition=2024 -O -C lto=fat -C codegen-units=1 \
  benchmarks/h2-settings-upload-peer.rs -o /tmp/h2-settings-upload-peer
python benchmarks/check-h2-settings-upload-peer.py \
  --peer /tmp/h2-settings-upload-peer --shb /absolute/path/to/shb \
  --output /absolute/path/to/new-qualification-directory
```

The Python check requires hyper-h2 and hpack (CI installs h2 4.3.0). For each
trial enter a fresh `unshare --user --map-root-user --net` shell, then:

```sh
ip link set lo up
taskset -c 0 /tmp/h2-settings-upload-peer 18080 16384 1024 1024 > peer.json &
taskset -c 17 /absolute/path/to/immutable-shb --http2 \
  -n 16777216 -c 1 -p 16384 -t 1 --batch-linger 1 --timeout 20s \
  -d x -j http://127.0.0.1:18080/upload > client.json
wait
```

The peer's first stdout line is `listening`; await it before starting shb.
Use unique output files per trial. For controls change only the peer's final
argument to 1. For warmups change rounds to 128 and requests to 2097152.
Verify peer exit status, exact request/body/END_STREAM/response counts,
2,048 SETTINGS ACKs, client errors=0, samples=16,777,216, status=200 and
unresolved=0. Repeat in both orders above; do not compare different entry counts
as an optimization gain. The full peer and instruction harness, binary/source
bindings and every raw report are retained locally under
`optimization-results/c500-h2-settings-fold-20261204/`; raw artifacts are not
included in the repository.
