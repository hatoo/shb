# QUIC CRYPTO copy, packet compaction, and flight-byte accounting

Changes were evaluated in the requested order: 3 (CRYPTO copy), 1 (ACK/loss compaction), 2 (bytes in flight). Baseline is 7b88610. Each comparison adds only its named change to the preceding accepted version. Steps 3 and 1 are accepted; step 2 was tested and reverted.

## Implementation

- CRYPTO frames borrow their source slice instead of allocating a temporary Vec and copying it again into the output buffer. Packet bytes and recovery metadata are unchanged.
- ACK/loss removal uses Vec::extract_if, preserving packet order while compacting survivors once. ACK range membership still scans the supplied ranges; the eliminated cost is repeated movement of the remaining packet suffix.
- Rejected experiment: cache bytes_in_flight on insertion, acknowledgment, and loss. ACK-only packets contribute zero. Correctness tests passed, but the hfast timing evidence did not justify adoption. The accepted source retains the original summation getter.

## Measurement conditions

All performance conclusions below use fixed hfast 6f7d454f695b0a3d6996663d87fd67bdbd604532, built from a clean detached worktree. The existing hfast worktree and its uncommitted modification were not changed. hfast uses its native QUIC stack, one worker on CPU 2, --max-streams 8192; shb uses one worker on CPU 8. Loopback, 13-byte response, kernel 6.18.58.1-microsoft-standard-WSL2, release builds with default batching. Five alternating baseline/candidate pairs per series. Whole-process user + system CPU divided by successful requests gives CPU/request. No compilation or tests ran concurrently with final timing series.

The first nginx-only startup series predates the hfast instruction and is excluded from conclusions. No microbenchmark results are used.

## 3: CRYPTO temporary allocation

10,000 req/s, 2,000 requests, trace enabled; first request-start timestamp from the shared epoch, including setup/handshake. Five trials per binary. Timing is effectively neutral and this allocation/copy simplification is retained as requested.

| Connections | Baseline median first-start ms | Step 3 median ms |
|---|---:|---:|
| 1 | 3.464 | 3.415 |
| 64 | 28.525 | 28.444 |
| 512 | 202.005 | 199.949 |

## 1: packet compaction

Two-second duration runs (three seconds for confirmation and batch-size 1 diagnostic), no trace. Percent changes are medians of paired ratios, not ratios of separately computed medians.

| Connections | Streams/conn | Pairs | Baseline median req/s | Candidate median req/s | Paired RPS change | Paired CPU/request change |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 128 | 5 | 1457792 | 1461656 | +0.04% | -0.16% |
| 1 | 4096 | 5 | 1099741 | 2614348 | -0.08% | -0.70% |
| 16 | 128 | 5 | 2620171 | 2664395 | +2.51% | -1.94% |

Paired RPS changes:
- c1/p128: +0.04%, -0.87%, +2.21%, -2.81%, +0.87%
- c1/p4096: -58.91%, +143.58%, -0.08%, +146.08%, -5.71%
- c16/p128: +4.13%, +4.81%, -2.69%, +2.51%, +1.99%

## 1: confirmation

Two-second duration runs (three seconds for confirmation and batch-size 1 diagnostic), no trace. Percent changes are medians of paired ratios, not ratios of separately computed medians.

| Connections | Streams/conn | Pairs | Baseline median req/s | Candidate median req/s | Paired RPS change | Paired CPU/request change |
|---|---:|---:|---:|---:|---:|---:|
| 16 | 128 | 5 | 2621401 | 2666228 | +1.71% | -2.00% |

Paired RPS changes:
- c16/p128: +3.76%, -0.32%, +3.04%, +1.71%, -3.29%

## 2: flight-byte counter (rejected)

Two-second duration runs (three seconds for confirmation and batch-size 1 diagnostic), no trace. Percent changes are medians of paired ratios, not ratios of separately computed medians.

| Connections | Streams/conn | Pairs | Baseline median req/s | Candidate median req/s | Paired RPS change | Paired CPU/request change |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 128 | 5 | 1467327 | 1460361 | -0.29% | -0.22% |
| 1 | 4096 | 5 | 1340868 | 1038747 | -14.50% | +17.56% |
| 16 | 128 | 5 | 2554787 | 2613939 | +1.84% | -3.88% |

Paired RPS changes:
- c1/p128: -1.82%, -0.47%, +0.78%, +1.17%, -0.29%
- c1/p4096: -4.70%, -27.47%, -58.72%, -14.50%, +24.05%
- c16/p128: +1.84%, -4.17%, +15.15%, +1.50%, +13.31%

## 2: batch-size 1 diagnostic (rejected)

Two-second duration runs (three seconds for confirmation and batch-size 1 diagnostic), no trace. Percent changes are medians of paired ratios, not ratios of separately computed medians.

| Connections | Streams/conn | Pairs | Baseline median req/s | Candidate median req/s | Paired RPS change | Paired CPU/request change |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 4096 | 5 | 2622668 | 2560163 | -2.47% | +2.41% |

Paired RPS changes:
- c1/p4096: -3.29%, -4.80%, +96.75%, +116.67%, -2.47%

## Accepted combined confirmation

Two-second duration runs (three seconds for confirmation and batch-size 1 diagnostic), no trace. Percent changes are medians of paired ratios, not ratios of separately computed medians.

| Connections | Streams/conn | Pairs | Baseline median req/s | Candidate median req/s | Paired RPS change | Paired CPU/request change |
|---|---:|---:|---:|---:|---:|---:|
| 16 | 128 | 5 | 2625322 | 2647389 | -1.33% | +1.67% |

Paired RPS changes:
- c16/p128: -2.94%, +2.91%, -1.33%, -3.16%, +1.23%

## 64 KiB POST diagnostic

Two-second duration runs (three seconds for confirmation and batch-size 1 diagnostic), no trace. Percent changes are medians of paired ratios, not ratios of separately computed medians.

| Connections | Streams/conn | Pairs | Baseline median req/s | Candidate median req/s | Paired RPS change | Paired CPU/request change |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 16 | 5 | 3491 | 3465 | +1.05% | +0.54% |

Paired RPS changes:
- c1/p16: +6.44%, +1.23%, -6.54%, +1.05%, -0.74%

## Fixed-count hardware-counter check

Native hfast, c16/p128, 8,388,608 requests per run, six trials per binary with rotated/reversed order. perf cycles:u and instructions:u count user space only, excluding kernel work. Values below are separate medians, not paired changes. This check found nearly identical user-space work in the original and accepted variants, so the aggregate small-GET speedup is unproven.

| Variant | Median req/s | User cycles/request | User instructions/request |
|---|---:|---:|---:|
| baseline | 2729457 | 1074.07 | 2671.82 |
| step3 | 2715971 | 1074.37 | 2675.37 |
| accepted | 2687843 | 1073.14 | 2671.70 |

The POST diagnostic sends a 64 KiB body on c1/p16, validates all requests succeed, and checks reported bytes sent cover all completed request bodies. It compares step 3 to the accepted step 3+1 binary.

## Scope and validation

The p4096 series has large run-to-run variation. Step 1 ranged from about -59% to +146% across paired runs there, with median -0.08%, so it cannot establish a reliable gain or regression. Step 1 showed +2.51% and +1.71% incremental RPS in two c16/p128 series. Its order-preserving compaction eliminates quadratic suffix movement, but the combined original-baseline comparison did not establish a clear small-GET throughput improvement. The 64 KiB POST diagnostic likewise does not establish a substantial gain. Do not describe the combined changes as a general speedup. Step 2 had median -14.50% at p4096 with default batching and -2.47% with batch-size 1, despite +1.84% at c16/p128; that mixed evidence did not justify adoption. The batch-size 1 diagnostic observed host UDP RcvbufErrors increases in every run on both binaries (99–355 per run), so it cannot isolate source-code effects from transport instability. Counters are host-wide, not per-socket. No claim is made that step 2 necessarily causes the p4096 slowdown. Short local tests do not guarantee the same effect on other workloads.

All measured runs are required to finish with zero request/connect errors. QUIC tests after step 3: 247 passed, two existing ignored; after step 1: 248 passed, two existing ignored. The experimental step-2 suite passed 721 unit tests and 110 E2E tests. After reverting step 2, the accepted full suite passed 720 unit tests and 110 E2E tests, with two existing unit tests ignored. Clippy --all-targets with -D warnings passed. Added tests independently check packet order, overlapping/repeated ACKs, loss decisions/deadlines, mixed ACK-only/data accounting, empty state, and reuse after draining. The dedicated step-2 counter test and counter implementation are retained only in rejected-step2.patch; the accepted ledger test still verifies flight-byte accounting against expected live packets.

Scripts, exact per-run commands, output JSON, CPU timings, source snapshots and immutable binaries are retained under measurements/quic. hfast_measure.py runs each main series; hfast_confirm.py runs the c16/p128 confirmation. Build release at each source revision, copy the binary to the named path, and use a new output directory. The scripts rely on the local CPU affinity and binary paths documented above.

Binary SHA256:
- hfast: `6aa81516059dfe7ff0ce3ed15e8be5f2b2a1bb1e21a1947cce25be0d5ff2c576`
- baseline: `463f253076356db007c620562e0e8ad37bbf2e75d83a704d9df6af0055bbeb16`
- step3: `97bef88f966919ddaf97ef9f761af678602bc7ddddfe5cfc146a16981dc46342`
- step1: `7f6c4675fbba286aabb7b393c71f91998add5c45895d0e6b55283d437f5f618d`
- step2: `f0189d239d43f3979bb7273b9b615a06e64389de60abf872db9d8b7531a8ad65`
- accepted: `7f6c4675fbba286aabb7b393c71f91998add5c45895d0e6b55283d437f5f618d`

## Representative reproduction commands

Use separately built, immutable client binaries and a clean hfast at the revision above:

```sh
taskset -c 2 hfast --tcp 0 --quic 38444 --threads 1 --max-streams 8192
taskset -c 8 CLIENT --http3 -j -t 1 -c 16 -p 128 -z 3s https://127.0.0.1:38444/
taskset -c 8 CLIENT --http3 -j -t 1 -c 64 -p 16 -R 10000 -n 2000 --request-trace NEW.parquet https://127.0.0.1:38444/
```

Run five alternating pairs for each condition and validate success/error counts before comparing RPS and CPU/request. Use distinct trace/output files. Change connection/stream counts as listed in the tables; the main throughput series uses 2s, the confirmation uses 3s. Preserve raw samples rather than selecting only favorable trials.
