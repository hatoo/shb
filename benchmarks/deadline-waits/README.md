# Deadline-driven worker waits

With `--rate 10000 -t 1 -c 4`, a slot could become due between admission and preparing the wait. The old pacer treated every overdue slot as blocked on I/O and retained the 100 ms polling timeout even when a connection was free. HTTP/1 repeatedly slept for ~100 ms, then caught up in bursts. HTTP/2 exposed the same issue with `--batch-size 1`. Send-based latency hid the queueing delay.

Rate-limited workers now wait for I/O, an io_uring timeout CQE, or a shutdown eventfd. One reusable deadline timer per worker tracks rate admission, request timeouts, drain deadlines and QUIC timers; the existing run-cutoff timer is retained. Absolute CLOCK_MONOTONIC deadlines are translated from the fast clock only when a timer is armed or moved earlier. Existing earlier timers are retained rather than updated on every I/O batch. Timer/update/shutdown CQEs are filtered before connection indexing, including teardown.

The pacer snapshots the start of each admission turn. A slot after that snapshot retains its timer even if it becomes due during admission. A slot already due at the snapshot was offered to every connection; if it remains unclaimed, capacity is unavailable and the worker waits for I/O without repeatedly arming an expired timer. The Unlimited policy remains zero-sized with no admission clock read. `P::ENABLED` now selects the entire wait path at compile time: unlimited workers allocate no pacing timer, install no shutdown poll, perform no added deadline scan, and do not inspect pacing control CQEs. Their original bounded submission waits are retained, including H2 drain and H3 QUIC bounds. Thus the 100 ms polling bound is removed only for paced workers; removing it from the unlimited path is outside this change.

Ctrl-C latches a shared nonblocking eventfd. Each paced ring has its own one-shot poll; nobody consumes the eventfd value, so every paced worker wakes. The handler uses only atomics and async-signal-safe operations and preserves errno. Registration also checks for a signal that arrived before the fd was published.

## Original PR comparison (before separating unlimited waits)

Base: `924c774c0fe833bad03dbd61e0127d6de517d684`. Both binaries used `cargo build --release --locked`, default mimalloc, no PGO; production compiler/profile/features/dependency fingerprints match (`build-inputs.json`). nginx 1.31.8 on the same WSL2 host, auto workers, loopback, 13-byte response. One worker, four connections, H2/H3 32 streams. One-second warmup per protocol/binary; alternating order, three-second trials. H1 unlimited has three trials per binary; H2/H3 unlimited and the stop reproductions have two; H3 scheduled has one.

| Mode | Baseline max latency (ms) | Candidate max latency (ms) |
|---|---:|---:|
| H1 scheduled | 100.249–100.267 | 1.669–1.757 |
| H2 batch1 | 100.315–100.439 | 1.633–1.799 |
| H3 scheduled | 9.421–9.421 | 7.449–7.449 |

H3 scheduled includes initial connection/handshake queueing; this change does not remove those startup samples. All compared runs had zero request errors and exact sample counts. Each rate-limited confirmation completed all 30,000 scheduled requests.

| Unlimited | Baseline median req/s | Candidate median req/s | Difference |
|---|---:|---:|---:|
| H1 | 39,042 | 32,853 | -15.85% |
| H2 | 283,432 | 277,152 | -2.22% |
| H3 | 578,275 | 626,931 | +8.41% |

These short loopback trials are noisy, not proof of zero overhead. The initial broader sweep is retained in `initial-sweep.json`; H2 in particular fluctuated between roughly 230k and 330k req/s. The final confirmation followed a conservative clock-conversion ordering fix, checked addition for unusually large request deadlines, and refreshing QUIC deadlines after sends/reconnects.

## Initial controlled HTTP/1 follow-up (superseded below)

The unpinned HTTP/1 result above was unstable. Pinning the client to CPU 0 and a single nginx worker to CPU 2 reduced that difference substantially. Five alternating three-second trials gave median 113,533 req/s for baseline and 110,629 for this change (-2.56%; `isolated.json`). A second three-trial comparison gave 102,022 versus 100,892 (-1.11%; `direct.json`, where `before-direct` is the final implementation). These are short trials on the same host, not evidence of zero overhead: a small unlimited HTTP/1 regression remains.

That second comparison also tested replacing extended wait arguments with `submit_and_wait(1)` for single-completion waits (`candidate` in `direct.json`). Its median was 89,960 req/s, so this experiment was reverted. The original PR implementation and its validation results are the versions used in `results.json` and `isolated.json`. CPU affinity, commands, CPU usage and context-switch counts are recorded with each follow-up sample.

## Pacing cost

Precise deadline wakeups reduce batching at low rates. In the initial H2 10k req/s sweep, send-based median latency fell from ~0.568 ms to ~0.100 ms, while client CPU rose from ~0.105 to ~0.434 CPU-seconds per wall second. This is an explicit cost of servicing individual send deadlines instead of holding a 500 µs batch. The rate-disabled path does not install these pacing timers. No claim is made that paced CPU usage is unchanged.

## Original PR validation

- Debug and release: 710 unit tests + 100 integration tests passed in each profile (2 ignored).
- Regression coverage: slot deadlines crossing during admission; overdue blocked slots without timer spin; run-end wakeup after all slots are issued; kernel timeout update/expiry/rearm; update-versus-expiry handling; Ctrl-C waking eight workers across H1/H2/H3, both awaiting I/O and future rate slots.
- Existing HTTP/1/2/3 timeout, accounting, cancellation, drain, reconnect and rate-mode tests passed.
- Silent TCP/UDP peers at 100k scheduled req/s: all three protocols exited after the 1s run + 200ms drain. Child CPU was 23–47ms over ~1.23s wall time, confirming blocked admission did not busy-spin (`blocked.json`).
- `cargo clippy --locked --all-targets -- -D warnings`, formatting and diff checks passed.

Reproduce that matrix with `python3 benchmarks/deadline-waits/measure.py BASELINE CANDIDATE NGINX_ROOT NEW_OUTPUT_DIRECTORY`. The output includes every command, JSON report and child CPU time. Benchmark binaries and Cargo output are removed after validation; results and source remain.

## Final change: preserve the unlimited wait path

The original 1–3% H1 slowdown was not dismissed as measurement error. Assembly inspection found calls to `Wait::arm(None)` on unlimited turns and `Wait::completion` on ordinary I/O CQEs. Moving those checks into inline wrappers removed the calls but did not restore throughput. A separate ablation retained that change and restored only the 100 ms argument to the wait API: H1 median throughput was 109,012 req/s for master, 110,844 for the old-wait ablation, and 106,078 for the timeout-free wait (`old-wait.json`). This implicates the common wait change, including its generated code, rather than showing runtime rate scheduling in Unlimited. It does not establish a specific kernel mechanism.

The final fix selects the complete wait path using `P::ENABLED`. Unlimited retains the original wait API and bounds, and has no pacing timer allocation, shutdown poll registration, extra deadline scan or pacing completion dispatch. The generated H1/H2/H3 Unlimited workers have no calls to `uring::wait`; H1's legacy wait is inlined (`separated-assembly.txt`). Paced workers retain deadline CQEs and eventfd wakeups. This deliberately preserves the unpaced polling bound instead of changing both execution paths in the rate-limit fix.

Final matched production builds, one nginx worker on CPU 2 and client on CPU 0: six five-second H1 trials, three three-second H2/H3 trials, with order rotated across the three binaries. `before-isolation` denotes original PR commit 83d2365; `candidate` is the final separated implementation. Build hashes and the exact source delta are in `separated-builds.json`; full samples are in `separated.json`.

| Unlimited | Master median req/s | Original PR median req/s | Final median req/s | Final vs master |
|---|---:|---:|---:|---:|
| H1 | 112,086 | 110,411 | 112,441 | +0.32% |
| H2 | 88,208 | 90,095 | 88,722 | +0.58% |
| H3 | 189,609 | 182,953 | 184,708 | -2.58% |

H1 no longer shows the earlier consistent slowdown in this comparison. H2/H3 still vary between trials; the H3 median difference is reported rather than treated as proof of either zero overhead or a regression. The code-path isolation is verified independently of these short, non-PGO loopback measurements. All runs had zero request errors and matching latency sample counts. Final paced checks completed all 30,000 requests for each protocol and did not reproduce the 100 ms admission stall.

Final validation: 710 unit tests + 100 integration tests passed in release (2 ignored), including rate scheduling, timeouts, drain and multiworker Ctrl-C for paced and unlimited workers. Clippy with warnings denied, formatting and diff checks passed. The earlier debug results above apply to the original PR revision.

Reproduce with `python3 benchmarks/deadline-waits/compare-unlimited.py BASELINE ORIGINAL_PR CANDIDATE NGINX_ROOT NEW_OUTPUT_DIRECTORY`. This requires CPUs 0 and 2 and free ports 3013/3456. It records the exact commands and checks errors, request counts and samples. Build outputs are removed after validation; source and measurement evidence remain.
