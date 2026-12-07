# Deadline-driven worker waits

With `--rate 10000 -t 1 -c 4`, a slot could become due between admission and preparing the wait. The old pacer treated every overdue slot as blocked on I/O and retained the 100 ms polling timeout even when a connection was free. HTTP/1 repeatedly slept for ~100 ms, then caught up in bursts. HTTP/2 exposed the same issue with `--batch-size 1`. Send-based latency hid the queueing delay.

Workers now wait for I/O, an io_uring timeout CQE, or a shutdown eventfd. One reusable deadline timer per worker tracks rate admission, request timeouts, drain deadlines and QUIC timers; the existing run-cutoff timer is retained. Absolute CLOCK_MONOTONIC deadlines are translated from the fast clock only when a timer is armed or moved earlier. Existing earlier timers are retained rather than updated on every I/O batch. Timer/update/shutdown CQEs are filtered before connection indexing, including teardown.

The pacer snapshots the start of each admission turn. A slot after that snapshot retains its timer even if it becomes due during admission. A slot already due at the snapshot was offered to every connection; if it remains unclaimed, capacity is unavailable and the worker waits for I/O without repeatedly arming an expired timer. The Unlimited policy remains zero-sized with no admission clock read. H1/H2 without request/drain deadlines do not scan connections to compute a timer.

Ctrl-C latches a shared nonblocking eventfd. Each ring has its own one-shot poll; nobody consumes the eventfd value, so every worker wakes. The handler uses only atomics and async-signal-safe operations and preserves errno. Registration also checks for a signal that arrived before the fd was published.

## Final production-binary comparison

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

## Controlled HTTP/1 follow-up

The unpinned HTTP/1 result above was unstable. Pinning the client to CPU 0 and a single nginx worker to CPU 2 reduced that difference substantially. Five alternating three-second trials gave median 113,533 req/s for baseline and 110,629 for this change (-2.56%; `isolated.json`). A second three-trial comparison gave 102,022 versus 100,892 (-1.11%; `direct.json`, where `before-direct` is the final implementation). These are short trials on the same host, not evidence of zero overhead: a small unlimited HTTP/1 regression remains.

That second comparison also tested replacing extended wait arguments with `submit_and_wait(1)` for single-completion waits (`candidate` in `direct.json`). Its median was 89,960 req/s, so this experiment was reverted. The final implementation and validation results are the versions used in `results.json` and `isolated.json`. CPU affinity, commands, CPU usage and context-switch counts are recorded with each follow-up sample.

## Pacing cost

Precise deadline wakeups reduce batching at low rates. In the initial H2 10k req/s sweep, send-based median latency fell from ~0.568 ms to ~0.100 ms, while client CPU rose from ~0.105 to ~0.434 CPU-seconds per wall second. This is an explicit cost of servicing individual send deadlines instead of holding a 500 µs batch. The rate-disabled path does not install these pacing timers. No claim is made that paced CPU usage is unchanged.

## Validation

- Debug and release: 710 unit tests + 100 integration tests passed in each profile (2 ignored).
- Regression coverage: slot deadlines crossing during admission; overdue blocked slots without timer spin; run-end wakeup after all slots are issued; kernel timeout update/expiry/rearm; update-versus-expiry handling; Ctrl-C waking eight workers across H1/H2/H3, both awaiting I/O and future rate slots.
- Existing HTTP/1/2/3 timeout, accounting, cancellation, drain, reconnect and rate-mode tests passed.
- Silent TCP/UDP peers at 100k scheduled req/s: all three protocols exited after the 1s run + 200ms drain. Child CPU was 23–47ms over ~1.23s wall time, confirming blocked admission did not busy-spin (`blocked.json`).
- `cargo clippy --locked --all-targets -- -D warnings`, formatting and diff checks passed.

Reproduce the final matrix with `python3 benchmarks/deadline-waits/measure.py BASELINE CANDIDATE NGINX_ROOT NEW_OUTPUT_DIRECTORY`. The output includes every command, JSON report and child CPU time. Benchmark binaries and Cargo output are removed after validation; results and source remain.
