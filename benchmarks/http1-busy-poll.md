# HTTP/1.1 completion busy polling

`--busy-poll` preserves multishot receives and success CQEs. It submits pending
SQEs and runs deferred task work with `IORING_ENTER_GETEVENTS` and
`min_complete=0`, then processes the CQ without sleeping. `submit()` alone
would not guarantee deferred receive progress. The option is off by default:
workers remain busy even when connections have no responses ready.

## Investigation measurements

Measured against master afbde4b using an equivalent diagnostic implementation
of the nonblocking enter path, before adding the CLI switch. AMD Ryzen 9 3950X,
WSL2 Linux 6.18.58.1-microsoft-standard-WSL2, full-LTO release builds without PGO.
HTTP/1.1 plaintext loopback, small responses. These are short diagnostic runs,
not replacements for the main README benchmark table.

nginx 1.31.8, 16 workers; clients `-t 16 -c 992 -z 5s`. Three alternating-order
rounds, no outlier removal. Counters attached to nginx, no multiplexing:

| Metric (median) | Normal waits | Busy polling |
| --- | ---: | ---: |
| Requests/sec | 1,035,915 | 1,134,625 |
| nginx instruction-side L2 misses/response | 500 | 285 |
| nginx cycles/response | 57,040 | 52,771 |
| nginx instructions/response | 22,241 | 22,287 |
| Client CPU microseconds/response | 11.70 | 13.94 |
| Client voluntary context switches / run | 172,586 | 69 |

Paired throughput changes: +9.56%, +10.74%, +9.45%. Client CPU time per response
increased about 19%. CPU accounting includes process initialization/reporting;
RPS uses the request measurement interval. Kernel-cycle samples still contained
`io_poll_wake` and `__io_req_task_work_add` with busy polling: removing receive
notifications was not necessary for the improvement.

hfast, one server thread on CPU 2 and one client thread on CPU 8, `-c 64 -z 5s`,
2-second baseline warmup and five rotating-order rounds:

| Metric | Normal waits | Busy polling |
| --- | ---: | ---: |
| Median requests/sec | 177,172 | 180,648 |

Paired changes: -0.57%, +2.26%, +5.16%, -2.23%, +10.18%. The median is +2.26%,
but variability is too large to claim a repeatable hfast improvement. A separate
single-shot `MSG_DONTWAIT` receive/retry experiment regressed hfast, so it is
not part of this change.

These results implicate waiting/waking and execution timing, not a specific
instruction address or proven cache-set conflict. The experiment also changes
completion batching. Guest/host scheduling effects have not been separated.

## Reproduction

Use the same server, CPU placement, thread/connection counts, and duration for
both modes. Alternate order over multiple rounds and retain failures/outliers:

```sh
shb -j -t 16 -c 992 -z 5s http://127.0.0.1:3010/
shb -j --busy-poll -t 16 -c 992 -z 5s http://127.0.0.1:3010/
```

Use `/usr/bin/time` to capture client CPU and voluntary context switches. On
this Zen 2 PMU, event `0x64` masks `0x01` and `0x08` split instruction and data
L2 misses. Their sum agreed with generic `cache-misses` within 0.024% in the
investigation. These raw events are CPU-specific; non-precise event samples
must not be interpreted as exact triggering fetch addresses.

## CLI implementation recheck

The final opt-in implementation was rechecked with the same release binary,
with and without `--busy-poll`. Three alternating-order pairs per server,
5 seconds per run after a 2-second baseline warmup; same server/affinity
settings as above. All requests returned status 200 without request/connect
errors. [Per-run results and binary hash](http1-busy-poll-results.json).

| Server | Normal RPS median | Busy RPS median | Median paired change | All paired changes |
| --- | ---: | ---: | ---: | --- |
| nginx | 1,052,471 | 1,162,177 | +10.72% | +10.72%, +10.93%, +2.67% |
| hfast | 177,365 | 181,911 | +2.66% | +4.20%, +2.66%, +1.30% |

The hfast recheck is positive in these short runs, but does not override the
larger variability in the five-pair investigation above. CPU cost remains a
reason to make this mode opt-in.
