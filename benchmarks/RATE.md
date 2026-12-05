# Fixed arrival rate and unrestricted-mode guard

The rate policy is selected once when each worker starts. `run_worker_paced`
gets either the zero-sized `Unlimited` or `FixedRate` concrete type. Policy
hooks on `Unlimited` are inlined constants/no-ops; no trait objects, rate clocks,
rate maps, or runtime rate-option checks are used in its request loop. Existing
HTTP/1.1, HTTP/2 and HTTP/3 connection and in-flight record layouts are unchanged.
Rate-only scans and drain checks sit behind the associated constant `ENABLED`.
The report container gains optional metadata, populated only by rate workers.
Worker bodies are explicitly kept out of the thread-entry dispatcher with
`#[inline(never)]`, so the rate body does not share stack/register allocation
with the unrestricted loop. This adds only one entry call per worker.

Each worker owns every W-th global arrival slot. Integer division computes the
original deadline without accumulating interval rounding. Backlog is represented
by counters, not one allocation per queued arrival. Only admitted live requests
have a timestamp entry, removed on completion/failure/connection retirement.
Rate workers reserve at most 4,096 latency samples initially; an overloaded
arrival schedule does not reserve memory for every unissued request. Completed
latency samples still grow as in the existing reporter.

`--latency-from send` retains the existing protocol timestamps; `scheduled`
uses the separate rate timestamp on success. The original timestamps remain
available to request timeout logic. Rate-mode HTTP rejections settle the arrival
as an error instead of refunding it as a new arrival. Unrestricted retries are
unchanged. QUIC recovery and partial request bodies never consume rate slots.

Duration runs retain all arrivals before their cutoff, wait until that cutoff
even at very low rates, then drain for up to five seconds by default. Queued
and active unfinished work are reported separately at the drain bound/Ctrl-C;
neither gets a fabricated success or latency. Worker-local queues do not steal
from other workers. Catch-up is limited by available connections/streams, not
by a second rate cap. This is an arrival-rate model, not a hard wire-rate cap.

## Correctness checks

- Debug and release: 703 unit tests and 99 end-to-end tests pass in each profile;
  two pre-existing external opt-in tests are ignored.
- `cargo fmt --check` and `cargo clippy --locked --all-targets -- -D warnings` pass.
- `cargo +1.91.0 check --locked --all-targets` passes (the declared MSRV).
- New scheduler tests compare interleaved workers to an independent global
  rational schedule, including rates below the worker count, uneven budgets,
  fractional last duration intervals, and long schedules without rounding drift.
- Executable tests cover H1/H2/H3, TLS H1/H2, delayed peers, both latency origins,
  queued duration drains and expiry, low-rate duration, failed connections,
  reconnects, GOAWAY, body flow control, zero budgets, and invalid arguments.
- A raw H2 peer closes its stream capacity for 300 ms, longer than the 100 ms
  response timeout, then restores it. Both scheduled requests must complete;
  admission queueing must not be mistaken for an unanswered response.

## Unrestricted performance

The reproducible guard is `check-rate-overhead.py`. It starts its own nginx
instance, runs one client worker on CPU2 and one server worker on CPU0 (different
physical cores), and checks every request/sample/error ledger. H1, H1/TLS, H2,
H2/TLS and H3 are separate workloads; the client has 32 connections and H2/H3
use 16 streams per connection. All runs retain normal latency collection and
JSON reporting. No run passes `--rate`.

The baseline is `cc8b79c4e50fa6b07d462b3724fe941168904375`. Builds use rustc
1.100.0, the default mimalloc feature, fat LTO and one codegen unit. Measurements
run on Linux 6.18.58.1-microsoft-standard-WSL2 over loopback. Six alternating
pairs per workload each complete 200,000 requests, after separate 10,000-request
warmups. Client CPU time includes userspace/system CPU and final reporting;
it excludes nginx's CPU. Alternating the pair order guards simple order bias.

| Workload | Baseline RPS | Candidate RPS | RPS change | CPU/request change |
| --- | ---: | ---: | ---: | ---: |
| h1 | 110,348 | 112,677 | +2.11% | -0.41% |
| h1-tls | 63,573 | 62,913 | -1.04% | +0.65% |
| h2 | 78,356 | 79,763 | +1.80% | -0.04% |
| h2-tls | 108,104 | 109,651 | +1.43% | -2.37% |
| h3 | 273,798 | 267,153 | -2.43% | +0.34% |

Medians above are from the final isolated-worker build. All 12,000,000 measured
requests (plus 100,000 warmup requests) completed with matching latency-sample
counts, zero errors and zero unresolved budgets. CPU/request changes range from
-2.37% to +0.65%; throughput changes range from -2.43% to +2.11%. Individual
throughput ranges overlap for every workload. These data do not establish a
small speedup or exact equivalence, and the H3 median is slightly lower in this
set. No rate-policy hook is reachable in the inspected direct-call graphs of
the three optimized Unlimited worker functions. LLVM may merge identical TLS
parser callbacks across specializations; those callbacks contain no rate state.

Results and binary hashes are retained in `rate-overhead.json`. These local
measurements bound observed changes; they do not prove identical performance
on every host or eliminate compiler code-layout effects from specialization.

```sh
python3 benchmarks/check-rate-overhead.py \
  --baseline /path/to/baseline/shb --candidate target/release/shb \
  --nginx /path/to/nginx --cert /path/to/cert.pem --key /path/to/key.pem \
  --output /tmp/shb-rate-overhead --reverse-order
```
