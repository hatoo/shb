# Fixed-count native GOAWAY qualification

`examples/h3-goaway-timing-peer.rs` adapts the independent Quinn peer from
[hatoo/xdp-http at 5d93918](https://github.com/hatoo/xdp-http/blob/5d939184263c1c347e672f127f172617e6b9602f/examples/h3-goaway-peer.rs)
(MIT). It accepts literal GET requests with authority `localhost`, emits complete
13-byte responses, and retains the bounded connection tasks and strict JSONL
ledger. It does not import shb's QPACK or QUIC implementation.

The `--half-connections N` option rejects half of the request window on the
first N connections, then answers entire windows. For one client worker and one
connection slot, K rejecting windows followed by one complete retry window
consume exactly `K * parallel / 2 + parallel` requests. This permits a fixed
request count and full response drain without an artificial response delay or
a fractional final window. Empty-suffix mode accepts the whole window on every
connection. The performance comparison must use identical counts and flags for
both client revisions.

Build and run a short qualification:

```sh
cargo build --release --locked --bin shb --example h3-goaway-timing-peer
python3 -m unittest discover -s benchmarks -p test_shb_goaway_timing.py
python3 benchmarks/shb_goaway_timing.py \
  --shb "$PWD/target/release/shb" \
  --peer "$PWD/target/release/examples/h3-goaway-timing-peer" \
  --output /tmp/shb-goaway-trial --streams 512 --rounds 1
```

Use absolute binary paths and a new output directory. The harness records binary
hashes, commands, complete reports, peer events, and process CPU times. It
requires zero request/connect errors and unresolved budgets, exact successes,
status and latency-sample counts, and a complete peer ledger. Every rejected
attempt must return to the request budget. Queued response bytes alone do not
count as delivery: complete client samples must independently agree. The
encrypted aioquic oracle from the upstream peer validates response bytes, FIN,
headers, GOAWAY boundaries and the absence of responses above the cutoff.
`benchmarks/check-h3-goaway.py` separately covers sparse, repeated and lowered
boundaries, partial responses, resets and flow-controlled uploads.

For two-worker correctness, use `--workers 2 --client-cpus 16,18 --rounds 1`.
The first two connections must each reject one half window. The exact ledger
rejects scheduling that does not produce the expected four complete windows;
this case is a correctness check, not a scaling measurement. Timing uses one
worker with longer fixed counts, warmups, alternating immutable baseline and
candidate binaries, disjoint physical client/server cores and no competing
compilation or benchmarks. Record peer/client CPU saturation; a peer-limited
trial cannot qualify a client throughput optimization. Per-process CPU excludes
some kernel and softirq work.

The fixture contains a reduced real io_uring pilot ledger. Mutation tests reject
lost samples, unresolved work, incorrect retry budgets, incomplete/duplicate
batches, short responses, missing/idle closes and peer-limit refusals. They are
evidence mutations, not injected client faults. No throughput gain is implied
by passing this qualification.
