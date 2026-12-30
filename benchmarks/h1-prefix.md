# Fixed-size case-folded framing prefixes

Baseline `538f1fef7676add4c99398e28518d82d84423e6d`. HTTP/1 only: the
known framing names and tokens have fixed ASCII lengths. Validate the whole
prefix, compare native-endian words after applying the existing bit fold,
and combine the differences before testing zero. An overlapping final word
never reads outside the validated slice. The short tokens use two overlapping
32-bit loads. This is safe Rust, independent of host byte order, preserving
exactly the previous byte-wise predicate (including its behavior on arbitrary
non-letter bytes). Neither header matching policy nor framing changes.

## Parser replay

Rust 1.101.0, release fat LTO, codegen-units=1, mimalloc, x86-64 Linux cloud
VM (Xeon Platinum 8573C), one CPU (6). Each process runs three warmups and
five CPU/wall-time observations through the actual production parser, black
boxes received slices and asserts the exact response count, status 200,
connection reuse and no EOF-delimited body. Eight alternating process pairs
per case; the confirmation reverses starting order. Timings are medians of
paired process-median ratios, not pooled duration ratios.

| Wire fixture / receive size | Final CPU change | Confirmation | Faster pairs (final) |
|---|---:|---:|---:|
| Ordinary Content-Length / complete | -6.53% | -3.69% | 7/8 |
| Nginx-shaped / complete | -7.05% | -7.76% | 8/8 |
| Chunked / complete | -6.13% | — | 7/8 |
| Mixed-case tokens / complete | -10.51% | — | 7/8 |
| Ignored lookalike fields / complete | -4.35% | — | 8/8 |
| One unrelated X-Field / complete | -6.71% | -3.82% | 6/8 |
| Nginx-shaped / 16-byte chunks | +7.01% | -1.03% | 1/8 |
| Mixed-case tokens / 16-byte chunks | -1.79% | -6.68% | 7/8 |

The fragmented nginx case's initial slowdown did not repeat. The identical
baseline A/A control was -1.67% in that case and +0.33% for the X-Field
fixture, with individual pairs varying significantly. No universal claim is
made about fragmented reads. All timing observations, including extreme host
variation, are retained. The complete nginx-shaped response repeatedly gains
around 7–8% parser CPU (not total client CPU).

Two other implementations were evaluated and not retained: early exit after
one mismatched word (first standalone measurement improved ordinary/X-Field
by 10%/8%; adding the independent serving mode to the same harness altered
code layout and X-Field instead regressed 10%, with a Node traffic regression),
and scalar const-generic XOR/OR reduction (ordinary +12.66%, X-Field +9.42%,
fragmented nginx +10.40%). The final word reduction avoids the branch chain.
The final candidate's separate confirmation and traffic checks below are
necessary because layout and host noise affect the small timings.

## Real traffic

Immutable polling clients, one worker pinned to CPU 6. Six alternating pairs
per case, 4096 warmup requests and 262,144 measured successful requests (65,536
for the one-connection row). The Rust raw peer on CPUs 0–3 and independent
Node TCP peer on CPU 0 serve exactly the same fixed bytes. The long series uses
524,288 measured requests and reversed starting order. CPU is whole-client
user+system CPU, including startup and reporting; RPS uses shb's reported
interval. Every run checks the exact request budget, statuses, sample counts,
received bytes, zero errors, and independent peer requests including warmup.

| Case | Rust RPS / CPU | Node RPS / CPU |
|---|---:|---:|
| Ordinary, 64 connections | +12.39% / -8.72% | -1.69% / +0.29% |
| Nginx-shaped, 64 | -0.31% / -0.08% | +6.61% / -3.94% |
| Chunked, 64 | -1.18% / +0.46% | — |
| Mixed tokens, 64 | -1.27% / +0.41% | — |
| Ignored fields, 64 | -1.56% / +2.15% | -0.77% / +3.43% |
| X-Field, 64 | +3.73% / -3.41% | +2.68% / -1.25% |
| Nginx-shaped, 1 | -1.12% / -1.54% | — |
| Ignored fields, long | +1.49% / -3.42% | +1.51% / -1.53% |
| Ordinary, long | -0.45% / +0.19% | -0.31% / -0.07% |
| Identical baseline A/A, ignored long | — | -1.12% / +0.63% |
| Identical baseline A/A, ordinary long | — | -1.30% / -1.91% |

The ordinary Rust throughput gain and the short ignored-field CPU regression
both fail to reproduce in longer repeated trials. There is no established
general RPS gain or meaningful reproducible client regression; acceptance is
based on the isolated full-response parser improvement and traffic controls.
Independent native H2/H3 controls (six alternating pairs each) also retain
exact request/response counts, samples, zero errors and normal QUIC closing:
H2 1×128 RPS +1.25%, CPU -3.56%; H3 1×64 -0.08%/-1.14%; H3 8×8 -2.02%/-6.99%.
These are unchanged-protocol controls, not gains attributable to this patch.
No io_uring performance claim.

`h1-prefix-results.json` retains the raw per-process five CPU/wall observations
(ns) for the final candidate, confirmation and micro A/A, plus per-process
medians for rejected variants; per-traffic-run tuples are [RPS, CPU seconds,
received bytes, independent peer count/ledger]. `cand` in A/A is the same
immutable baseline. Checks cover all measured and warmup runs. No timing
observations discarded.

## Reproduce

Build both immutable clients with `cargo build --locked --release
--no-default-features --features mimalloc`. For the parser harness temporarily
copy `benchmarks/h1-prefix.rs` to `examples/h1-prefix.rs` in each checkout and
build `cargo build --locked --release --no-default-features --features mimalloc
--example h1-prefix`. The measured harness used direct rustc with each source
parser module and release dependency artifacts, `-O -C lto=fat
-C codegen-units=1`; the module path and crate name depend on build method.
Alternate the binaries pinned to one CPU. Example: `h1-prefix nginx 65536
1500000` and `h1-prefix nginx 16 400000`. Complete ordinary uses 2,000,000
requests, other complete fixtures 1,500,000, fragmented fixtures 400,000.

The same immutable baseline harness can serve raw fixtures:
`h1-prefix serve 127.0.0.1:0 nginx` or `node benchmarks/h1-prefix-peer.cjs
nginx`. Each starts an ephemeral loopback port and reports wire bytes; each
connection logs exact served count on close. Client invocation:
`shb -j -t 1 -c 64 -n 262144 --timeout 10s http://127.0.0.1:PORT/`.
Include warmup and check the peer sum equals total issued. Fixtures: ordinary,
nginx, chunked, tokens, ignored, other (the Node peer provides ordinary, nginx,
ignored, other). The synthetic gzip coding-list fixture exercises framing only;
its bytes are deliberately not gzip-decoded or compared as an application body.
For non-H1 controls use `h2-unchanged-settings-server.rs` (port 0, cohort 128,
4096 cohorts, zero repeated settings), and `h3-header-peer` (64 or 8 streams,
four peer threads, max-live ≥ twice connection count; static 24-byte fixture
hex `01070000d954023133000d78787878787878787878787878`). Pin client/peer
separately, verify peer ledgers and use the same immutable server for both.

## Validation

New direct oracle compares every byte substitution at each of the six fixed
name/token positions, all prefix lengths through two bytes past the name, and
16 input offsets against the old byte-by-byte predicate. Existing independent
frozen HTTP/1 parser comparisons exercise complete and fragmented messages,
framing conflicts, EOF, reset, and token-list edge cases. Debug and release
polling each pass 792 unit plus 121 integration tests, with two existing
ignored unit tests, using four test threads. Default-feature all-target check,
strict Clippy, rustfmt and git diff check pass. The VM denies `io_uring_setup`;
repository CI must validate the default io_uring runtime itself.
