# HTTP/1 whitespace and token parsing experiments

Baseline: `703bc55` (PR #116). Experiments were cumulative in the requested order: chunk-size parsing, Content-Length parsing, then Connection/Transfer-Encoding tokens. The final candidate keeps chunk-size parsing and direct Connection recognition; the numeric and Transfer-Encoding experiments were reverted.

## Implementations

- Chunk size: skip leading OWS, accumulate hex digits, and stop at `;` or validate trailing OWS in the same pass. This removes the preliminary semicolon search and trailing trim. Existing overflow checks and acceptance of ignored extensions are preserved.
- Rejected Content-Length experiment: skip leading OWS, accumulate digits, and validate trailing OWS on the first non-digit. This added instructions in both ordinary and padded numeric fields without a clear throughput gain.
- Connection: recognize `close`/`keep-alive` directly and require OWS plus a comma or end of input afterward. Unknown tokens use `memchr` to find the next comma. Thus `closex` and `keep-alive x` remain unknown tokens.
- Rejected Transfer-Encoding experiment: track trimmed token boundaries during the quote/escape-aware comma scan. Complex values needed more instructions, with no clear throughput benefit. The original trim and `chunked` fast path remain.
- `trim_cr` remains a single end-byte check. Trimming a slice never allocated or copied bytes; these experiments target repeated scanning and control flow.

## Validation

The frozen reference parser checks identical return values/error messages, status, connection reuse, EOF, and reset behavior. Added cases cover OWS, internal whitespace, overflow, ignored chunk extensions, token suffixes, empty list members, quoted commas and escapes. Each fixed case is split at every receive boundary; additional seeded generated fields check malformed inputs. Existing exhaustive three-part receive splits also pass.

`cargo test` and `cargo test --release` each passed 728 application tests and 110 E2E tests, with two existing ignored tests. `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`, and `git diff --check` passed.

## Measurement

All speed/counter measurements use hfast `6f7d454f695b0a3d6996663d87fd67bdbd604532`, native TCP, one server thread on CPU 2, shb on CPU 8, loopback. The original hfast checkout was not edited. A detached fixture checkout changes only `h1::respond`: it loads the complete response bytes from `HFAST_RESPONSE_FILE` into a `LazyLock<Vec<u8>>` once, then appends those same bytes for every request. Every client variant uses the same server binary and fixture. This is needed because stock hfast always returns a Content-Length response and cannot exercise chunk-size or token-list parsing.

Client: `taskset -c 8 BINARY -j -t 1 -c 64 -n 400000 http://127.0.0.1:38443/`.
Server: `taskset -c 2 hfast --tcp 38443 --quic 0 --threads 1`.
Counters: `perf stat -e cycles:u,instructions:u`, divided by 400,000 successful requests. These include client startup/shutdown and user-space work outside the parser; they are not parser-only microbenchmarks. No builds or tests ran concurrently with measurements.

All responses contain `HTTP/1.1 200 OK`, `Content-Type: text/plain`, and the 13-byte body `Hello, World!`:

| Case | Relevant response fields/body framing |
|---|---|
| length | `Content-Length: 13` |
| length-ows | `Content-Length: \t 13 \t` |
| chunk | `Transfer-Encoding: chunked`; one 13-byte chunk and terminating zero chunk |
| chunks | `Transfer-Encoding: chunked`; thirteen one-byte chunks, each with `;ext=abc`, and terminating zero chunk |
| connection | `Content-Length: 13`; `Connection: keep-alive, Upgrade, TE` |
| codings | `Transfer-Encoding: gzip; p="a,b", \t chunked \t`; `Connection: \tkeep-alive \t`; one 13-byte chunk and terminating zero chunk |

The coding-list fixture exercises framing and header parsing; its opaque body is not gzip-decoded by shb. Every run checks exactly 400,000 successes, zero request/connection errors, and received bytes equal to the full fixture length times the request count.

## Initial experiments

Five runs of each cumulative variant for each response (120 runs). The four variants were rotated/reversed within a repetition; this did not fully balance every pair's order. The separate confirmation below uses explicitly alternating baseline/candidate order. Raw variant sources, immutable binaries, commands, reports, perf counters and fixture bytes are retained locally in `measurements/h1-fused/`.

Median client instructions/request:

| Case | Baseline | + Chunk | + Content-Length | + Tokens |
|---|---:|---:|---:|---:|
| length | 1,268.5 | 1,276.1 | 1,295.5 | 1,282.6 |
| length-ows | 1,305.5 | 1,309.0 | 1,342.3 | 1,316.8 |
| chunk | 1,608.9 | 1,540.7 | 1,553.5 | 1,525.6 |
| chunks | 3,800.4 | 3,472.4 | 3,478.8 | 3,455.0 |
| connection | 1,677.3 | 1,687.7 | 1,711.0 | 1,638.6 |
| codings | 2,485.1 | 2,410.5 | 2,427.6 | 2,479.5 |

## Confirmation of the final candidate

Five alternating baseline/candidate pairs per case (60 runs). Percentages are medians of paired ratios.

| Case | Baseline req/s | Candidate req/s | RPS change | Instructions/request change | User cycles/request change |
|---|---:|---:|---:|---:|---:|
| length | 180,571 | 178,665 | -1.13% | +0.58% | +4.24% |
| length-ows | 177,087 | 179,586 | +0.97% | +0.17% | +0.90% |
| chunk | 179,260 | 181,486 | +1.24% | -4.67% | -9.08% |
| chunks | 176,077 | 176,638 | +0.32% | -9.03% | -7.40% |
| connection | 178,508 | 179,465 | -0.18% | -2.22% | +0.84% |
| codings | 178,068 | 179,041 | +0.69% | -6.11% | -6.62% |

All 180 experiment/confirmation runs completed with the expected request count and exact received byte count, and without request or connection errors. Throughput changes are small and mixed, including the unchanged Content-Length controls; this does not establish a general RPS improvement. The final candidate reduces measured client user-space work for chunked responses and complex headers. Connection alone reduces instructions but does not show a CPU-cycle reduction for the tested three-token list.

- baseline SHA-256: `1fbee430759601b0853c14f60fc248dfa96f01430a32a494c25b4e5b2c170947`
- accepted SHA-256: `36295dc85bd04be89ca00821467d7303acebdf7427d25d2632a664dd9082b411`
- hfast SHA-256: `1a999fe2a9f2f7b7596d83736be1eeda37aa747cd368b048393cdf1031040172`
