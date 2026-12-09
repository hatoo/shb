# Redundant request and response copies

Baseline: `21f5e0d` (the accepted QUIC changes in PR #115). This change covers all eleven groups in the copy audit, including the lower-frequency candidates.

## Changes

1. HTTP/2 TLS uses the existing combined plaintext/ciphertext flush. Established sessions hand H2 output directly to rustls; handshake and blocked-writer backlogs still own their bytes.
2. Flow-controlled H3 requests retain an offset into the immutable shared request, instead of allocating and shifting a suffix per stream. QUIC's retransmission storage remains owned.
3. QUIC transport parameter integers encode directly into the final buffer, eliminating nine temporary allocations per connection.
4. Retry handling borrows the received token during validation and the stored token during Initial encoding. The authenticated token still gets an owned copy for later packets.
5. H3 control and QPACK stream preludes use static bytes with independent write offsets.
6. Parquet outcome strings share ten cached byte arrays, and numeric columns reuse their scratch vectors. These changes affect export after measurement, not measured RPS.
7. Target construction takes ownership of the body and encodes HTTP/1 wire bytes only for HTTP/1. Request validation runs for all protocols. H3 workers share one lazily encoded request through `OnceLock`.
8. H2/H3 partial-frame readers append only enough data to finish the saved fragment, then parse subsequent frames directly from the input. H2 frame limits, H3 HEADERS limits, and fragmented header decoding remain enforced.
9. HPACK table-size updates use a six-byte stack buffer. The prefix and pre-encoded block are copied directly into HEADERS/CONTINUATION output, including when they cross a frame boundary.
10. Non-control H3 unidirectional streams retain only the bytes needed to identify their type; later payload is discarded without staging.
11. An oversized last GSO packet shares the batch allocation and is sent as a second range after the prefix CQE. Close/retirement retains the allocation until the submitted range completes. Multiplexed header values are borrowed and already-lowercase names use `Cow::Borrowed`.

## Correctness

The existing suites exercise Retry authentication, fragmented HPACK/QPACK, TLS backlog limits, request-body integrity across workers, H3 stream-credit recovery, FIN/STOP_SENDING/reset, timeouts, and trace export. Added regression tests check that large following payloads do not grow partial-header buffers, target-body ownership and multiplexed validation, discarded uni-stream payloads, and real UDP sends/retirement for both ranges of one GSO allocation.

`cargo test --all-targets` additionally enables tests inside benchmark example source inclusions. The existing `quic-timer-peer` example lacks `crate::http3`, which the included QUIC test module imports. This is separate from the application/E2E test suite; it is not changed here.

Validation: `cargo test` and `cargo test --release` each passed 726 application tests and 110 E2E tests (two existing ignored tests). `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`, and `git diff --check` passed.

## Performance methodology

Release binaries; loopback; fixed hfast `6f7d454f695b0a3d6996663d87fd67bdbd604532`, native QUIC, one server worker on CPU 2 and one shb worker on CPU 8. Five alternating baseline/candidate pairs, two seconds per run, no trace. Hfast TCP handles H1 and cleartext H2. HTTP/2 TLS uses nginx with a 13-byte fixed response because this hfast build does not serve TCP TLS. No builds or tests run concurrently with these timings.

Commands use `shb -j -t 1 -z 2s`, with `-c 64` for H1, `--http2 -c 1 -p 128` for H2, `--http3 -c 1 -p 128` and `--http3 -c 16 -p 128` for H3 GET, and `--http3 -c 1 -p 16 -d @body64k` for H3 uploads. Server arguments: `hfast --tcp PORT --quic 0 --threads 1` or `hfast --tcp 0 --quic PORT --threads 1 --max-streams 8192`.

Raw commands, per-run JSON and logs are retained locally under `measurements/copy-cleanup/`.

## Results

| Case | Baseline median req/s | Candidate median req/s | Median paired change | Paired range |
|---|---:|---:|---:|---:|
| h1 | 148,430 | 156,174 | +9.04% | -1.60% to +10.98% |
| h2 | 214,009 | 215,556 | +0.30% | -0.18% to +0.96% |
| h3 | 1,435,048 | 1,472,081 | +2.70% | -0.40% to +7.07% |
| h3-many | 2,566,323 | 2,695,072 | +5.02% | +4.09% to +6.57% |
| h3-body | 3,318 | 3,322 | +0.13% | -4.08% to +2.76% |
| h2-tls | 95,956 | 95,954 | -0.00% | -0.55% to +0.20% |

All 60 runs completed without request or connection errors. Small H3 GETs improved in this series, most consistently at 16 connections. H2 cleartext/TLS and H3 64 KiB uploads are essentially neutral in this setup. H1 was included as a control and also varied upward despite having no steady-state copy change; these timings therefore do not isolate the contribution of each optimization or establish a general speedup. Initialization, blocked-stream memory, and Parquet-export savings are structural changes, not separately timed claims.

Binary SHA-256: baseline `7f6c4675fbba286aabb7b393c71f91998add5c45895d0e6b55283d437f5f618d`; candidate `1fbee430759601b0853c14f60fc248dfa96f01430a32a494c25b4e5b2c170947`.
