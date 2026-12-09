use super::*;

#[path = "reference.rs"]
mod reference;

/// Compare every receive boundary, including the first error and metadata
/// visibility before completion. The oracle retains and reparses whole heads.
fn compare(data: &[u8], ends: &[usize], head: bool) {
    let mut actual = Parser::new();
    let mut expected = reference::Parser::new();
    actual.set_head_request(head);
    expected.set_head_request(head);
    let mut pos = 0;
    for &end in ends.iter().chain(std::iter::once(&data.len())) {
        let a = actual.feed(&data[pos..end]).map_err(|e| e.to_string());
        let b = expected.feed(&data[pos..end]).map_err(|e| e.to_string());
        assert_eq!(a, b, "receive {pos}..{end}, HEAD={head}");
        assert_eq!(actual.status(), expected.status(), "status at {end}");
        assert_eq!(actual.keep_alive(), expected.keep_alive(), "reuse at {end}");
        if a.is_err() {
            break;
        }
        pos = end;
    }
    assert_eq!(actual.mark_eof(), expected.mark_eof());
    assert_eq!(actual.keep_alive(), expected.keep_alive());
    assert_eq!(actual.mark_eof(), expected.mark_eof());
    actual.reset();
    expected.reset();
    // reset preserves the request method but forgets all framing metadata.
    let next = b"HTTP/1.1 201 Created\r\nContent-Length: 9\r\n\r\n";
    assert_eq!(actual.feed(next).unwrap(), expected.feed(next).unwrap());
    assert_eq!(actual.status(), 201);
    assert_eq!(actual.keep_alive(), expected.keep_alive());
    assert_eq!(
        actual.feed(b"123456789").unwrap(),
        expected.feed(b"123456789").unwrap()
    );
}

#[test]
fn reference_matches_all_three_part_splits() {
    let cases: &[&[u8]] = &[
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc",
        b"HTTP/1.0 200\nConnection: keep-alive, TE\nContent-Length: 0\n\n",
        b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
        b"HTTP/1.1 304\r\nContent-Length: 123\r\n\r\n",
        b"HTTP/1.1 103 Hints\nLink: x\n\nHTTP/1.1 100 Continue\n\nHTTP/1.1 200\nContent-Length: 0\n\n",
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n",
        b"HTTP/1.1 200\nTransfer-Encoding: chunked\n\n1\r\na\r\n0;ext=x\r\nX: y\r\n\r\n",
        b"HTTP/1.0 200\nConnection: keep-alive\nTransfer-Encoding: chunked\n\n0\r\n\r\n",
        b"HTTP/1.1 200\nTransfer-Encoding: chunked, gzip\nContent-Length: 1\n\nbody",
        b"HTTP/1.1 200\nTransfer-Encoding: gzip; x=\"a,chunked\"\n\nbody",
        b"HTTP/1.1 200\nTransfer-Encoding: chunked\nTransfer-Encoding: ,\n\n0\r\n\r\n",
        b"HTTP/1.1 200\nX-Unknown: \xff\xfe\nno-colon\n\nbody",
        b"HTTP/1.1 000\nContent-Length: 0\n\nHTTP/1.1 999\nContent-Length: 0\n\n",
        b"HTTP/1.1 200\nContent-Length: 4\n\nab",
        b"HTTP/1.1 200\r\nConnection: close\r\nContent-Length: 0\r\nX: unfinished",
        b"HTTP/1.1 200\nContent-Length: 1\nContent-Length: 2\n",
        b"HTTP/1.1 200\nContent-Length: 18446744073709551616\n",
        b"HTTP/1.1 200\nContent-Length: -1\n",
        b"HTTP/1.1 200\nContent-Length: \n",
        b"HTTP/1.1 200\nTransfer-Encoding: gzip; x=\"open\n",
        b"HTTP/1.1 200\nTransfer-Encoding: chunked\n\n1\r\na\rX0\r\n\r\n",
        b"HTTP/1.1 200\nTransfer-Encoding: chunked\n\nffffffffffffffff\r\n",
        b"HTTP/1.9 200\r\n",
        b"HTTP/1.1 2000\r\n",
        b"HTTP/1.1 2x0\r\n",
        b"not http at all\n",
    ];
    for &head in &[false, true] {
        for &data in cases {
            for a in 0..=data.len() {
                for b in a..=data.len() {
                    compare(data, &[a, b], head);
                }
            }
            compare(data, &(0..=data.len()).collect::<Vec<_>>(), head);
        }
    }
}

fn random(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

#[test]
fn reference_matches_seeded_large_headers_and_pipelines() {
    for mut seed in 1..=24 {
        let mut wire = Vec::new();
        for i in 0..24 {
            if i % 3 == 0 {
                wire.extend_from_slice(b"HTTP/1.1 103 Hints\r\nX: y\r\n\r\n");
            }
            wire.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
            for _ in 0..(random(&mut seed) % 64) {
                wire.extend_from_slice(b"X-Field: opaque-value\r\n");
            }
            wire.extend_from_slice(b"X-Long: ");
            wire.extend(std::iter::repeat_n(
                b'x',
                (random(&mut seed) % 65536) as usize,
            ));
            wire.extend_from_slice(b"\r\nConnection: keep-alive\r\n");
            if i % 2 == 0 {
                wire.extend_from_slice(b"Content-Length: 13\r\n\r\nhello, world!");
            } else {
                wire.extend_from_slice(b"Transfer-Encoding: gzip; a=\"b,c\", chunked\r\n\r\n3\r\nabc\r\n0\r\nT: x\r\n\r\n");
            }
        }
        let mut ends = Vec::new();
        let mut pos = 0;
        while pos < wire.len() {
            pos = (pos + 1 + (random(&mut seed) % 16384) as usize).min(wire.len());
            ends.push(pos);
        }
        compare(&wire, &ends, false);
    }
}

#[test]
fn completed_fields_are_not_retained_and_large_suffix_is_parsed_in_place() {
    let mut p = Parser::new();
    p.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n")
        .unwrap();
    for _ in 0..1024 {
        assert_eq!(p.feed(b"X-Ignored: value\r\n").unwrap(), 0);
        assert!(p.pending.is_empty());
        assert_eq!(p.pending.capacity(), 0);
    }
    p.feed(b"X-Last: split").unwrap();
    let capacity = p.pending.capacity();
    let mut tail = b"\r\n\r\n".to_vec();
    tail.extend(std::iter::repeat_n(b'b', 1048576));
    assert_eq!(p.feed(&tail).unwrap(), 1);
    assert!(p.pending.is_empty());
    assert!(p.pending.capacity() <= capacity * 2);
    assert_eq!(p.status(), 200);
}

#[test]
fn fragmented_long_lines_status_chunks_and_trailers() {
    let mut wire = b"HTTP/1.1 200 ".to_vec();
    wire.extend(std::iter::repeat_n(b'x', 65536));
    wire.extend_from_slice(b"\r\nX-Long: ");
    wire.extend(std::iter::repeat_n(b'x', 1048576));
    wire.extend_from_slice(b"\r\nTransfer-Encoding: chunked\r\n\r\n1;ignored=");
    wire.extend(std::iter::repeat_n(b'x', 65536));
    wire.extend_from_slice(b"\r\na\r\n0\r\nTrailer: ");
    wire.extend(std::iter::repeat_n(b'x', 65536));
    wire.extend_from_slice(b"\r\n\r\n");
    for width in [53, 16384] {
        compare(
            &wire,
            &(0..wire.len()).step_by(width).collect::<Vec<_>>(),
            false,
        );
    }
}

#[test]
fn reset_discards_each_possible_partial_header_state() {
    let data = b"HTTP/1.0 200 OK\r\nConnection: close\r\nContent-Length: 999\r\nX: partial\r\n\r\n";
    for split in 0..=data.len() {
        let mut p = Parser::new();
        p.set_head_request(true);
        p.feed(&data[..split]).unwrap();
        p.reset();
        assert!(p.pending.is_empty());
        assert_eq!(p.status(), 0);
        assert!(p.keep_alive());
        assert!(!p.mark_eof());
        assert_eq!(p.feed(b"HTTP/1.1 200\nContent-Length: 99\n\n").unwrap(), 1);
        assert!(p.keep_alive());
    }
}

#[test]
fn errors_still_arrive_at_the_end_of_the_invalid_line() {
    for invalid in [
        "Content-Length: 2",
        "Content-Length: -1",
        "Transfer-Encoding: gzip; x=\"unclosed",
    ] {
        let mut p = Parser::new();
        p.feed(b"HTTP/1.1 200\r\nContent-Length: 1\r\n").unwrap();
        for byte in invalid.bytes().chain(*b"\r") {
            assert_eq!(p.feed(&[byte]).unwrap(), 0);
        }
        assert!(p.feed(b"\n").is_err());
    }
}

#[test]
fn fused_fields_match_reference_at_receive_boundaries() {
    let values: &[&[u8]] = &[
        b"",
        b" ",
        b"\t",
        b"0",
        b" 0 \t",
        b"13",
        b" 13\t",
        b"1 3",
        b"1\t3",
        b"+1",
        b"-1",
        b"0x10",
        b"fF",
        b"00",
        b";x",
        b" \t;ignored",
        b"d;x=\";\"",
        b" d \t;anything",
        b"d ;ignored\r",
        b"d \tx;bad",
        b"18446744073709551615",
        b"18446744073709551616",
        b"ffffffffffffffff",
        b"10000000000000000",
        b"999999999999999999999x",
        b"\r",
        b"1\r ",
        b"1\xff",
        b"1\x0b",
        b"1\x0c",
    ];
    for value in values {
        for chunked in [false, true] {
            let mut wire = if chunked {
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec()
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length:".to_vec()
            };
            wire.extend_from_slice(value);
            wire.extend_from_slice(b"\r\n\r\n");
            for split in 0..=wire.len() {
                compare(&wire, &[split], false);
            }
        }
    }
    let alphabet = b"01aF ;,\t\r\xff";
    let mut seed = 42;
    for _ in 0..4096 {
        let mut value = Vec::new();
        for _ in 0..random(&mut seed) % 24 {
            value.push(alphabet[random(&mut seed) as usize % alphabet.len()]);
        }
        for prefix in [
            &b"HTTP/1.1 200 OK\r\nContent-Length:"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
        ] {
            let mut wire = prefix.to_vec();
            wire.extend_from_slice(&value);
            wire.extend_from_slice(b"\r\n\r\n");
            compare(&wire, &[wire.len() / 2], false);
        }
    }
}

#[test]
fn fused_token_lists_match_reference() {
    let values: &[&[u8]] = &[
        b"",
        b" \t",
        b",,,",
        b"keep-alive",
        b" KEEP-ALIVE ",
        b"close",
        b"close, keep-alive",
        b"closex,keep-alivex",
        b"close x, keep-alive x",
        b"keep-alive,close,keep-alive",
        b"chunked",
        b" CHUNKED \t",
        b"chunked,",
        b"chunked,, \t",
        b"chunked,gzip",
        b"gzip,chunked",
        b"gzip; p=\"a,chunked\"",
        b"gzip;p=\"a\\\",b\",chunked",
        b"gzip;p=\"open",
        b"chunked; p=x",
        b"chun ked",
        b"chunked\r",
        b"\xff,chunked",
        b"chunked,\xff",
        b"\"\",chunked",
    ];
    for value in values {
        for header in [b"Connection:".as_slice(), b"Transfer-Encoding:".as_slice()] {
            let mut wire = b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n".to_vec();
            wire.extend_from_slice(header);
            wire.extend_from_slice(value);
            wire.extend_from_slice(b"\r\n\r\n0\r\n\r\n");
            for split in 0..=wire.len() {
                compare(&wire, &[split], false);
            }
        }
    }
    let alphabet = b"chunkedCLOSEkeep-alive, ;=\"\\ \t\xff";
    let mut seed = 123;
    for _ in 0..4096 {
        let mut value = Vec::new();
        for _ in 0..random(&mut seed) % 48 {
            value.push(alphabet[random(&mut seed) as usize % alphabet.len()]);
        }
        for name in ["Connection", "Transfer-Encoding"] {
            let mut wire = format!("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n{name}:").into_bytes();
            wire.extend_from_slice(&value);
            wire.extend_from_slice(b",chunked\r\n\r\n0\r\n\r\n");
            compare(&wire, &[wire.len() / 2], false);
        }
    }
}
