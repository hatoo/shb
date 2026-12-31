//! HTTP/1.1 response scanner
//!
//! Read the status line and use `Content-Length` and `Transfer-Encoding`
//! to determine response framing. The HTTP version and `Connection` header
//! determine whether the socket can be reused. Skip unrelated headers
//! without validating field names or decoding UTF-8.

use anyhow::{Context, Result, bail};
use memchr::memchr;

/// How the body of the response being read is delimited
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Body {
    /// `Content-Length` bytes remain
    Exact(u64),
    /// Reading the hex size line of the next chunk
    ChunkSize,
    /// Bytes remaining in the current chunk, its trailing CRLF included
    ///
    /// Counting the CRLF here rather than adding it on each pass is what lets
    /// a read that stops *inside* that CRLF leave a correct remainder
    Chunk(u64),
    /// Reading trailers after the zero-sized chunk
    Trailers,
    /// Neither framing header was present: the body ends with the connection
    Eof,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    /// Between messages, or partway through a status line / header block
    Head,
    Body(Body),
}

pub struct Parser {
    /// Bytes of one incomplete line carried over from earlier receives.
    /// Empty in the common case, which lets [`Parser::feed`] parse straight
    /// out of the receive buffer with no copy at all.
    pending: Vec<u8>,
    state: State,
    /// Framing metadata is needed only while a header block is incomplete.
    partial_head: Option<Head>,
    /// Status code of the response being read, which is the last completed
    /// one for as long as the caller only asks after one completes
    status: u16,
    /// Whether the connection can be reused after that response
    keep_alive: bool,
    /// Whether the request was a HEAD, whose response never has a body
    /// however it is framed (RFC 9112 Section 6.3)
    head_request: bool,
}

impl Default for Parser {
    fn default() -> Self {
        Parser::new()
    }
}

impl Parser {
    pub fn new() -> Self {
        Parser {
            pending: Vec::new(),
            state: State::Head,
            partial_head: None,
            status: 0,
            keep_alive: true,
            head_request: false,
        }
    }

    /// Forget any partially received message (called when reconnecting)
    pub fn reset(&mut self) {
        self.pending.clear();
        self.partial_head = None;
        self.state = State::Head;
        self.status = 0;
        self.keep_alive = true;
    }

    /// Tell the parser whether responses answer HEAD requests
    pub fn set_head_request(&mut self, head: bool) {
        self.head_request = head;
    }

    /// Status code of the most recently completed response
    ///
    /// Only meaningful once one has: it is filled in from the status line, so
    /// between a response's head arriving and its body finishing it is that
    /// response's rather than the one before it. [`Parser::feed`] returning
    /// non-zero, or [`Parser::mark_eof`] returning true, is what says one has
    /// completed - which is the only place either caller reads this.
    pub fn status(&self) -> u16 {
        self.status
    }

    /// Status of a response whose headers arrived but whose body is pending.
    /// Unlike `status`, this never returns the preceding keep-alive response.
    pub fn pending_status(&self) -> u16 {
        if matches!(self.state, State::Body(_)) {
            self.status
        } else {
            0
        }
    }

    /// Whether the connection may carry another request after the most
    /// recently completed response. Read under the same rule as
    /// [`Parser::status`].
    pub fn keep_alive(&self) -> bool {
        self.keep_alive
    }

    /// Consume received bytes and return how many responses completed
    ///
    /// Whatever is left over is retained for the next call.
    pub fn feed(&mut self, data: &[u8]) -> Result<usize> {
        if self.pending.is_empty() {
            // Fast path: parse in place out of the caller's buffer and copy
            // only a trailing partial line, if there is one
            let (used, done) = self.run(data)?;
            if used < data.len() {
                self.pending.extend_from_slice(&data[used..]);
            }
            return Ok(done);
        }
        // `run` consumes every complete line, so pending contains just one
        // unfinished status, header, chunk-size or trailer line. Search only
        // the newly received bytes: a long line must not be rescanned on every
        // receive. Append only through its newline, then parse the rest of
        // this receive in place (including any response body).
        let Some(nl) = memchr(b'\n', data) else {
            self.pending.extend_from_slice(data);
            return Ok(0);
        };
        let mut line = std::mem::take(&mut self.pending);
        line.extend_from_slice(&data[..=nl]);
        let (used, done) = self.run(&line)?;
        debug_assert_eq!(used, line.len());
        line.clear();
        self.pending = line;
        let (used, more) = self.run(&data[nl + 1..])?;
        self.pending.extend_from_slice(&data[nl + 1 + used..]);
        Ok(done + more)
    }

    /// Signal that the peer closed the connection
    ///
    /// Returns true if that completed a close-delimited response.
    pub fn mark_eof(&mut self) -> bool {
        if self.state == State::Body(Body::Eof) {
            self.state = State::Head;
            self.keep_alive = false;
            true
        } else {
            false
        }
    }

    /// Advance over `buf`, returning (bytes consumed, responses completed)
    fn run(&mut self, buf: &[u8]) -> Result<(usize, usize)> {
        let mut pos = 0;
        let mut done = 0;
        loop {
            match self.state {
                State::Head => {
                    let (used, complete) = scan_head(&buf[pos..], &mut self.partial_head)?;
                    pos += used;
                    let Some(ResponseHead {
                        status,
                        body,
                        keep_alive,
                    }) = complete
                    else {
                        return Ok((pos, done));
                    };
                    if crate::is_informational(status) {
                        if status == 101 {
                            // The connection stops being HTTP/1.1 here, and a
                            // load generator has nothing to switch to
                            bail!("unexpected 101 Switching Protocols");
                        }
                        self.state = State::Head;
                        // An interim response carries no body and does not
                        // finish the message: keep reading for the final one
                        // (RFC 9110 Section 15.2)
                        continue;
                    }
                    self.status = status;
                    let body = if self.head_request || no_body_status(status) {
                        Body::Exact(0)
                    } else {
                        body
                    };
                    // A close-delimited body ends with the connection itself.
                    // Decided on the body as it will actually be read: a 204
                    // or a HEAD response without Content-Length ends at the
                    // empty line, not at the close its headers would imply
                    // (RFC 9112 Section 6.3), and nginx sends its 204s that way
                    self.keep_alive = keep_alive && body != Body::Eof;
                    self.state = State::Body(body);
                }
                State::Body(Body::Exact(n)) => {
                    let avail = (buf.len() - pos) as u64;
                    if n > avail {
                        self.state = State::Body(Body::Exact(n - avail));
                        return Ok((buf.len(), done));
                    }
                    pos += n as usize;
                    self.state = State::Head;
                    done += 1;
                    // Completion needs no zero-length body state or empty
                    // header scan. Any following response is still parsed.
                    if pos == buf.len() {
                        return Ok((pos, done));
                    }
                }
                State::Body(Body::ChunkSize) => {
                    let Some(nl) = memchr(b'\n', &buf[pos..]) else {
                        return Ok((pos, done));
                    };
                    let size = parse_chunk_size(trim_cr(&buf[pos..pos + nl]))?;
                    pos += nl + 1;
                    self.state = State::Body(if size == 0 {
                        Body::Trailers
                    } else {
                        // The data plus its terminating CRLF
                        let want = size.checked_add(2).context("chunk size overflow")?;
                        Body::Chunk(want)
                    });
                }
                State::Body(Body::Chunk(n)) => {
                    let avail = (buf.len() - pos) as u64;
                    if n > avail {
                        // At most the CR of the trailing CRLF is present in
                        // a partial chunk; defer LF to the next receive.
                        let left = n - avail;
                        if left == 1 && avail != 0 && buf.last() != Some(&b'\r') {
                            bail!("invalid chunk terminator");
                        }
                        self.state = State::Body(Body::Chunk(left));
                        return Ok((buf.len(), done));
                    }
                    pos += n as usize;
                    // A receive can begin at the final LF, or contain both
                    // delimiter bytes. Do not inspect bytes from earlier reads.
                    if n >= 2 {
                        if &buf[pos - 2..pos] != b"\r\n" {
                            bail!("invalid chunk terminator");
                        }
                    } else if n == 1 && buf[pos - 1] != b'\n' {
                        bail!("invalid chunk terminator");
                    }
                    self.state = State::Body(Body::ChunkSize);
                }
                State::Body(Body::Trailers) => {
                    // Trailer lines, ended by an empty one
                    let Some(nl) = memchr(b'\n', &buf[pos..]) else {
                        return Ok((pos, done));
                    };
                    let line = trim_cr(&buf[pos..pos + nl]);
                    pos += nl + 1;
                    if line.is_empty() {
                        self.state = State::Head;
                        done += 1;
                    }
                }
                State::Body(Body::Eof) => {
                    // Everything received belongs to the body; it ends at EOF
                    return Ok((buf.len(), done));
                }
            }
        }
    }
}

/// Responses that never carry a body, whatever the framing headers say
///
/// 1xx is handled before this: an interim response does not finish the message
/// at all.
fn no_body_status(status: u16) -> bool {
    status == 204 || status == 304
}

/// Metadata from complete header lines. No header bytes are needed again once
/// their framing and connection tokens have been read.
/// Keep the framing/connection flags together so resuming a partial header
/// does not require loading and storing each boolean separately.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Head {
    content_length: Option<u64>,
    status: u16,
    flags: u8,
}

impl Head {
    const HTTP_1_0: u8 = 1;
    const TE_PRESENT: u8 = 2;
    const TE_CHUNKED: u8 = 4;
    const CLOSE: u8 = 8;
    const KEEP_ALIVE: u8 = 16;

    fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

struct ResponseHead {
    status: u16,
    body: Body,
    keep_alive: bool,
}

/// Most header lines are short. Avoid dispatching a general-purpose search
/// for their first 64 bytes, but keep memchr's wider scan for long lines.
#[inline]
fn head_newline(buf: &[u8]) -> Option<usize> {
    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::x86_64::{
            __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8,
        };
        let mut pos = 0;
        // SSE2 is part of the x86-64 baseline. Every unaligned load stays in buf.
        unsafe {
            let needle = _mm_set1_epi8(b'\n' as i8);
            while buf.len() - pos >= 16 {
                let bytes = _mm_loadu_si128(buf.as_ptr().add(pos).cast::<__m128i>());
                let matches = _mm_movemask_epi8(_mm_cmpeq_epi8(bytes, needle)) as u32;
                if matches != 0 {
                    return Some(pos + matches.trailing_zeros() as usize);
                }
                pos += 16;
                if pos == 64 {
                    return memchr(b'\n', &buf[pos..]).map(|n| pos + n);
                }
            }
        }
        buf[pos..].iter().position(|&b| b == b'\n').map(|n| pos + n)
    }
    #[cfg(not(target_arch = "x86_64"))]
    memchr(b'\n', buf)
}

/// Consume complete lines, keeping metadata across receives. The unconsumed
/// suffix is at most one incomplete line. Publish status/connection semantics
/// only once the entire header block is complete, just as for a single receive.
fn scan_head(buf: &[u8], partial: &mut Option<Head>) -> Result<(usize, Option<ResponseHead>)> {
    let (mut head, mut pos) = if let Some(head) = partial.take() {
        (head, 0)
    } else {
        let Some(nl) = head_newline(buf) else {
            return Ok((0, None));
        };
        // "HTTP/1.1 200 OK": HTTP-version SP status-code SP reason-phrase, the
        // version being "HTTP/1." and one digit (RFC 9112 Section 4), so the
        // status code is always at the same offset. The line runs at least to
        // the end of the code, and the newline found above says it is all here.
        if nl < 12 || !buf.starts_with(b"HTTP/1.") {
            bail!("not an HTTP/1.x response");
        }
        let http_1_0 = match buf[7] {
            b'0' => true,
            b'1' => false,
            // "HTTP/1.9", or a two-digit minor that happened to start with a 1
            _ => bail!("unsupported HTTP version"),
        };
        if buf[8] != b' ' {
            bail!("malformed status line");
        }
        let status = parse_status(&buf[9..12])?;
        // A space and the reason phrase follow, but some servers send the code
        // and the line ending alone, and that is readable; a fourth digit is not
        match buf[12] {
            b' ' | b'\r' | b'\n' => {}
            _ => bail!("malformed status line"),
        }
        (
            Head {
                content_length: None,
                status,
                flags: if http_1_0 { Head::HTTP_1_0 } else { 0 },
            },
            nl + 1,
        )
    };
    loop {
        let Some(rel) = head_newline(&buf[pos..]) else {
            *partial = Some(head);
            return Ok((pos, None));
        };
        let line = trim_cr(&buf[pos..pos + rel]);
        pos += rel + 1;
        if line.is_empty() {
            // Transfer-Encoding overrides Content-Length; its final coding
            // decides whether the body is chunked or close-delimited.
            let body = if head.has(Head::TE_PRESENT) {
                if head.has(Head::TE_CHUNKED) {
                    Body::ChunkSize
                } else {
                    Body::Eof
                }
            } else {
                match head.content_length {
                    Some(n) => Body::Exact(n),
                    None => Body::Eof,
                }
            };
            let keep_alive = if head.has(Head::HTTP_1_0) {
                head.has(Head::KEEP_ALIVE) && !head.has(Head::CLOSE) && !head.has(Head::TE_PRESENT)
            } else {
                !head.has(Head::CLOSE)
            };
            return Ok((
                pos,
                Some(ResponseHead {
                    status: head.status,
                    body,
                    keep_alive,
                }),
            ));
        }
        // One case-insensitive byte decides whether a line is worth reading
        match line[0] | 0x20 {
            b'c' if ci_prefix(line, b"content-length:") => {
                let n = parse_u64(trim_ows(&line[15..]))?;
                // Repeated fields are only allowed to agree; disagreeing ones
                // are a framing attack, not a message (RFC 9112 Section 6.3)
                if head.content_length.is_some_and(|prev| prev != n) {
                    bail!("conflicting Content-Length");
                }
                head.content_length = Some(n);
            }
            b'c' if ci_prefix(line, b"connection:") => {
                let (close, keep_alive) = connection_tokens(&line[11..]);
                head.flags |= u8::from(close) * Head::CLOSE;
                head.flags |= u8::from(keep_alive) * Head::KEEP_ALIVE;
            }
            b't' if ci_prefix(line, b"transfer-encoding:") => {
                // Repeated fields concatenate, so the last one decides whether
                // chunked is the final coding
                head.flags |= Head::TE_PRESENT;
                if let Some(chunked) = final_coding(&line[18..])? {
                    head.flags =
                        (head.flags & !Head::TE_CHUNKED) | (u8::from(chunked) * Head::TE_CHUNKED);
                }
            }
            _ => {}
        }
    }
}

/// Three ASCII digits
fn parse_status(b: &[u8]) -> Result<u16> {
    let (a, c, d) = (b[0], b[1], b[2]);
    if !a.is_ascii_digit() || !c.is_ascii_digit() || !d.is_ascii_digit() {
        bail!("invalid status code");
    }
    Ok((a - b'0') as u16 * 100 + (c - b'0') as u16 * 10 + (d - b'0') as u16)
}

fn parse_u64(b: &[u8]) -> Result<u64> {
    if b.is_empty() {
        bail!("empty Content-Length");
    }
    let mut n: u64 = 0;
    for &c in b {
        if !c.is_ascii_digit() {
            bail!("invalid Content-Length");
        }
        n = n
            .checked_mul(10)
            .and_then(|n| n.checked_add((c - b'0') as u64))
            .ok_or_else(|| anyhow::anyhow!("Content-Length overflow"))?;
    }
    Ok(n)
}

/// Hex chunk size, ignoring any `;ext=...` suffix
fn parse_chunk_size(mut b: &[u8]) -> Result<u64> {
    while let [b' ' | b'\t', rest @ ..] = b {
        b = rest;
    }
    if b.is_empty() || b[0] == b';' {
        bail!("empty chunk size");
    }
    let mut n: u64 = 0;
    for (i, &c) in b.iter().enumerate() {
        let d = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            b';' => return Ok(n),
            b' ' | b'\t' => {
                for &tail in &b[i + 1..] {
                    match tail {
                        b';' => return Ok(n),
                        b' ' | b'\t' => {}
                        _ => bail!("invalid chunk size"),
                    }
                }
                return Ok(n);
            }
            _ => bail!("invalid chunk size"),
        };
        n = n
            .checked_mul(16)
            .and_then(|n| n.checked_add(d as u64))
            .ok_or_else(|| anyhow::anyhow!("chunk size overflow"))?;
    }
    Ok(n)
}

fn trim_cr(line: &[u8]) -> &[u8] {
    match line.last() {
        Some(b'\r') => &line[..line.len() - 1],
        _ => line,
    }
}

fn trim_ows(mut b: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = b {
        b = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = b {
        b = rest;
    }
    b
}

/// Recognize known Connection tokens before searching an unknown token's end.
fn connection_tokens(mut value: &[u8]) -> (bool, bool) {
    let mut close = false;
    let mut keep_alive = false;
    loop {
        while let [b' ' | b'\t', rest @ ..] = value {
            value = rest;
        }
        if value.is_empty() {
            break;
        }
        let len = if ci_prefix(value, b"close") {
            5
        } else if ci_prefix(value, b"keep-alive") {
            10
        } else {
            0
        };
        if len != 0 {
            let mut tail = &value[len..];
            while let [b' ' | b'\t', rest @ ..] = tail {
                tail = rest;
            }
            if tail.is_empty() || tail[0] == b',' {
                close |= len == 5;
                keep_alive |= len == 10;
                if tail.is_empty() {
                    break;
                }
                value = &tail[1..];
                continue;
            }
        }
        let Some(comma) = memchr(b',', value) else {
            break;
        };
        value = &value[comma + 1..];
    }
    (close, keep_alive)
}

/// Case-insensitive equality for the fixed lower-case framing tokens.
#[inline]
fn ci_eq<const N: usize>(a: &[u8], b: &[u8; N]) -> bool {
    a.len() == N && ci_prefix(a, b)
}

/// Compare the fixed-length prefix a word at a time. The overlapping final
/// word stays inside the validated prefix, avoiding a byte-wise tail loop.
/// Preserve the existing ASCII bit-folding semantics for every input byte;
/// the known names/tokens are already lower case, with `-` and `:`.
#[inline]
fn ci_prefix<const N: usize>(line: &[u8], name: &[u8; N]) -> bool {
    let Some(prefix) = line.first_chunk::<N>() else {
        return false;
    };
    if N >= 8 {
        const FOLD: u64 = u64::from_ne_bytes([0x20; 8]);
        let mut difference = 0;
        for (a, b) in prefix
            .as_chunks::<8>()
            .0
            .iter()
            .zip(name.as_chunks::<8>().0)
        {
            difference |= (u64::from_ne_bytes(*a) | FOLD) ^ u64::from_ne_bytes(*b);
        }
        if !N.is_multiple_of(8) {
            difference |= (u64::from_ne_bytes(*prefix.last_chunk::<8>().unwrap()) | FOLD)
                ^ u64::from_ne_bytes(*name.last_chunk::<8>().unwrap());
        }
        return difference == 0;
    }
    if N >= 4 {
        const FOLD: u32 = u32::from_ne_bytes([0x20; 4]);
        let first = (u32::from_ne_bytes(*prefix.first_chunk::<4>().unwrap()) | FOLD)
            ^ u32::from_ne_bytes(*name.first_chunk::<4>().unwrap());
        let last = (u32::from_ne_bytes(*prefix.last_chunk::<4>().unwrap()) | FOLD)
            ^ u32::from_ne_bytes(*name.last_chunk::<4>().unwrap());
        return first | last == 0;
    }
    prefix.iter().zip(name).all(|(a, b)| a | 0x20 == *b)
}

/// Find the last nonempty coding, honoring quoted commas in parameters.
/// Empty list elements are ignored (RFC 9110 Section 5.6.1.2), including
/// across repeated field lines. Compare whole tokens, not suffixes.
fn final_coding(value: &[u8]) -> Result<Option<bool>> {
    let value = trim_ows(value);
    if ci_eq(value, b"chunked") {
        return Ok(Some(true));
    }
    let mut last = None;
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (i, &byte) in value.iter().enumerate() {
        if escaped {
            escaped = false;
        } else if quoted && byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            quoted = !quoted;
        } else if !quoted && byte == b',' {
            let coding = trim_ows(&value[start..i]);
            if !coding.is_empty() {
                last = Some(ci_eq(coding, b"chunked"));
            }
            start = i + 1;
        }
    }
    if quoted {
        bail!("unterminated Transfer-Encoding parameter");
    }
    let coding = trim_ows(&value[start..]);
    if !coding.is_empty() {
        last = Some(ci_eq(coding, b"chunked"));
    }
    Ok(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(s: &str) -> Vec<u8> {
        s.replace('\n', "\r\n").into_bytes()
    }

    #[test]
    fn fixed_prefix_matches_old_byte_folding_for_every_byte_and_length() {
        fn check<const N: usize>(name: &[u8; N]) {
            for offset in 0..16 {
                let mut storage = vec![b'x'; offset + N + 2];
                let bytes = &mut storage[offset..];
                bytes[..N].copy_from_slice(name);
                for index in 0..N {
                    for byte in 0..=u8::MAX {
                        bytes[index] = byte;
                        for len in 0..=bytes.len() {
                            let input = &bytes[..len];
                            let expected = input.len() >= N
                                && input[..N].iter().zip(name).all(|(a, b)| a | 0x20 == *b);
                            assert_eq!(ci_prefix(input, name), expected, "{input:?} {name:?}");
                            assert_eq!(ci_eq(input, name), expected && len == N);
                        }
                    }
                    bytes[index] = name[index];
                }
            }
        }
        check(b"content-length:");
        check(b"connection:");
        check(b"transfer-encoding:");
        check(b"close");
        check(b"keep-alive");
        check(b"chunked");
    }

    #[test]
    fn header_newline_matches_scalar_at_vector_and_fallback_boundaries() {
        // Vary both slice alignment and length. High-bit bytes and vertical
        // tabs are not LF; multiple LFs must still return the first one.
        for fill in [0, b'x', b'\r', 0x0b, 0x8a, 0xff] {
            let mut storage = [fill; 160];
            for offset in 0..16 {
                for len in 0..=129 {
                    let buf = &mut storage[offset..offset + len];
                    assert_eq!(head_newline(buf), None);
                    for pos in 0..len {
                        buf[pos] = b'\n';
                        buf[len - 1] = b'\n';
                        assert_eq!(
                            head_newline(buf),
                            Some(pos),
                            "offset={offset}, len={len}, pos={pos}"
                        );
                        buf[pos] = fill;
                        buf[len - 1] = fill;
                    }
                }
            }
        }
    }

    #[test]
    fn header_newline_matches_scalar_for_arbitrary_bytes() {
        let mut state = 0x73ac_459e_81d2_b60fu64;
        let mut storage = [0u8; 1039];
        for _ in 0..2048 {
            for byte in &mut storage {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = state as u8;
            }
            let offset = (state as usize >> 16) % 16;
            let len = state as usize % 1024;
            let buf = &storage[offset..offset + len];
            assert_eq!(head_newline(buf), buf.iter().position(|&b| b == b'\n'));
        }
    }

    #[test]
    fn content_length_response() {
        let mut p = Parser::new();
        let data = resp("HTTP/1.1 200 OK\nContent-Length: 5\n\nhello");
        assert_eq!(p.feed(&data).unwrap(), 1);
        assert_eq!(p.status(), 200);
    }

    #[test]
    fn several_responses_in_one_read() {
        let mut p = Parser::new();
        let one = resp("HTTP/1.1 201 Created\nContent-Length: 2\n\nok");
        let mut data = one.clone();
        data.extend_from_slice(&one);
        data.extend_from_slice(&one);
        assert_eq!(p.feed(&data).unwrap(), 3);
        assert_eq!(p.status(), 201);
    }

    #[test]
    fn split_at_every_offset() {
        let data = resp("HTTP/1.1 200 OK\nServer: x\nContent-Length: 11\n\nhello world");
        for split in 1..data.len() {
            let mut p = Parser::new();
            let a = p.feed(&data[..split]).unwrap();
            let b = p.feed(&data[split..]).unwrap();
            assert_eq!(a + b, 1, "split at {split}");
            assert_eq!(p.status(), 200, "split at {split}");
        }
    }

    #[test]
    fn chunked_response() {
        let mut p = Parser::new();
        let data =
            resp("HTTP/1.1 200 OK\nTransfer-Encoding: chunked\n\n5\nhello\n6\n world\n0\n\n");
        assert_eq!(p.feed(&data).unwrap(), 1);
        assert_eq!(p.status(), 200);
    }

    #[test]
    fn malformed_chunk_terminators_are_rejected_at_every_split() {
        for ending in [b"XX", b"\rX", b"X\n"] {
            let mut data = resp("HTTP/1.1 200 OK\nTransfer-Encoding: chunked\n\n1\na");
            data.extend_from_slice(ending);
            data.extend_from_slice(b"0\r\n\r\n");
            for split in 0..=data.len() {
                let mut p = Parser::new();
                let result = p.feed(&data[..split]).and_then(|_| p.feed(&data[split..]));
                assert!(result.is_err(), "{ending:?}, split {split}");
            }
        }
    }

    #[test]
    fn chunk_terminator_is_validated_as_soon_as_each_byte_arrives() {
        let prefix = resp("HTTP/1.1 200 OK\nTransfer-Encoding: chunked\n\n3\nxyz");
        for byte in 0..=u8::MAX {
            let mut p = Parser::new();
            assert_eq!(p.feed(&prefix).unwrap(), 0);
            assert_eq!(p.feed(b"").unwrap(), 0);
            let cr = p.feed(&[byte]);
            if byte == b'\r' {
                assert_eq!(cr.unwrap(), 0);
                assert_eq!(p.feed(b"").unwrap(), 0);
                assert_eq!(p.feed(b"\n0\r\n\r\n").unwrap(), 1);
            } else {
                assert_eq!(cr.unwrap_err().to_string(), "invalid chunk terminator");
            }
            let mut p = Parser::new();
            assert_eq!(p.feed(&prefix).unwrap(), 0);
            assert_eq!(p.feed(b"\r").unwrap(), 0);
            let lf = p.feed(&[byte]);
            if byte == b'\n' {
                assert_eq!(lf.unwrap(), 0);
                assert_eq!(p.feed(b"0\r\n\r\n").unwrap(), 1);
            } else {
                assert_eq!(lf.unwrap_err().to_string(), "invalid chunk terminator");
            }
        }
    }

    #[test]
    fn transfer_coding_is_a_whole_token_and_quoted_commas_are_not_separators() {
        for coding in [
            "xchunked",
            "gzip; note=\"a,chunked\"",
            "gzip; note=\"a\\\",chunked\"",
            "chunked, gzip",
        ] {
            let mut p = Parser::new();
            let data = resp(&format!(
                "HTTP/1.1 200 OK\nTransfer-Encoding: {coding}\n\n0\n\n"
            ));
            assert_eq!(p.feed(&data).unwrap(), 0, "{coding}");
            assert!(p.mark_eof());
        }
        for coding in [
            "gzip, Chunked, ",
            ",chunked,,",
            "gzip; note=\"a,b\", chunked",
            "chunked\nTransfer-Encoding: ,",
        ] {
            let mut p = Parser::new();
            let data = resp(&format!(
                "HTTP/1.1 200 OK\nTransfer-Encoding: {coding}\n\n0\n\n"
            ));
            assert_eq!(p.feed(&data).unwrap(), 1, "{coding}");
        }
    }

    #[test]
    fn http10_transfer_encoding_cannot_keep_the_connection_alive() {
        let mut p = Parser::new();
        let data =
            resp("HTTP/1.0 200 OK\nConnection: keep-alive\nTransfer-Encoding: chunked\n\n0\n\n");
        assert_eq!(p.feed(&data).unwrap(), 1);
        assert!(!p.keep_alive());
    }

    #[test]
    fn chunked_split_at_every_offset() {
        let data = resp("HTTP/1.1 200 OK\nTransfer-Encoding: chunked\n\n5\nhello\n0\n\n");
        for split in 1..data.len() {
            let mut p = Parser::new();
            let a = p.feed(&data[..split]).unwrap();
            let b = p.feed(&data[split..]).unwrap();
            assert_eq!(a + b, 1, "split at {split}");
        }
    }

    /// Several chunks, split at every offset: a read that stops between the
    /// CR and the LF ending a chunk used to underflow the remaining count
    #[test]
    fn multi_chunk_split_at_every_offset() {
        let data =
            resp("HTTP/1.1 200 OK\nTransfer-Encoding: chunked\n\n1\na\n2\nbc\n3\ndef\n0\n\n");
        for split in 1..data.len() {
            let mut p = Parser::new();
            let a = p.feed(&data[..split]).unwrap();
            let b = p.feed(&data[split..]).unwrap();
            assert_eq!(a + b, 1, "split at {split}");
        }
    }

    /// A chunk size that leaves no room to add its CRLF must be rejected
    /// rather than wrap around
    #[test]
    fn absurd_chunk_size_is_rejected() {
        let mut p = Parser::new();
        let data = resp("HTTP/1.1 200 OK\nTransfer-Encoding: chunked\n\nffffffffffffffff\n");
        assert!(p.feed(&data).is_err());
    }

    #[test]
    fn chunked_wins_over_content_length() {
        let mut p = Parser::new();
        let data =
            resp("HTTP/1.1 200 OK\nContent-Length: 99\nTransfer-Encoding: chunked\n\n2\nhi\n0\n\n");
        assert_eq!(p.feed(&data).unwrap(), 1);
    }

    #[test]
    fn header_name_case_is_ignored() {
        let mut p = Parser::new();
        let data = resp("HTTP/1.1 200 OK\ncOnTeNt-LeNgTh:  4 \n\nabcd");
        assert_eq!(p.feed(&data).unwrap(), 1);
    }

    #[test]
    fn head_response_has_no_body() {
        let mut p = Parser::new();
        p.set_head_request(true);
        // Content-Length is present but no body follows
        let data = resp("HTTP/1.1 200 OK\nContent-Length: 11\n\n");
        assert_eq!(p.feed(&data).unwrap(), 1);
    }

    #[test]
    fn status_204_has_no_body() {
        let mut p = Parser::new();
        let data = resp("HTTP/1.1 204 No Content\n\n");
        assert_eq!(p.feed(&data).unwrap(), 1);
        assert_eq!(p.status(), 204);
    }

    /// Read by its headers alone such a response is close-delimited, but it
    /// has no body to delimit: the connection stays usable. nginx sends its
    /// 204s exactly like this
    #[test]
    fn bodyless_responses_without_content_length_keep_alive() {
        let mut p = Parser::new();
        let data = resp("HTTP/1.1 204 No Content\nServer: nginx\n\n");
        assert_eq!(p.feed(&data).unwrap(), 1);
        assert!(p.keep_alive());

        let mut p = Parser::new();
        assert_eq!(p.feed(&resp("HTTP/1.1 304 Not Modified\n\n")).unwrap(), 1);
        assert!(p.keep_alive());

        let mut p = Parser::new();
        p.set_head_request(true);
        assert_eq!(p.feed(&resp("HTTP/1.1 200 OK\nServer: x\n\n")).unwrap(), 1);
        assert!(p.keep_alive());
    }

    #[test]
    fn close_delimited_completes_at_eof() {
        let mut p = Parser::new();
        let data = resp("HTTP/1.1 200 OK\nServer: x\n\npartial body");
        assert_eq!(p.feed(&data).unwrap(), 0);
        assert!(p.mark_eof());
        assert_eq!(p.status(), 200);
    }

    #[test]
    fn eof_without_close_delimited_body_is_not_a_completion() {
        let mut p = Parser::new();
        let data = resp("HTTP/1.1 200 OK\nContent-Length: 5\n\nhel");
        assert_eq!(p.feed(&data).unwrap(), 0);
        assert!(!p.mark_eof());
    }

    #[test]
    fn http_1_0_closes_unless_it_says_keep_alive() {
        let mut p = Parser::new();
        assert_eq!(
            p.feed(&resp("HTTP/1.0 200 OK\nContent-Length: 2\n\nok"))
                .unwrap(),
            1
        );
        assert!(!p.keep_alive(), "HTTP/1.0 defaults to closing");

        let mut p = Parser::new();
        let data = resp("HTTP/1.0 200 OK\nConnection: keep-alive\nContent-Length: 2\n\nok");
        assert_eq!(p.feed(&data).unwrap(), 1);
        assert!(p.keep_alive());
    }

    #[test]
    fn http_1_1_keeps_unless_it_says_close() {
        let mut p = Parser::new();
        assert_eq!(
            p.feed(&resp("HTTP/1.1 200 OK\nContent-Length: 2\n\nok"))
                .unwrap(),
            1
        );
        assert!(p.keep_alive());

        let mut p = Parser::new();
        let data = resp("HTTP/1.1 200 OK\nconnection: Close\nContent-Length: 2\n\nok");
        assert_eq!(p.feed(&data).unwrap(), 1);
        assert!(!p.keep_alive(), "Connection: close must be honoured");
    }

    #[test]
    fn connection_token_list_is_split() {
        let mut p = Parser::new();
        let data = resp("HTTP/1.1 200 OK\nConnection: TE, Close\nContent-Length: 2\n\nok");
        assert_eq!(p.feed(&data).unwrap(), 1);
        assert!(!p.keep_alive());
    }

    #[test]
    fn close_delimited_body_never_keeps_alive() {
        let mut p = Parser::new();
        assert_eq!(
            p.feed(&resp("HTTP/1.1 200 OK\nServer: x\n\nbody")).unwrap(),
            0
        );
        assert!(p.mark_eof());
        assert!(!p.keep_alive());
    }

    #[test]
    fn interim_responses_do_not_finish_the_message() {
        // Arriving together
        let mut p = Parser::new();
        let data = resp(
            "HTTP/1.1 103 Early Hints\nLink: </s.css>\n\nHTTP/1.1 200 OK\nContent-Length: 2\n\nok",
        );
        assert_eq!(p.feed(&data).unwrap(), 1);
        assert_eq!(p.status(), 200);

        // And arriving in separate reads, which is how a real early hint comes
        let mut p = Parser::new();
        assert_eq!(
            p.feed(&resp("HTTP/1.1 103 Early Hints\nLink: </s.css>\n\n"))
                .unwrap(),
            0,
            "an interim response must not complete a request"
        );
        assert_eq!(
            p.feed(&resp("HTTP/1.1 200 OK\nContent-Length: 2\n\nok"))
                .unwrap(),
            1
        );
        assert_eq!(p.status(), 200);
    }

    #[test]
    fn a_hundred_continue_is_skipped() {
        let mut p = Parser::new();
        assert_eq!(p.feed(&resp("HTTP/1.1 100 Continue\n\n")).unwrap(), 0);
        assert_eq!(
            p.feed(&resp("HTTP/1.1 201 Created\nContent-Length: 0\n\n"))
                .unwrap(),
            1
        );
        assert_eq!(p.status(), 201);
    }

    #[test]
    fn switching_protocols_is_rejected() {
        let mut p = Parser::new();
        assert!(
            p.feed(&resp("HTTP/1.1 101 Switching Protocols\n\n"))
                .is_err()
        );
    }

    #[test]
    fn disagreeing_content_lengths_are_rejected() {
        let mut p = Parser::new();
        let data = resp("HTTP/1.1 200 OK\nContent-Length: 2\nContent-Length: 9\n\nok");
        assert!(p.feed(&data).is_err());

        // Repeats that agree are allowed
        let mut p = Parser::new();
        let data = resp("HTTP/1.1 200 OK\nContent-Length: 2\nContent-Length: 2\n\nok");
        assert_eq!(p.feed(&data).unwrap(), 1);
    }

    #[test]
    fn transfer_encoding_without_chunked_last_runs_to_eof() {
        // chunked is not the final coding, so Content-Length must be ignored
        // and the body ends with the connection
        let mut p = Parser::new();
        let data = resp(
            "HTTP/1.1 200 OK\nContent-Length: 2\nTransfer-Encoding: chunked, gzip\n\nnot two bytes",
        );
        assert_eq!(p.feed(&data).unwrap(), 0);
        assert!(p.mark_eof());
        assert!(!p.keep_alive());
    }

    #[test]
    fn transfer_encoding_over_two_lines_ends_in_chunked() {
        let mut p = Parser::new();
        let data = resp(
            "HTTP/1.1 200 OK\nTransfer-Encoding: gzip\nTransfer-Encoding: chunked\n\n2\nhi\n0\n\n",
        );
        assert_eq!(p.feed(&data).unwrap(), 1);
    }

    #[test]
    fn non_http_response_is_rejected() {
        let mut p = Parser::new();
        assert!(p.feed(b"gibberish that is long enough\r\n\r\n").is_err());
    }

    /// The version is "HTTP/1." and one digit, then one space, then three
    /// digits (RFC 9112 Section 4); anything else in those twelve bytes is
    /// not a response, however it goes on
    #[test]
    fn status_line_shape_is_checked() {
        for line in [
            "HTTP/1.9 200 OK",
            "HTTP/1.10 200 OK",
            "HTTP/1.1X200 OK",
            "HTTP/1.1  200 OK",
            "HTTP/1.1 2000 OK",
            "HTTP/1.1 200OK",
            "HTTP/1.1 20 OK",
            "HTTP/2.0 200 OK",
            "HTTP/1.1",
            "HTTP/1.1 200",
        ] {
            let mut p = Parser::new();
            let data = resp(&format!("{line}\nContent-Length: 2\n\nok"));
            let bad = line != "HTTP/1.1 200";
            assert_eq!(p.feed(&data).is_err(), bad, "{line:?}");
        }
    }

    /// The reason phrase is optional and some servers leave out the space
    /// before the line ending too
    #[test]
    fn a_missing_reason_phrase_is_fine() {
        for head in ["HTTP/1.1 200 \r\n", "HTTP/1.1 200\r\n", "HTTP/1.1 200\n"] {
            let mut p = Parser::new();
            let mut data = head.as_bytes().to_vec();
            data.extend_from_slice(b"Content-Length: 2\r\n\r\nok");
            assert_eq!(p.feed(&data).unwrap(), 1, "{head:?}");
            assert_eq!(p.status(), 200);
        }
    }

    #[test]
    fn byte_at_a_time() {
        let data = resp("HTTP/1.1 200 OK\nContent-Length: 3\n\nabc");
        let mut p = Parser::new();
        let mut total = 0;
        for b in &data {
            total += p.feed(std::slice::from_ref(b)).unwrap();
        }
        assert_eq!(total, 1);
        assert_eq!(p.status(), 200);
    }
}

#[cfg(test)]
#[path = "parse/incremental_tests.rs"]
mod incremental_tests;
