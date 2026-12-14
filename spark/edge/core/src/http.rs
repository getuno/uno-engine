// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! HTTP/1.1 requests on the edge: just enough to route a request to an app and to say no early.
//! Header block at most HEAD_MAX, body at most BODY_MAX — by Content-Length, or chunked (RFC 9112
//! 7.1, [`Chunked`]: read as it comes, 413 as soon as the sizes named go over, trailers read and
//! dropped). Refused: obsolete line folding, a missing or doubled Host, doubled
//! Content-Length, and — request smuggling — Content-Length with Transfer-Encoding (400, not
//! «Transfer-Encoding wins»), Transfer-Encoding in HTTP/1.0 (400), a last coding other than
//! `chunked` (400, as the gateway's hyper) and codings before it (`gzip, chunked`: 501). The
//! header fields are kept (names lowercased, at most `spark_proto::MAX_PAIRS` of them, else 431):
//! they go to the app — without the hop-by-hop ones, so an app never sees whether its body came
//! chunked (cells.rs `withheld`, as spark-serve).

use alloc::{format, string::String, vec::Vec};

pub const HEAD_MAX: usize = 16 * 1024;
/// The plans' `body_max`: as much as the link to the cells carries in parts.
pub const BODY_MAX: usize = spark_bmsg::EDGE_BODY_MAX;

#[derive(Debug, Clone, PartialEq)]
pub struct Head {
    pub method: String,
    pub path: String,
    pub host: String,
    pub keep_alive: bool,
    /// every header field in the order sent: name lowercased, value without the spaces around it
    /// (Host and Content-Length too)
    pub headers: Vec<(String, String)>,
    /// bytes of the header block, including the blank line
    pub head_len: usize,
    /// the body's length by Content-Length (0: none, or chunked)
    pub body_len: usize,
    /// the body comes chunked (`Transfer-Encoding: chunked`; its length known once it is read,
    /// [`Chunked`])
    pub chunked: bool,
    /// HTTP/1.1 with `Expect: 100-continue`: the client waits for `100 Continue` (or the final
    /// answer) before it sends the body
    pub expect_continue: bool,
    /// the request is HTTP/1.0: an answer of unknown length goes to it without chunks, to the
    /// connection's end ([`response_head_open`])
    pub http10: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Parse {
    /// not a whole request yet
    Need,
    /// answer with this status and close
    Bad(u16),
    Ok(Head),
}

fn find_end(b: &[u8]) -> Option<usize> {
    b.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
}

/// Looks at the start of `b` (the plaintext received on a connection so far).
pub fn parse(b: &[u8]) -> Parse {
    parse_with(b, true)
}

/// [`parse`] without the rules for the body (chunked, too long): for the plain HTTP port, which
/// reads only the head and answers with the HTTPS address.
pub fn parse_head(b: &[u8]) -> Parse {
    parse_with(b, false)
}

/// [`parse`] of a buffer that grows between calls (a connection's plaintext): `scanned` is how
/// much of it the earlier calls looked through for the end of the head without finding it — 0 at
/// first, kept by the caller and set back to 0 when the buffer is replaced. Only what came since is
/// searched, so a head that comes a byte at a time costs its length once, not once per call. Once
/// the end is found (or the head is refused) `scanned` is 0 again.
pub fn parse_from(b: &[u8], scanned: &mut usize) -> Parse {
    let lim = b.len().min(HEAD_MAX);
    let from = (*scanned).min(lim).saturating_sub(3);
    match find_end(&b[from..lim]) {
        Some(e) => {
            *scanned = 0;
            parse_end(b, from + e, true)
        }
        None if b.len() >= HEAD_MAX => {
            *scanned = 0;
            Parse::Bad(431)
        }
        None => {
            *scanned = lim;
            Parse::Need
        }
    }
}

fn parse_with(b: &[u8], body_rules: bool) -> Parse {
    match find_end(&b[..b.len().min(HEAD_MAX)]) {
        Some(e) => parse_end(b, e, body_rules),
        None if b.len() >= HEAD_MAX => Parse::Bad(431),
        None => Parse::Need,
    }
}

/// The head that ends at `end` (just past its blank line).
fn parse_end(b: &[u8], end: usize, body_rules: bool) -> Parse {
    let text = match core::str::from_utf8(&b[..end - 4]) {
        Ok(t) => t,
        Err(_) => return Parse::Bad(400),
    };
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split(' ');
    let (method, path, version) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(m), Some(p), Some(v), None) => (m, p, v),
        _ => return Parse::Bad(400),
    };
    if !token(method) || !path.starts_with('/') || path.bytes().any(|c| c <= b' ' || c == 0x7f) {
        return Parse::Bad(400);
    }
    let keep_alive = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => return Parse::Bad(505),
    };
    let mut f = Fields { host: None, clen: None, te: Vec::new(), expect_continue: false, keep_alive, headers: Vec::new() };
    for l in lines {
        if let Err(st) = field(l, version, &mut f) {
            return Parse::Bad(st);
        }
    }
    let Fields { host, clen, te, expect_continue, keep_alive, headers } = f;
    let host = match host {
        Some(h) if !h.is_empty() && h.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-' || c == b':') => h,
        _ => return Parse::Bad(400),
    };
    let chunked = !te.is_empty();
    if chunked && body_rules {
        if let Some(st) = te_refused(&te, version, clen.is_some()) {
            return Parse::Bad(st);
        }
    }
    let body_len = clen.unwrap_or(0);
    if body_len > BODY_MAX && body_rules {
        return Parse::Bad(413);
    }
    // the port, if any, is not part of the name an app is found by
    let host = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host).to_ascii_lowercase();
    // `Host: :80` names no host at all (RFC 9112 3.2: an invalid Host is a 400), not an empty one
    if host.is_empty() {
        return Parse::Bad(400);
    }
    Parse::Ok(Head { method: method.into(), path: path.into(), host, keep_alive, headers, head_len: end, body_len, chunked, expect_continue, http10: version == "HTTP/1.0" })
}

/// What the header fields of a request say, as [`field`] reads them one by one.
struct Fields<'a> {
    host: Option<&'a str>,
    clen: Option<usize>,
    te: Vec<&'a str>,
    expect_continue: bool,
    keep_alive: bool,
    headers: Vec<(String, String)>,
}

/// One header field line `l` (CRLF not included) of a request of HTTP `version`, into `f`; the
/// status to refuse the request with.
fn field<'a>(l: &'a str, version: &str, f: &mut Fields<'a>) -> Result<(), u16> {
    if l.starts_with(' ') || l.starts_with('\t') {
        return Err(400); // obsolete folding
    }
    let (k, v) = match l.split_once(':') {
        Some((k, v)) if token(k) => (k, v.trim_matches(|c| c == ' ' || c == '\t')),
        _ => return Err(400),
    };
    // a bare CR or LF inside a line, or a NUL: never valid, and the app must not see it
    if v.bytes().any(|c| c == b'\r' || c == b'\n' || c == 0) {
        return Err(400);
    }
    if f.headers.len() == spark_proto::MAX_PAIRS {
        return Err(431);
    }
    f.headers.push((k.to_ascii_lowercase(), String::from(v)));
    if k.eq_ignore_ascii_case("host") {
        if f.host.is_some() {
            return Err(400);
        }
        f.host = Some(v);
    } else if k.eq_ignore_ascii_case("content-length") {
        let n = match v.parse::<usize>() {
            Ok(n) if !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()) => n,
            _ => return Err(400),
        };
        if f.clen.is_some() {
            return Err(400);
        }
        f.clen = Some(n);
    } else if k.eq_ignore_ascii_case("transfer-encoding") {
        f.te.push(v);
    } else if k.eq_ignore_ascii_case("expect") {
        // RFC 9110 10.1.1: the only expectation there is; a 1.0 client gets no 100
        f.expect_continue = v.eq_ignore_ascii_case("100-continue") && version == "HTTP/1.1";
    } else if k.eq_ignore_ascii_case("connection") {
        for t in v.split(',') {
            let t = t.trim();
            if t.eq_ignore_ascii_case("close") {
                f.keep_alive = false;
            } else if t.eq_ignore_ascii_case("keep-alive") && version == "HTTP/1.0" {
                f.keep_alive = true;
            }
        }
    }
    Ok(())
}

/// Why a request with Transfer-Encoding (the values of its fields, in order) is refused, if it is:
/// in HTTP/1.0 (RFC 9112 6.1: a 1.0 recipient cannot have sent it — hyper's 400), next to a
/// Content-Length (two lengths: whichever a proxy before us believed, the request may hide
/// another — 400, never «Transfer-Encoding wins»), no coding named or a last one that is not
/// `chunked` (the body's end unknown: 400, as hyper), `chunked` twice (400); codings before
/// `chunked` (`gzip, chunked`) are ones the edge does not undo: 501 (RFC 9112 6.1). Empty list
/// elements are ignored (RFC 9110 5.6.1).
pub fn te_refused(te: &[&str], version: &str, clen: bool) -> Option<u16> {
    if version != "HTTP/1.1" || clen {
        return Some(400);
    }
    let codings = te.iter().flat_map(|v| v.split(',')).map(|c| c.trim_matches(|c| c == ' ' || c == '\t')).filter(|c| !c.is_empty());
    let mut n = 0usize;
    let mut chunked_at = None;
    let mut chunked_twice = false;
    for c in codings {
        if c.eq_ignore_ascii_case("chunked") {
            chunked_twice |= chunked_at.is_some();
            chunked_at = Some(n);
        }
        n += 1;
    }
    match chunked_at {
        _ if n == 0 => Some(400),
        Some(at) if at + 1 == n && !chunked_twice => (n > 1).then_some(501),
        _ => Some(400),
    }
}

/// A chunked body's size line (the size, its extensions) at most this long (RFC 9112 7.1.1: the
/// extensions are the edge's to bound; a request goes 400 past it).
pub const CHUNK_LINE_MAX: usize = 1024;
/// A chunked body's framing — size lines, the line ends, trailers: all that is not the body —
/// at most this much (400 past it): a body of 1-byte chunks may not make the wire, and the time
/// `min_rate` lets a client take, many times the body's.
pub const CHUNK_FRAMING_MAX: usize = 2 << 20;
/// A chunked body's trailer section at most this long, as a header block ([`HEAD_MAX`]; 431 past
/// it). Trailers are read and dropped: the app gets none (as spark-serve).
pub const TRAILER_MAX: usize = HEAD_MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum St {
    /// the size's hex digits
    Size,
    /// spaces after the size, before `;`
    SizeWs,
    /// a chunk extension, to the line's end
    Ext,
    SizeLf,
    Data,
    DataCr,
    DataLf,
    /// the start of a trailer line, or of the blank line that ends the body
    TrStart,
    TrName,
    TrValue,
    TrLf,
    EndLf,
    Done,
    /// refused with this status
    Failed(u16),
}

/// Where [`Chunked::feed`] stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chunk {
    /// all of the input taken: more is to come
    Need,
    /// body bytes are there but the body has its `limit`: more room first
    Full,
    /// the body is whole: the bytes taken end with its last line
    Done,
    /// answer with this status and close: 400 (a size or line that is not one, a size over 64
    /// bits, a line over [`CHUNK_LINE_MAX`], framing over [`CHUNK_FRAMING_MAX`]), 413 (the sizes
    /// named go over the body's bound), 431 (trailers over [`TRAILER_MAX`])
    Bad(u16),
}

/// A chunked request body read as it comes (RFC 9112 7.1), strictly: `chunk-size` is 1*HEXDIG
/// (no `0x`, no sign, no space before it), then either the line's end or `BWS ";"` and an
/// extension (ignored; any byte but a control one other than HTAB); every line ends with CRLF
/// (no bare LF); trailer fields are `token ":" value` without folding (dropped); the body ends
/// with the blank line after the last chunk (`0`). The same bytes in any pieces read the same.
#[derive(Debug, Clone)]
pub struct Chunked {
    st: St,
    max: usize,
    framing_max: usize,
    trailer_max: usize,
    /// body bytes so far
    got: usize,
    /// the size line being read: its value, its significant digits, its digits, its length
    size: u64,
    sig: u8,
    digits: usize,
    line: usize,
    /// bytes of the current chunk still to come
    left: usize,
    framing: usize,
    trailer: usize,
}

fn hex(b: u8) -> Option<u64> {
    (b as char).to_digit(16).map(u64::from)
}

fn tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

impl Chunked {
    /// A body of at most `max` bytes (413 as soon as the sizes named go over it).
    pub fn new(max: usize) -> Self {
        Self::bounded(max, CHUNK_FRAMING_MAX, TRAILER_MAX)
    }

    /// [`Chunked::new`] with other bounds for the framing and the trailers (for tests).
    pub fn bounded(max: usize, framing_max: usize, trailer_max: usize) -> Self {
        Chunked { st: St::Size, max, framing_max, trailer_max, got: 0, size: 0, sig: 0, digits: 0, line: 0, left: 0, framing: 0, trailer: 0 }
    }

    /// Body bytes read so far.
    pub fn got(&self) -> usize {
        self.got
    }

    /// Bytes of the current chunk still to come (named by its size, not yet read).
    pub fn left(&self) -> usize {
        self.left
    }

    pub fn done(&self) -> bool {
        self.st == St::Done
    }

    /// Reads from `input`: body bytes to `out` while the body has fewer than `limit` of them.
    /// Returns how many bytes of `input` it took, and why it stopped. After `Done` or `Bad` it
    /// takes nothing more.
    pub fn feed(&mut self, input: &[u8], out: &mut Vec<u8>, limit: usize) -> (usize, Chunk) {
        let mut i = 0;
        while i < input.len() {
            match self.st {
                St::Done => return (i, Chunk::Done),
                St::Failed(st) => return (i, Chunk::Bad(st)),
                _ => {}
            }
            if self.st == St::Data {
                let room = limit.saturating_sub(self.got);
                if room == 0 {
                    return (i, Chunk::Full);
                }
                let n = self.left.min(input.len() - i).min(room);
                out.extend_from_slice(&input[i..i + n]);
                (i, self.left, self.got) = (i + n, self.left - n, self.got + n);
                if self.left == 0 {
                    self.st = St::DataCr;
                }
                continue;
            }
            let b = input[i];
            i += 1;
            if let Err(st) = self.step(b) {
                self.st = St::Failed(st);
                return (i, Chunk::Bad(st));
            }
        }
        match self.st {
            St::Done => (i, Chunk::Done),
            St::Failed(st) => (i, Chunk::Bad(st)),
            _ => (i, Chunk::Need),
        }
    }

    /// One byte of framing.
    fn step(&mut self, b: u8) -> Result<(), u16> {
        self.framing += 1;
        if self.framing > self.framing_max {
            return Err(400);
        }
        if matches!(self.st, St::TrStart | St::TrName | St::TrValue | St::TrLf | St::EndLf) {
            self.trailer += 1;
            if self.trailer > self.trailer_max {
                return Err(431);
            }
        }
        if matches!(self.st, St::Size | St::SizeWs | St::Ext) && b != b'\r' {
            self.line += 1;
            if self.line > CHUNK_LINE_MAX {
                return Err(400);
            }
        }
        self.st = match (self.st, b) {
            (St::Size, _) if hex(b).is_some() => {
                let d = hex(b).unwrap_or(0);
                if self.sig > 0 || d != 0 {
                    self.sig += 1;
                    if self.sig > 16 {
                        return Err(400); // over 64 bits
                    }
                    self.size = self.size << 4 | d;
                }
                self.digits += 1;
                St::Size
            }
            (St::Size, _) if self.digits == 0 => return Err(400),
            (St::Size, _) => {
                // the size is all there: over the body's bound — now, before its bytes come
                if self.size > self.max.saturating_sub(self.got) as u64 {
                    return Err(413);
                }
                match b {
                    b' ' | b'\t' => St::SizeWs,
                    b';' => St::Ext,
                    b'\r' => St::SizeLf,
                    _ => return Err(400),
                }
            }
            (St::SizeWs, b' ' | b'\t') => St::SizeWs,
            (St::SizeWs, b';') => St::Ext,
            (St::Ext, b'\r') => St::SizeLf,
            (St::Ext, _) if b == b'\t' || (0x20..0x7f).contains(&b) || b >= 0x80 => St::Ext,
            (St::SizeLf, b'\n') => {
                let size = self.size as usize;
                (self.size, self.sig, self.digits, self.line) = (0, 0, 0, 0);
                if size == 0 {
                    St::TrStart
                } else {
                    self.left = size;
                    St::Data
                }
            }
            (St::DataCr, b'\r') => St::DataLf,
            (St::DataLf, b'\n') => St::Size,
            (St::TrStart, b'\r') => St::EndLf,
            (St::TrStart | St::TrName, _) if tchar(b) => St::TrName,
            (St::TrName, b':') => St::TrValue,
            (St::TrValue, b'\r') => St::TrLf,
            (St::TrValue, _) if b != 0 && b != b'\n' => St::TrValue,
            (St::TrLf, b'\n') => St::TrStart,
            (St::EndLf, b'\n') => St::Done,
            _ => return Err(400),
        };
        Ok(())
    }
}

/// The answer to a request refused before it is read: its reason as text; a body over
/// [`BODY_MAX`] as JSON `too_large`, like the gateway's path (spark-serve `Resp::error`).
pub fn bad_response(status: u16) -> Vec<u8> {
    if status == 413 {
        let body = format!("{{\"error\":\"too_large\",\"message\":\"the body is larger than {BODY_MAX} bytes\"}}");
        return response(status, "application/json", body.as_bytes(), false);
    }
    response(status, "text/plain", reason(status).as_bytes(), false)
}

pub fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        _ => "Status",
    }
}

/// Response header fields the edge writes itself or that belong to one hop only: an app's own are
/// dropped (spark-serve's `HOP` list, and every `proxy-*`).
pub fn hop_by_hop(name: &str) -> bool {
    const HOP: [&str; 7] = ["connection", "keep-alive", "transfer-encoding", "content-length", "upgrade", "te", "trailer"];
    HOP.iter().any(|h| name.eq_ignore_ascii_case(h)) || name.len() >= 6 && name.as_bytes()[..6].eq_ignore_ascii_case(b"proxy-")
}

/// Can this pair go out as a header field: a token name, a value without control characters
/// (CR, LF, NUL and the rest; a tab is fine), as the gateway's front (hyper) has it.
pub fn field_ok(name: &str, value: &str) -> bool {
    token(name) && !value.bytes().any(|c| (c < 0x20 && c != b'\t') || c == 0x7f)
}

/// A whole response with a body of known length: the app's header fields (hop-by-hop ones and
/// malformed pairs dropped), then the edge's own `content-length` and `connection`. `head_only`:
/// the answer to a HEAD request (the length is told, the body is not sent). 1xx, 204 and 304
/// carry no body; 1xx and 204 no length either. A status outside 100..=999 cannot be written: 500.
pub fn response_with(status: u16, headers: &[(String, String)], body: &[u8], keep_alive: bool, head_only: bool) -> Vec<u8> {
    let (mut v, with_body) = response_head(status, headers, body.len(), keep_alive, head_only);
    if with_body {
        v.extend_from_slice(body);
    }
    v
}

/// The head of [`response_with`] for a body of `len` bytes, and whether the body follows it.
pub fn response_head(status: u16, headers: &[(String, String)], len: usize, keep_alive: bool, head_only: bool) -> (Vec<u8>, bool) {
    let status = if (100..=999).contains(&status) { status } else { 500 };
    let no_body = head_only || status < 200 || status == 204 || status == 304;
    let mut v = format!("HTTP/1.1 {} {}\r\n", status, reason(status)).into_bytes();
    for (k, val) in headers {
        if hop_by_hop(k) || !field_ok(k, val) {
            continue;
        }
        v.extend_from_slice(k.as_bytes());
        v.extend_from_slice(b": ");
        v.extend_from_slice(val.trim_matches(|c| c == ' ' || c == '\t').as_bytes());
        v.extend_from_slice(b"\r\n");
    }
    if status >= 200 && status != 204 {
        v.extend_from_slice(format!("content-length: {}\r\n", len).as_bytes());
    }
    v.extend_from_slice(if keep_alive { b"connection: keep-alive\r\n\r\n" } else { b"connection: close\r\n\r\n" });
    (v, !no_body)
}

/// The head of an answer whose length is not known when it begins (a streamed
/// answer): the app's fields as [`response_head`] takes them, then — to an HTTP/1.1 request
/// (`chunked`) — the edge's own `transfer-encoding: chunked`: the body goes as [`chunk_prefix`]
/// chunks and ends with [`LAST_CHUNK`]; to HTTP/1.0 none, the body ends with the connection
/// (`connection: close`, whatever `keep_alive` says). No body (`head_only`, 1xx, 204, 304): no
/// framing at all. Returns the head and whether the body follows it.
pub fn response_head_open(status: u16, headers: &[(String, String)], keep_alive: bool, head_only: bool, chunked: bool) -> (Vec<u8>, bool) {
    let status = if (100..=999).contains(&status) { status } else { 500 };
    let no_body = head_only || status < 200 || status == 204 || status == 304;
    let mut v = format!("HTTP/1.1 {} {}\r\n", status, reason(status)).into_bytes();
    for (k, val) in headers {
        if hop_by_hop(k) || !field_ok(k, val) {
            continue;
        }
        v.extend_from_slice(k.as_bytes());
        v.extend_from_slice(b": ");
        v.extend_from_slice(val.trim_matches(|c| c == ' ' || c == '\t').as_bytes());
        v.extend_from_slice(b"\r\n");
    }
    let keep = keep_alive && (chunked || no_body);
    if !no_body && chunked {
        v.extend_from_slice(b"transfer-encoding: chunked\r\n");
    }
    v.extend_from_slice(if keep { b"connection: keep-alive\r\n\r\n" } else { b"connection: close\r\n\r\n" });
    (v, !no_body)
}

/// The line in front of a chunk of `n` bytes (not 0: that is [`LAST_CHUNK`]); the chunk ends with
/// [`CHUNK_END`].
pub fn chunk_prefix(n: usize) -> Vec<u8> {
    format!("{:x}\r\n", n).into_bytes()
}

/// After a chunk's bytes.
pub const CHUNK_END: &[u8] = b"\r\n";

/// The end of a chunked body: the last chunk, no trailers.
pub const LAST_CHUNK: &[u8] = b"0\r\n\r\n";

/// [`response_with`] with one header field, `content-type`.
pub fn response(status: u16, content_type: &str, body: &[u8], keep_alive: bool) -> Vec<u8> {
    response_with(status, &[(String::from("content-type"), String::from(content_type))], body, keep_alive, false)
}

/// The answer on the plain HTTP port: the same address over HTTPS. GET and HEAD get 301, other
/// methods 308 (the method and body are kept). A target that is not a path (`*`, an absolute URL)
/// or cannot go into a header goes to `/`. Always `connection: close`.
pub fn to_https(h: &Head) -> Vec<u8> {
    let path = if h.path.starts_with('/') && !h.path.starts_with("//") && field_ok("location", &h.path) { h.path.as_str() } else { "/" };
    let to = format!("https://{}{}", h.host, path);
    let st = if h.method == "GET" || h.method == "HEAD" { 301 } else { 308 };
    let headers = [(String::from("location"), to.clone()), (String::from("content-type"), String::from("text/plain"))];
    response_with(st, &headers, format!("{}\n", to).as_bytes(), false, h.method == "HEAD")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(b: &[u8]) -> Head {
        match parse(b) {
            Parse::Ok(h) => h,
            p => panic!("{:?}", p),
        }
    }

    #[test]
    fn a_request_is_read() {
        let h = ok(b"GET /a?b=1 HTTP/1.1\r\nHost: App.Spark.Test:443\r\nX: y\r\n\r\nrest");
        assert_eq!((h.method.as_str(), h.path.as_str(), h.host.as_str()), ("GET", "/a?b=1", "app.spark.test"));
        assert!(h.keep_alive);
        assert_eq!(h.body_len, 0);
        let h = ok(b"POST / HTTP/1.0\r\nhost: a\r\ncontent-length: 5\r\n\r\nhello");
        assert!(!h.keep_alive);
        assert_eq!(h.body_len, 5);
        assert!(!ok(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").keep_alive);
        assert!(!ok(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\n").expect_continue);
        assert!(ok(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nExpect:  100-Continue \r\n\r\n").expect_continue);
        assert!(!ok(b"POST / HTTP/1.0\r\nHost: a\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n").expect_continue, "not to 1.0");
        assert!(!ok(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nExpect: 200-ok\r\n\r\n").expect_continue);
    }

    #[test]
    fn bad_requests_are_refused() {
        assert_eq!(parse(b"GET / HTTP/1.1\r\nHost: a\r\n"), Parse::Need);
        for (b, s) in [
            (&b"GET / HTTP/1.1\r\n\r\n"[..], 400),
            (b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: -1\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 99999999\r\n\r\n", 413),
            (b"GET / HTTP/2\r\nHost: a\r\n\r\n", 505),
            (b"GET  / HTTP/1.1\r\nHost: a\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\nHost: a b\r\n\r\n", 400),
            (b"GET \x01 HTTP/1.1\r\nHost: a\r\n\r\n", 400),
        ] {
            assert_eq!(parse(b), Parse::Bad(s), "{:?}", core::str::from_utf8(b));
        }
        let mut big = b"GET / HTTP/1.1\r\nHost: a\r\nX: ".to_vec();
        big.resize(HEAD_MAX + 10, b'x');
        assert_eq!(parse(&big), Parse::Bad(431));
    }

    #[test]
    fn header_fields_are_kept_for_the_app() {
        let h = ok(b"GET / HTTP/1.1\r\nHost: a.spark.test\r\nX-Thing:  v 1 \t\r\nAccept: */*\r\nx-thing: two\r\n\r\n");
        let want: Vec<(String, String)> = [("host", "a.spark.test"), ("x-thing", "v 1"), ("accept", "*/*"), ("x-thing", "two")].iter().map(|(k, v)| (String::from(*k), String::from(*v))).collect();
        assert_eq!(h.headers, want);
        let mut b = String::from("GET / HTTP/1.1\r\nHost: a\r\n");
        for i in 0..spark_proto::MAX_PAIRS - 1 {
            b += &format!("x{i}: y\r\n");
        }
        assert_eq!(ok(format!("{b}\r\n").as_bytes()).headers.len(), spark_proto::MAX_PAIRS);
        assert_eq!(parse(format!("{b}x: y\r\n\r\n").as_bytes()), Parse::Bad(431));
        for v in [&b"a\rb"[..], b"a\nb", b"a\0b"] {
            let mut r = b"GET / HTTP/1.1\r\nHost: a\r\nX: ".to_vec();
            r.extend_from_slice(v);
            r.extend_from_slice(b"\r\n\r\n");
            assert_eq!(parse(&r), Parse::Bad(400), "{v:?}");
        }
    }

    fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
        p.iter().map(|(k, v)| (String::from(*k), String::from(*v))).collect()
    }

    #[test]
    fn the_edge_frames_the_app_s_answer() {
        let hs = pairs(&[
            ("Content-Type", "text/html"),
            ("Content-Length", "999"),
            ("Transfer-Encoding", "chunked"),
            ("connection", "upgrade"),
            ("Keep-Alive", "x"),
            ("upgrade", "h2c"),
            ("TE", "trailers"),
            ("trailer", "x"),
            ("Proxy-Authenticate", "x"),
            ("proxy-anything", "x"),
            ("x-split", "a\r\nset-cookie: evil=1"),
            ("x-nul", "a\0"),
            ("x-ctl", "a\x01"),
            ("bad name", "x"),
            ("", "x"),
            ("x:y", "x"),
            ("set-cookie", "a=1"),
            ("x-tab", "a\tb"),
            ("x-utf8", "é"),
        ]);
        let r = String::from_utf8(response_with(201, &hs, b"hello", true, false)).unwrap();
        assert_eq!(r, "HTTP/1.1 201 Created\r\nContent-Type: text/html\r\nset-cookie: a=1\r\nx-tab: a\tb\r\nx-utf8: é\r\ncontent-length: 5\r\nconnection: keep-alive\r\n\r\nhello");
        let r = String::from_utf8(response_with(200, &[], b"hello", false, true)).unwrap();
        assert_eq!(r, "HTTP/1.1 200 OK\r\ncontent-length: 5\r\nconnection: close\r\n\r\n", "HEAD: length, no body");
        let r = String::from_utf8(response_with(204, &[], b"x", true, false)).unwrap();
        assert_eq!(r, "HTTP/1.1 204 No Content\r\nconnection: keep-alive\r\n\r\n");
        let r = String::from_utf8(response_with(304, &[], b"xy", true, false)).unwrap();
        assert_eq!(r, "HTTP/1.1 304 Not Modified\r\ncontent-length: 2\r\nconnection: keep-alive\r\n\r\n");
        assert!(response_with(0, &[], b"", true, false).starts_with(b"HTTP/1.1 500 "));
        assert!(response_with(1000, &[], b"", true, false).starts_with(b"HTTP/1.1 500 "));
        assert!(response_with(299, &[], b"", true, false).starts_with(b"HTTP/1.1 299 Status\r\n"));
        assert_eq!(response(200, "text/plain", b"x", true), b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 1\r\nconnection: keep-alive\r\n\r\nx");
    }

    #[test]
    fn plain_http_goes_to_https() {
        let t = |req: &[u8]| String::from_utf8(to_https(&ok(req))).unwrap();
        let a = t(b"GET /a?b=1 HTTP/1.1\r\nHost: App.Spark.Test:80\r\n\r\n");
        assert!(a.starts_with("HTTP/1.1 301 Moved Permanently\r\n") && a.contains("location: https://app.spark.test/a?b=1\r\n") && a.contains("connection: close"), "{a}");
        let p = t(b"POST /x HTTP/1.1\r\nHost: a.spark.test\r\nContent-Length: 2\r\n\r\nhi");
        assert!(p.starts_with("HTTP/1.1 308 ") && p.contains("location: https://a.spark.test/x\r\n"), "{p}");
        // a path that a browser would read as another host goes to the root
        assert!(t(b"GET //evil.test/x HTTP/1.1\r\nHost: a.spark.test\r\n\r\n").contains("location: https://a.spark.test/\r\n"));
        // targets that are not paths are refused by the parser before
        assert_eq!(parse_head(b"GET http://evil.test/ HTTP/1.1\r\nHost: a.spark.test\r\n\r\n"), Parse::Bad(400));
        // the plain port does not read bodies: chunked or too long is still redirected
        assert!(matches!(parse_head(b"POST / HTTP/1.1\r\nHost: a.spark.test\r\nTransfer-Encoding: chunked\r\n\r\n"), Parse::Ok(_)));
        assert!(matches!(parse_head(b"POST / HTTP/1.1\r\nHost: a.spark.test\r\nContent-Length: 99999999\r\n\r\n"), Parse::Ok(_)));
        assert_eq!(parse(b"POST / HTTP/1.1\r\nHost: a.spark.test\r\nContent-Length: 99999999\r\n\r\n"), Parse::Bad(413));
        let h = t(b"HEAD / HTTP/1.1\r\nHost: a.spark.test\r\n\r\n");
        assert!(h.ends_with("\r\n\r\n") && h.contains("content-length: 22"), "{h}");
    }
}

#[cfg(test)]
mod chunked_tests {
    use super::*;
    use alloc::vec;

    fn head(b: &[u8]) -> Parse {
        parse(b)
    }

    #[test]
    fn transfer_encoding_rules() {
        let h = match head(b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: Chunked\r\n\r\n") {
            Parse::Ok(h) => h,
            p => panic!("{p:?}"),
        };
        assert!(h.chunked && h.body_len == 0);
        for ok in [&b"Transfer-Encoding:  chunked \t"[..], b"Transfer-Encoding: , chunked,", b"Transfer-Encoding: \r\nTransfer-Encoding: chunked"] {
            let r = [&b"POST / HTTP/1.1\r\nHost: a\r\n"[..], ok, b"\r\n\r\n"].concat();
            assert!(matches!(head(&r), Parse::Ok(Head { chunked: true, .. })), "{:?}", core::str::from_utf8(ok));
        }
        for (te, st) in [
            (&b"Transfer-Encoding: chunked\r\nContent-Length: 5"[..], 400),
            (b"Content-Length: 5\r\nTransfer-Encoding: chunked", 400),
            (b"Content-Length: 0\r\nTransfer-Encoding: identity", 400),
            (b"Transfer-Encoding: gzip", 400),
            (b"Transfer-Encoding: chunked, gzip", 400),
            (b"Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip", 400),
            (b"Transfer-Encoding: chunked, chunked", 400),
            (b"Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked", 400),
            (b"Transfer-Encoding: chunked;x=1", 400),
            (b"Transfer-Encoding: xchunked", 400),
            (b"Transfer-Encoding: ", 400),
            (b"Transfer-Encoding: ,", 400),
            (b"Transfer-Encoding: gzip, chunked", 501),
            (b"Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked", 501),
        ] {
            let r = [&b"POST / HTTP/1.1\r\nHost: a\r\n"[..], te, b"\r\n\r\n"].concat();
            assert_eq!(head(&r), Parse::Bad(st), "{:?}", core::str::from_utf8(te));
        }
        // HTTP/1.0 cannot send it (hyper: 400)
        assert_eq!(head(b"POST / HTTP/1.0\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"), Parse::Bad(400));
        // the plain port reads no body: it redirects whatever the body's framing
        for r in [&b"POST / HTTP/1.0\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"[..], b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nTransfer-Encoding: gzip\r\n\r\n"] {
            assert!(matches!(parse_head(r), Parse::Ok(Head { chunked: true, .. })));
        }
    }

    /// The body of `b` read whole, with no room limit.
    fn whole(b: &[u8], max: usize) -> (usize, Chunk, Vec<u8>) {
        let mut d = Chunked::new(max);
        let mut out = Vec::new();
        let (n, st) = d.feed(b, &mut out, usize::MAX);
        (n, st, out)
    }

    /// The same bytes in pieces of `k`, room given `room` at a time when it runs out.
    fn pieces(b: &[u8], max: usize, k: usize, room: usize) -> (usize, Chunk, Vec<u8>) {
        let mut d = Chunked::new(max);
        let mut out = Vec::new();
        let (mut at, mut limit, mut taken) = (0, room, 0);
        let mut buf: Vec<u8> = Vec::new();
        loop {
            let (n, st) = d.feed(&buf, &mut out, limit);
            buf.drain(..n);
            taken += n;
            match st {
                Chunk::Full => limit += room,
                Chunk::Need if at < b.len() => {
                    let e = (at + k).min(b.len());
                    buf.extend_from_slice(&b[at..e]);
                    at = e;
                }
                st => return (taken, st, out),
            }
        }
    }

    const GOOD: &[u8] = b"5\r\nhello\r\n6;name=val;x=\"q;\\\"\"\r\n world\r\nA \t;e\r\n0123456789\r\n000\r\nExpires: never\r\nx-sum:\r\n\r\nNEXT";

    #[test]
    fn a_chunked_body_is_read_whole_and_in_any_pieces() {
        let (n, st, out) = whole(GOOD, BODY_MAX);
        assert_eq!((st, &out[..]), (Chunk::Done, &b"hello world0123456789"[..]));
        assert_eq!(&GOOD[n..], b"NEXT", "what follows the body is the next request's");
        for k in 1..GOOD.len() {
            for room in [1, 2, 7, 1000] {
                assert_eq!(pieces(GOOD, BODY_MAX, k, room), (n, Chunk::Done, out.clone()), "pieces of {k}, room {room}");
            }
        }
        // the smallest body, upper-case hex, a large chunk
        assert_eq!(whole(b"0\r\n\r\n", 10), (5, Chunk::Done, vec![]));
        let mut big = b"1aB\r\n".to_vec();
        big.extend(vec![b'x'; 0x1ab]);
        big.extend_from_slice(b"\r\n0\r\n\r\n");
        assert_eq!(whole(&big, BODY_MAX), (big.len(), Chunk::Done, vec![b'x'; 0x1ab]));
        // not yet whole: everything taken, more wanted
        for cut in 0..GOOD.len() - 4 {
            let (n, st, _) = whole(&GOOD[..cut], BODY_MAX);
            assert_eq!((n, st), (cut, Chunk::Need), "at {cut}");
        }
        // Full: data waiting, no room
        let mut d = Chunked::new(BODY_MAX);
        let mut out = Vec::new();
        assert_eq!(d.feed(b"5\r\nhello\r\n", &mut out, 3), (6, Chunk::Full));
        assert_eq!((&out[..], d.got(), d.left()), (&b"hel"[..], 3, 2));
        assert_eq!(d.feed(b"lo\r\n0\r\n\r\n", &mut out, 5), (9, Chunk::Done));
        assert_eq!(out, b"hello");
        assert_eq!(d.feed(b"more", &mut out, 100), (0, Chunk::Done), "nothing taken after the end");
        // up to the room, with nothing more yet: Need, not Full
        let mut d = Chunked::new(BODY_MAX);
        assert_eq!(d.feed(b"5\r\nhel", &mut Vec::new(), 3), (6, Chunk::Need));
    }

    #[test]
    fn crooked_sizes_and_lines_are_400() {
        for b in [
            &b"0x5\r\nhello\r\n0\r\n\r\n"[..],
            b"-5\r\nhello\r\n0\r\n\r\n",
            b"+5\r\nhello\r\n0\r\n\r\n",
            b" 5\r\nhello\r\n0\r\n\r\n",
            b"5 \r\nhello\r\n0\r\n\r\n",
            b"\r\n",
            b";ext\r\n",
            b"5\nhello\r\n0\r\n\r\n",
            b"5\r\nhello\n0\r\n\r\n",
            b"5\r\nhelloX\r\n0\r\n\r\n",
            b"5\r\nhello\r\n0\r\n\n",
            b"g\r\n",
            b"5;a\x01b\r\nhello\r\n",
            b"5;a\nb\r\nhello\r\n",
            b"5;a\x7f\r\nhello\r\n",
            b"5\r\nhello\r\n0\r\n folded: x\r\n\r\n",
            b"5\r\nhello\r\n0\r\nno colon\r\n\r\n",
            b"5\r\nhello\r\n0\r\n: empty name\r\n\r\n",
            b"5\r\nhello\r\n0\r\nname : space\r\n\r\n",
            b"5\r\nhello\r\n0\r\nx: a\x00b\r\n\r\n",
            b"5\r\nhello\r\n0\r\nx: a\nb\r\n\r\n",
            b"5\r\nhello\r\n0\r\nx: a\rb\r\n\r\n",
            // over 64 bits: 17 significant digits (leading zeros are not)
            b"10000000000000000\r\n",
        ] {
            let (_, st, _) = whole(b, BODY_MAX);
            assert_eq!(st, Chunk::Bad(400), "{:?}", String::from_utf8_lossy(b));
            for k in 1..b.len() {
                assert_eq!(pieces(b, BODY_MAX, k, 1).1, Chunk::Bad(400));
            }
        }
        // leading zeros are fine within the line's bound; past it, 400
        let mut z = vec![b'0'; 100];
        z.extend_from_slice(b"5\r\nhello\r\n0\r\n\r\n");
        assert_eq!(whole(&z, BODY_MAX).1, Chunk::Done);
        let mut z = vec![b'0'; CHUNK_LINE_MAX + 1];
        z.extend_from_slice(b"\r\n\r\n");
        assert_eq!(whole(&z, BODY_MAX).1, Chunk::Bad(400));
        // an extension as long as the line's bound is read, one byte longer is not
        for (n, st) in [(CHUNK_LINE_MAX - 2, Chunk::Done), (CHUNK_LINE_MAX - 1, Chunk::Bad(400))] {
            let mut e = b"1;".to_vec();
            e.extend(vec![b'e'; n]);
            e.extend_from_slice(b"\r\nx\r\n0\r\n\r\n");
            assert_eq!(whole(&e, BODY_MAX).1, st, "ext of {n}");
        }
        // 16 significant digits fit 64 bits: the size is too large (413), not crooked
        assert_eq!(whole(b"ffffffffffffffff\r\n", BODY_MAX).1, Chunk::Bad(413));
    }

    #[test]
    fn over_the_bound_is_413_as_soon_as_a_size_says_so() {
        // 10 bytes at most: the second size takes it to 11 — 413 at that size line, its bytes unread
        let b = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let (n, st, out) = whole(b, 10);
        assert_eq!((st, &out[..]), (Chunk::Bad(413), &b"hello"[..]));
        assert_eq!(n, 12, "refused at the end of the size (its CR), before its body");
        assert_eq!(whole(b, 11).1, Chunk::Done);
        for k in 1..b.len() {
            assert_eq!(pieces(b, 10, k, 3).1, Chunk::Bad(413));
        }
        // exactly the bound is fine
        let mut ten = format!("{:x}\r\n", BODY_MAX).into_bytes();
        ten.extend(vec![1u8; BODY_MAX]);
        ten.extend_from_slice(b"\r\n0\r\n\r\n");
        let (_, st, out) = whole(&ten, BODY_MAX);
        assert_eq!((st, out.len()), (Chunk::Done, BODY_MAX));
        let over = format!("1\r\nx\r\n{:x}\r\n", BODY_MAX).into_bytes();
        assert_eq!(whole(&over, BODY_MAX).1, Chunk::Bad(413));
    }

    #[test]
    fn framing_and_trailers_are_bounded() {
        // 1-byte chunks: 5 bytes of framing each
        let mut b = Vec::new();
        for _ in 0..100 {
            b.extend_from_slice(b"1\r\nx\r\n");
        }
        b.extend_from_slice(b"0\r\n\r\n");
        let mut d = Chunked::bounded(BODY_MAX, 505, TRAILER_MAX);
        assert_eq!(d.feed(&b, &mut Vec::new(), usize::MAX).1, Chunk::Done);
        let mut d = Chunked::bounded(BODY_MAX, 504, TRAILER_MAX);
        assert_eq!(d.feed(&b, &mut Vec::new(), usize::MAX).1, Chunk::Bad(400));
        // trailers: up to TRAILER_MAX (the blank line that ends them counted), then 431
        let mut t = b"0\r\n".to_vec();
        let line = b"x-trailer: 0123456789abcdef0123456789abcdef0123456789\r\n";
        while t.len() - 3 + line.len() + 2 <= TRAILER_MAX {
            t.extend_from_slice(line);
        }
        let fill = TRAILER_MAX - (t.len() - 3) - 6;
        t.extend_from_slice(format!("y:{}\r\n", "v".repeat(fill)).as_bytes());
        t.extend_from_slice(b"\r\n");
        assert_eq!(t.len() - 3, TRAILER_MAX);
        assert_eq!(whole(&t, BODY_MAX).1, Chunk::Done);
        t.insert(t.len() - 4, b'v');
        assert_eq!(whole(&t, BODY_MAX).1, Chunk::Bad(431));
        // a refusal stays: nothing more is taken
        let mut d = Chunked::new(BODY_MAX);
        assert_eq!(d.feed(b"x", &mut Vec::new(), 10), (1, Chunk::Bad(400)));
        assert_eq!(d.feed(b"0\r\n\r\n", &mut Vec::new(), 10), (0, Chunk::Bad(400)));
        assert_eq!(d.feed(b"", &mut Vec::new(), 10), (0, Chunk::Bad(400)));
    }
}

#[cfg(test)]
mod parse_from_tests {
    use super::*;

    #[test]
    fn a_head_parsed_as_it_grows_is_the_head_parsed_whole() {
        let req = b"POST /x HTTP/1.1\r\nHost: a.spark.test\r\nContent-Length: 3\r\n\r\nabc";
        let mut scanned = 0;
        for n in 0..req.len() {
            let p = parse_from(&req[..n], &mut scanned);
            assert_eq!(p, parse(&req[..n]), "at {n}");
            if let Parse::Need = p {
                assert_eq!(scanned, n);
            }
        }
        // the end split across calls in every way
        let head_len = req.len() - 3;
        for cut in head_len - 4..head_len {
            let mut scanned = 0;
            assert_eq!(parse_from(&req[..cut], &mut scanned), Parse::Need);
            assert_eq!(parse_from(&req[..], &mut scanned), parse(&req[..]));
            assert_eq!(scanned, 0);
        }
        // no end within the header block: 431, as parse
        let long = [b'a'; HEAD_MAX + 10];
        let mut scanned = 0;
        assert_eq!(parse_from(&long[..HEAD_MAX - 1], &mut scanned), Parse::Need);
        assert_eq!(parse_from(&long[..], &mut scanned), Parse::Bad(431));
    }
}

#[cfg(test)]
mod open_tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec::Vec;

    fn fields(v: &[u8]) -> Vec<String> {
        core::str::from_utf8(v).unwrap().split("\r\n").map(|l| l.to_ascii_lowercase()).collect()
    }

    /// An answer of unknown length: chunked to HTTP/1.1, to the connection's end to
    /// HTTP/1.0; never a length; the app's own framing fields dropped; no framing without a body.
    #[test]
    fn an_open_answer_is_chunked_with_no_length() {
        let app = [("Content-Type".to_string(), "text/event-stream".to_string()), ("Content-Length".to_string(), "5".to_string()), ("Transfer-Encoding".to_string(), "gzip".to_string()), ("Cache-Control".to_string(), "no-cache".to_string()), ("x-bad".to_string(), "a\r\nb".to_string())];
        let (h, body) = response_head_open(200, &app, true, false, true);
        assert!(body);
        let f = fields(&h);
        assert_eq!(f[0], "http/1.1 200 ok");
        assert!(f.contains(&"transfer-encoding: chunked".to_string()) && f.contains(&"connection: keep-alive".to_string()), "{f:?}");
        assert!(f.contains(&"content-type: text/event-stream".to_string()) && f.contains(&"cache-control: no-cache".to_string()));
        assert!(!f.iter().any(|l| l.starts_with("content-length") || l.starts_with("x-bad") || l.contains("gzip")), "{f:?}");
        assert!(h.ends_with(b"\r\n\r\n"));
        // HTTP/1.0: no chunks, the end of the body is the connection's
        let (h, body) = response_head_open(200, &app, true, false, false);
        let f = fields(&h);
        assert!(body && f.contains(&"connection: close".to_string()) && !f.iter().any(|l| l.starts_with("transfer-encoding") || l.starts_with("content-length")), "{f:?}");
        // no body: no framing, the connection may go on
        for (st, head_only) in [(204, false), (304, false), (200, true)] {
            let (h, body) = response_head_open(st, &app, true, head_only, true);
            let f = fields(&h);
            assert!(!body && f.contains(&"connection: keep-alive".to_string()) && !f.iter().any(|l| l.starts_with("transfer-encoding") || l.starts_with("content-length")), "{st}: {f:?}");
        }
        assert!(fields(&response_head_open(42, &[], false, false, true).0)[0].starts_with("http/1.1 500"));
    }

    /// The chunks the edge writes are what a chunked reader (the edge's own, as a client's) reads
    /// back: every piece in order, then the end.
    #[test]
    fn chunks_read_back_whole() {
        let pieces: [&[u8]; 4] = [b"data: one\n\n", &[0xab; 4095], b"x", &[7u8; 70_000]];
        let mut wire = Vec::new();
        for p in pieces {
            wire.extend_from_slice(&chunk_prefix(p.len()));
            wire.extend_from_slice(p);
            wire.extend_from_slice(CHUNK_END);
        }
        wire.extend_from_slice(LAST_CHUNK);
        assert_eq!(&chunk_prefix(4095)[..], b"fff\r\n");
        let mut dec = Chunked::new(1 << 20);
        let mut out = Vec::new();
        let (n, st) = dec.feed(&wire, &mut out, usize::MAX);
        assert_eq!((n, st), (wire.len(), Chunk::Done));
        assert_eq!(out, pieces.concat());
    }
}

// Kani proofs of the parser and the chunked decoder (`cargo kani`, not built otherwise).
#[cfg(kani)]
#[path = "http_kani.rs"]
mod kani_proofs;
