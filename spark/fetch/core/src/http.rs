// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! HTTP/1.1 for the client: the request head we send and an incremental parser of the answer
//! (head by `httparse`, body by Content-Length, chunked or to the end of the connection). One
//! request per connection (`Connection: close`). Nothing here trusts the server: every length is
//! bounded, every malformed byte is an error, never a panic.

use alloc::{format, string::String, vec::Vec};
use spark_proto::RespHead;
use url::Url;

/// Header block of an answer, interim (1xx) heads and trailers included.
pub const HEAD_MAX: usize = 64 * 1024;
/// A chunk-size line (with its extensions).
const CHUNK_LINE_MAX: usize = 4096;
/// 1xx answers skipped before the final one.
const INTERIM_MAX: u32 = 16;

/// What the guest's head may not carry (the gateway's `HOP_BY_HOP`): we write them ourselves.
pub const HOP_BY_HOP: &[&str] = &["host", "content-length", "connection", "transfer-encoding", "keep-alive", "upgrade", "te"];

pub const METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

pub fn is_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// A header value we may send: no CR, LF, NUL or other control character (tab allowed).
pub fn value_ok(s: &str) -> bool {
    s.bytes().all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

/// Standard base64 (for the `user:password` of a URL, as ureq sends it).
fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for c in input.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

/// The request head. `headers` are the guest's, already without hop-by-hop fields and checked
/// ([`is_token`], [`value_ok`]); `extra` are ours (`X-Uno-Spark`).
pub fn request_head(method: &str, url: &Url, headers: &[(String, String)], extra: &[(String, String)], body_len: usize, user_agent: &str) -> Vec<u8> {
    let mut path = String::from(url.path());
    if let Some(q) = url.query() {
        path.push('?');
        path.push_str(q);
    }
    head_with_target(method, &path, url, headers, extra, body_len, user_agent)
}

/// The same request in absolute form (`GET http://host/path`), as a plain-http request goes to
/// a proxy (an exit address).
pub fn request_head_absolute(method: &str, url: &Url, headers: &[(String, String)], extra: &[(String, String)], body_len: usize, user_agent: &str) -> Vec<u8> {
    let mut target = format!("{}://{}", url.scheme(), url.host_str().unwrap_or(""));
    if let Some(p) = url.port() {
        target.push_str(&format!(":{p}"));
    }
    target.push_str(url.path());
    if let Some(q) = url.query() {
        target.push('?');
        target.push_str(q);
    }
    head_with_target(method, &target, url, headers, extra, body_len, user_agent)
}

/// `host:port` of a URL for `CONNECT` (an IPv6 literal in brackets, as the URL has it).
pub fn authority(url: &Url, port: u16) -> String {
    format!("{}:{port}", url.host_str().unwrap_or(""))
}

fn head_with_target(method: &str, path: &str, url: &Url, headers: &[(String, String)], extra: &[(String, String)], body_len: usize, user_agent: &str) -> Vec<u8> {
    let host = url.host_str().unwrap_or("");
    let host = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => String::from(host),
    };
    let has = |n: &str| headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(n));
    let mut h = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
    if !has("user-agent") {
        h.push_str(&format!("User-Agent: {user_agent}\r\n"));
    }
    if !has("accept") {
        h.push_str("Accept: */*\r\n");
    }
    if !has("authorization") && (!url.username().is_empty() || url.password().is_some()) {
        let cred = format!("{}:{}", url.username(), url.password().unwrap_or(""));
        h.push_str(&format!("Authorization: Basic {}\r\n", base64(cred.as_bytes())));
    }
    for (k, v) in headers.iter().chain(extra) {
        h.push_str(k);
        h.push_str(": ");
        h.push_str(v);
        h.push_str("\r\n");
    }
    if body_len > 0 || matches!(method, "POST" | "PUT" | "PATCH") {
        h.push_str(&format!("Content-Length: {body_len}\r\n"));
    }
    h.push_str("Connection: close\r\n\r\n");
    h.into_bytes()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadResp {
    /// Not an HTTP/1.x answer (status line, header syntax).
    Syntax,
    HeadTooLarge,
    /// More header fields than a head may carry (`spark_proto::MAX_PAIRS`).
    TooManyHeaders,
    /// Content-Length that is not a number, or two different ones.
    Length,
    Chunk,
    /// More body than allowed.
    BodyTooLarge,
    /// The connection ended before the answer did.
    Truncated,
    /// 101 or more than `INTERIM_MAX` 1xx answers.
    Interim,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Body {
    None,
    Length(u64),
    Chunked,
    ToClose,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chunk {
    Size,
    Data(u64),
    DataEnd,
    Trailers,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// More bytes needed.
    Need,
    /// The head is in ([`RespParser::head`]); the body may still come.
    Head,
    /// The whole answer is in.
    Done,
}

/// The answer, as its bytes come.
pub struct RespParser {
    raw: Vec<u8>,
    head: Option<RespHead>,
    body: Vec<u8>,
    mode: Body,
    chunk: Chunk,
    trailer_bytes: usize,
    head_bytes: usize,
    interim: u32,
    max_body: usize,
    /// The request was HEAD: the answer has no body whatever it says.
    head_req: bool,
    done: bool,
    /// The body is taken as it comes ([`RespParser::take_body`]): no buffer of its whole length.
    streamed: bool,
}

impl RespParser {
    pub fn new(max_body: usize, head_req: bool) -> Self {
        RespParser {
            raw: Vec::new(),
            head: None,
            body: Vec::new(),
            mode: Body::None,
            chunk: Chunk::Size,
            trailer_bytes: 0,
            head_bytes: 0,
            interim: 0,
            max_body,
            head_req,
            done: false,
            streamed: false,
        }
    }

    /// A parser whose body the caller takes as it comes ([`RespParser::take_body`]); `max_body`
    /// still bounds the body over all it takes.
    pub fn streamed(max_body: usize, head_req: bool) -> Self {
        RespParser { streamed: true, ..RespParser::new(max_body, head_req) }
    }

    /// The body bytes decoded so far and not yet taken.
    pub fn pending(&self) -> usize {
        self.body.len()
    }

    /// The body decoded so far, taken: what remains of the limit shrinks by as much.
    pub fn take_body(&mut self) -> Vec<u8> {
        let b = core::mem::take(&mut self.body);
        self.max_body -= b.len();
        b
    }

    /// Body bytes held so far.
    pub fn body_len(&self) -> usize {
        self.body.len() + self.raw.len()
    }

    /// Bytes its buffers take (capacity: a body grown by doubling holds up to twice its length).
    pub fn held(&self) -> usize {
        self.body.capacity() + self.raw.capacity()
    }

    pub fn head(&self) -> Option<&RespHead> {
        self.head.as_ref()
    }

    /// The head and the body (once [`Progress::Done`]).
    pub fn take(&mut self) -> (RespHead, Vec<u8>) {
        (self.head.take().unwrap_or(RespHead { status: 0, headers: Vec::new() }), core::mem::take(&mut self.body))
    }

    /// Bytes from the server.
    pub fn feed(&mut self, data: &[u8]) -> Result<Progress, BadResp> {
        if self.done {
            return Ok(Progress::Done); // what follows a whole answer is ignored
        }
        // body bytes of a known length go straight to the body
        if self.head.is_some() && self.raw.is_empty() {
            if let Body::Length(_) | Body::ToClose = self.mode {
                return self.body_bytes(data);
            }
        }
        self.raw.extend_from_slice(data);
        self.run()
    }

    /// The connection ended; `clean` — with TLS close_notify, or plain TCP FIN.
    pub fn eof(&mut self, clean: bool) -> Result<Progress, BadResp> {
        if self.done {
            return Ok(Progress::Done);
        }
        if self.head.is_some() && self.mode == Body::ToClose && clean {
            self.done = true;
            return Ok(Progress::Done);
        }
        Err(BadResp::Truncated)
    }

    fn body_bytes(&mut self, data: &[u8]) -> Result<Progress, BadResp> {
        match self.mode {
            Body::Length(left) => {
                let n = (left as usize).min(data.len());
                self.push_body(&data[..n])?;
                let left = left - n as u64;
                self.mode = Body::Length(left);
                if left == 0 {
                    self.done = true;
                    return Ok(Progress::Done);
                }
                Ok(Progress::Head)
            }
            Body::ToClose => {
                self.push_body(data)?;
                Ok(Progress::Head)
            }
            _ => Ok(Progress::Head),
        }
    }

    fn push_body(&mut self, data: &[u8]) -> Result<(), BadResp> {
        if self.body.len() + data.len() > self.max_body {
            return Err(BadResp::BodyTooLarge);
        }
        self.body.extend_from_slice(data);
        Ok(())
    }

    fn run(&mut self) -> Result<Progress, BadResp> {
        while self.head.is_none() {
            let mut fields = [httparse::EMPTY_HEADER; spark_proto::MAX_PAIRS + 1];
            let mut r = httparse::Response::new(&mut fields);
            let n = match r.parse(&self.raw) {
                Ok(httparse::Status::Complete(n)) => n,
                Ok(httparse::Status::Partial) => {
                    if self.head_bytes + self.raw.len() > HEAD_MAX {
                        return Err(BadResp::HeadTooLarge);
                    }
                    return Ok(Progress::Need);
                }
                Err(httparse::Error::TooManyHeaders) => return Err(BadResp::TooManyHeaders),
                Err(_) => return Err(BadResp::Syntax),
            };
            self.head_bytes += n;
            if self.head_bytes > HEAD_MAX {
                return Err(BadResp::HeadTooLarge);
            }
            let status = r.code.ok_or(BadResp::Syntax)?;
            if !(100..=999).contains(&status) {
                return Err(BadResp::Syntax);
            }
            if (100..200).contains(&status) {
                self.interim += 1;
                if status == 101 || self.interim > INTERIM_MAX {
                    return Err(BadResp::Interim);
                }
                self.raw.drain(..n);
                continue;
            }
            let mut headers = Vec::with_capacity(r.headers.len());
            let (mut len, mut te) = (None::<u64>, None::<bool>);
            for f in r.headers.iter() {
                let name = f.name.to_ascii_lowercase();
                // a value that is not text is left out, as ureq leaves it out (`Header::value`)
                let Ok(v) = core::str::from_utf8(f.value) else { continue };
                let v = v.trim();
                if name == "content-length" {
                    for part in v.split(',') {
                        let part = part.trim();
                        if part.is_empty() || part.len() > 19 || !part.bytes().all(|b| b.is_ascii_digit()) {
                            return Err(BadResp::Length);
                        }
                        let x: u64 = part.parse().map_err(|_| BadResp::Length)?;
                        if len.is_some_and(|l| l != x) {
                            return Err(BadResp::Length);
                        }
                        len = Some(x);
                    }
                } else if name == "transfer-encoding" {
                    // the last coding decides: chunked, or the body runs to the end
                    let last = v.rsplit(',').next().unwrap_or("").trim();
                    te = Some(last.eq_ignore_ascii_case("chunked"));
                }
                headers.push((name, String::from(v)));
            }
            self.raw.drain(..n);
            self.mode = if self.head_req || status == 204 || status == 304 {
                Body::None
            } else if let Some(chunked) = te {
                if chunked {
                    Body::Chunked
                } else {
                    Body::ToClose
                }
            } else if let Some(l) = len {
                if l > self.max_body as u64 {
                    return Err(BadResp::BodyTooLarge);
                }
                // one buffer of the body's length (counted as held from now), not one grown by
                // doubling; a streamed body is taken as it comes, never held whole
                if !self.streamed {
                    self.body.reserve_exact(l as usize);
                }
                Body::Length(l)
            } else {
                Body::ToClose
            };
            self.head = Some(RespHead { status, headers });
            match self.mode {
                Body::None | Body::Length(0) => {
                    self.done = true;
                    return Ok(Progress::Done);
                }
                Body::Length(_) | Body::ToClose => {
                    let rest = core::mem::take(&mut self.raw);
                    return self.body_bytes(&rest);
                }
                Body::Chunked => {}
            }
        }
        if self.mode == Body::Chunked {
            return self.chunks();
        }
        Ok(Progress::Head)
    }

    fn chunks(&mut self) -> Result<Progress, BadResp> {
        let mut at = 0;
        let r = loop {
            let rest = &self.raw[at..];
            match self.chunk {
                Chunk::Size => {
                    let Some(nl) = rest.iter().take(CHUNK_LINE_MAX).position(|&b| b == b'\n') else {
                        if rest.len() >= CHUNK_LINE_MAX {
                            break Err(BadResp::Chunk);
                        }
                        break Ok(Progress::Head);
                    };
                    let line = &rest[..nl];
                    let line = line.strip_suffix(b"\r").unwrap_or(line);
                    let hex = line.split(|&b| b == b';').next().unwrap_or(b"");
                    let hex = trim(hex);
                    if hex.is_empty() || hex.len() > 15 {
                        break Err(BadResp::Chunk);
                    }
                    let mut n = 0u64;
                    let mut bad = false;
                    for &b in hex {
                        let d = match b {
                            b'0'..=b'9' => b - b'0',
                            b'a'..=b'f' => b - b'a' + 10,
                            b'A'..=b'F' => b - b'A' + 10,
                            _ => {
                                bad = true;
                                break;
                            }
                        };
                        n = n * 16 + d as u64;
                    }
                    if bad {
                        break Err(BadResp::Chunk);
                    }
                    at += nl + 1;
                    if n == 0 {
                        self.chunk = Chunk::Trailers;
                    } else {
                        if self.body.len() as u64 + n > self.max_body as u64 {
                            break Err(BadResp::BodyTooLarge);
                        }
                        self.chunk = Chunk::Data(n);
                    }
                }
                Chunk::Data(n) => {
                    if rest.is_empty() {
                        break Ok(Progress::Head);
                    }
                    let k = (n as usize).min(rest.len());
                    if let Err(e) = push(&mut self.body, &rest[..k], self.max_body) {
                        break Err(e);
                    }
                    at += k;
                    self.chunk = if n as usize == k { Chunk::DataEnd } else { Chunk::Data(n - k as u64) };
                }
                Chunk::DataEnd => {
                    if rest.starts_with(b"\r\n") {
                        at += 2;
                    } else if rest.starts_with(b"\n") {
                        at += 1;
                    } else if rest.is_empty() || rest == b"\r" {
                        break Ok(Progress::Head);
                    } else {
                        break Err(BadResp::Chunk);
                    }
                    self.chunk = Chunk::Size;
                }
                Chunk::Trailers => {
                    let Some(nl) = rest.iter().position(|&b| b == b'\n') else {
                        if self.trailer_bytes + rest.len() > HEAD_MAX {
                            break Err(BadResp::HeadTooLarge);
                        }
                        break Ok(Progress::Head);
                    };
                    self.trailer_bytes += nl + 1;
                    if self.trailer_bytes > HEAD_MAX {
                        break Err(BadResp::HeadTooLarge);
                    }
                    let line = &rest[..nl];
                    at += nl + 1;
                    if line.is_empty() || line == b"\r" {
                        self.done = true;
                        break Ok(Progress::Done);
                    }
                }
            }
        };
        self.raw.drain(..at.min(self.raw.len()));
        r
    }
}

fn push(body: &mut Vec<u8>, data: &[u8], max: usize) -> Result<(), BadResp> {
    if body.len() + data.len() > max {
        return Err(BadResp::BodyTooLarge);
    }
    body.extend_from_slice(data);
    Ok(())
}

fn trim(mut b: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = b {
        b = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = b {
        b = rest;
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn all(bytes: &[u8], max: usize, step: usize) -> Result<(RespHead, Vec<u8>), BadResp> {
        let mut p = RespParser::new(max, false);
        for c in bytes.chunks(step.max(1)) {
            if p.feed(c)? == Progress::Done {
                return Ok(p.take());
            }
        }
        match p.eof(true)? {
            Progress::Done => Ok(p.take()),
            _ => Err(BadResp::Truncated),
        }
    }

    /// A streamed body taken as it comes is the same body, the limit holds over all of it, and a
    /// body by Content-Length is not given a buffer of its whole length up front.
    #[test]
    fn a_streamed_body_is_taken_as_it_comes() {
        let sse = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/event-stream\r\n\r\n9\r\ndata: a\n\n\r\n9\r\ndata: b\n\n\r\n0\r\n\r\n";
        for step in [1, 7, 1000] {
            let mut p = RespParser::streamed(100, false);
            let (mut got, mut takes) = (Vec::new(), 0);
            let mut done = false;
            for c in sse.chunks(step) {
                done = p.feed(c).unwrap() == Progress::Done;
                if p.pending() > 0 {
                    got.extend(p.take_body());
                    takes += 1;
                }
            }
            assert!(done);
            let (h, rest) = p.take();
            got.extend(rest);
            assert_eq!((h.status, &got[..]), (200, &b"data: a\n\ndata: b\n\n"[..]));
            assert!(takes >= 2 || step == 1000, "in pieces: {takes}");
        }
        // the limit counts what was taken: 18 bytes over two takes against 17
        let mut p = RespParser::streamed(17, false);
        let cut = sse.len() - 19; // the end of the first chunk
        assert_eq!(p.feed(&sse[..cut]), Ok(Progress::Head));
        assert_eq!(p.take_body(), b"data: a\n\n");
        assert_eq!(p.feed(&sse[cut..]), Err(BadResp::BodyTooLarge));
        let mut p = RespParser::streamed(1 << 30, false);
        assert_eq!(p.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000000\r\n\r\nab"), Ok(Progress::Head));
        assert!(p.held() < 1 << 20, "no buffer of the whole length: {}", p.held());
        assert_eq!(p.take_body(), b"ab");
        // the end of the connection in the middle: truncated, as for a whole body
        let mut p = RespParser::streamed(100, false);
        assert_eq!(p.feed(&sse[..sse.len() - 5]), Ok(Progress::Head));
        assert_eq!(p.eof(false), Err(BadResp::Truncated));
    }

    #[test]
    fn lengths_chunks_and_close() {
        for step in [1, 3, 1000] {
            let (h, b) = all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-A: 1\r\n\r\nhelloEXTRA", 100, step).unwrap();
            assert_eq!((h.status, &b[..]), (200, &b"hello"[..]));
            assert_eq!(h.headers, vec![("content-length".into(), "5".into()), ("x-a".into(), "1".into())]);
            let (_, b) = all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;x=y\r\nhello\r\n6\r\n world\r\n0\r\nT: 1\r\n\r\n", 100, step).unwrap();
            assert_eq!(b, b"hello world");
            let (_, b) = all(b"HTTP/1.0 200 OK\r\n\r\nto the end", 100, step).unwrap();
            assert_eq!(b, b"to the end");
            let (h, b) = all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n", 100, step).unwrap();
            assert_eq!((h.status, b.len()), (204, 0));
        }
    }

    #[test]
    fn hostile_answers_are_errors() {
        assert_eq!(all(b"HTTX/1.1 200 OK\r\n\r\n", 100, 1).err(), Some(BadResp::Syntax));
        assert_eq!(all(b"garbage\r\n\r\n", 100, 7).err(), Some(BadResp::Syntax));
        assert_eq!(all(b"HTTP/1.1 2000 OK\r\n\r\n", 100, 7).err(), Some(BadResp::Syntax));
        assert_eq!(all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!", 100, 5).err(), Some(BadResp::Length));
        assert_eq!(all(b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n", 100, 5).err(), Some(BadResp::Length));
        assert_eq!(all(b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999\r\n\r\n", 100, 5).err(), Some(BadResp::Length));
        assert_eq!(all(b"HTTP/1.1 200 OK\r\nContent-Length: 101\r\n\r\n", 100, 5).err(), Some(BadResp::BodyTooLarge));
        assert_eq!(all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort", 100, 5).err(), Some(BadResp::Truncated));
        let te = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        for bad in [&b"zz\r\nhi\r\n0\r\n\r\n"[..], b"fffffffffffffffff\r\n", b"5\r\nhelloXX0\r\n\r\n", b"-1\r\n", b"\r\n"] {
            let r = all(&[&te[..], bad].concat(), 100, 3);
            assert_eq!(r.err(), Some(BadResp::Chunk), "{:?}", core::str::from_utf8(bad));
        }
        assert_eq!(all(&[&te[..], b"ffffff\r\n"].concat(), 100, 3).err(), Some(BadResp::BodyTooLarge));
        assert_eq!(all(&[&te[..], b"5\r\nhel"].concat(), 100, 3).err(), Some(BadResp::Truncated));
        let mut huge = b"HTTP/1.1 200 OK\r\n".to_vec();
        while huge.len() < HEAD_MAX + 10 {
            huge.extend_from_slice(b"X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
        }
        let r = all(&huge, 100, 4096);
        assert!(matches!(r.as_ref().err(), Some(BadResp::HeadTooLarge | BadResp::TooManyHeaders)), "{r:?}");
        let mut one = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
        one.resize(HEAD_MAX + 100, b'a');
        assert_eq!(all(&one, 100, 4096).err(), Some(BadResp::HeadTooLarge));
        let mut many = b"HTTP/1.1 200 OK\r\n".to_vec();
        for i in 0..300 {
            many.extend_from_slice(format!("X-{i}: 1\r\n").as_bytes());
        }
        many.extend_from_slice(b"\r\n");
        assert_eq!(all(&many, 100, 4096).err(), Some(BadResp::TooManyHeaders));
        assert_eq!(all(b"HTTP/1.1 101 Switching\r\n\r\n", 100, 4096).err(), Some(BadResp::Interim));
        assert_eq!(all(&b"HTTP/1.1 100 Continue\r\n\r\n".repeat(20), 100, 4096).err(), Some(BadResp::Interim));
    }

    #[test]
    fn a_head_answer_has_no_body_and_close_needs_a_clean_end() {
        let mut p = RespParser::new(100, true);
        assert_eq!(p.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n"), Ok(Progress::Done));
        let mut p = RespParser::new(100, false);
        assert_eq!(p.feed(b"HTTP/1.1 200 OK\r\n\r\nabc"), Ok(Progress::Head));
        assert_eq!(p.eof(false), Err(BadResp::Truncated), "TCP closed without close_notify");
    }

    #[test]
    fn random_bytes_never_panic() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let seeds: [&[u8]; 3] = [b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", b"HTTP/1.1 301 M\r\nLocation: /x\r\n\r\n"];
        for n in 0..30_000u32 {
            let mut b = seeds[(n % 3) as usize].to_vec();
            for _ in 0..(n % 9) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let i = (x as usize) % (b.len() + 1);
                match x % 4 {
                    0 => b.insert(i, (x >> 16) as u8),
                    1 if i < b.len() => b[i] = (x >> 24) as u8,
                    2 if i < b.len() => {
                        b.remove(i);
                    }
                    _ => b.truncate(i),
                }
            }
            let _ = all(&b, 64, 1 + (n as usize % 17));
        }
    }

    #[test]
    fn the_request_head() {
        let u = Url::parse("http://user:pa%20ss@Example.COM:8080/a/b?q=1#frag").unwrap();
        let h = request_head("POST", &u, &[("X-Y".into(), "z".into())], &[("X-Uno-Spark".into(), "app".into())], 3, "Uno-Spark/1");
        let h = String::from_utf8(h).unwrap();
        assert_eq!(
            h,
            "POST /a/b?q=1 HTTP/1.1\r\nHost: example.com:8080\r\nUser-Agent: Uno-Spark/1\r\nAccept: */*\r\nAuthorization: Basic dXNlcjpwYSUyMHNz\r\nX-Y: z\r\nX-Uno-Spark: app\r\nContent-Length: 3\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(base64(b"user:pa%20ss"), "dXNlcjpwYSUyMHNz");
        assert_eq!(base64(b"a"), "YQ==");
        assert!(is_token("X-Ok") && !is_token("X Bad") && !is_token(""));
        assert!(value_ok("a\tb") && !value_ok("a\r\nX: y") && !value_ok("a\0"));
    }
}
