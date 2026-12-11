// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Kani proofs for the edge's HTTP/1.1 entrance (B1, B2 in pub/overlay/VERIFICATION.md): the
//! request head parser and the chunked body decoder, the first code that reads a client's bytes
//! after TLS. Bounded model checking: every input within the sizes below, not samples. A child
//! module of `http` (http.rs: `#[path = "http_kani.rs"] mod kani_proofs`), so the decoder's own
//! counters can be read. Run from `edge/core` (a name without `--exact` runs every harness that
//! starts with it):
//!
//! ```text
//! cargo kani -Z stubbing --exact --harness http::kani_proofs::te_with_content_length_is_400
//! cargo kani -Z stubbing --exact --harness http::kani_proofs::te_in_http10_is_400
//! cargo kani -Z stubbing --harness http::kani_proofs::te_table_
//! cargo kani -Z stubbing --harness http::kani_proofs::frame_any_bytes_
//! cargo kani -Z stubbing --harness http::kani_proofs::parse_from_split_
//! cargo kani -Z stubbing --exact --harness http::kani_proofs::tchar_spec_is_tchar
//! cargo kani -Z stubbing --harness http::kani_proofs::chunked_limits_
//! cargo kani -Z stubbing --harness http::kani_proofs::chunked_split_
//! ```
//!
//! Sizes (a 4 GB machine): CBMC unrolls the string handling (`from_utf8`, `split`, `split_once`,
//! `trim`) for every symbolic byte, so the head parser is checked in parts. Framing
//! (`frame_any_bytes_N`, `parse_from_split_N`: any bytes up to N) with `parse_end` stubbed by a
//! function that checks what it is handed; the Transfer-Encoding decision (`te_refused`): the
//! CL+TE and HTTP/1.0+TE rules for any two values of up to 8 bytes, and the whole decision
//! against a byte-wise model of RFC 9112 §6.1 on 16 fixed value lists (`te_table_NN`; the
//! same model over any bytes, `te_refused_is_rfc9112`, did not fit: `split(',')` and `trim`
//! decode a char per symbolic byte). The field rules through the real `parse_end` (`smuggle_*`:
//! two Host, two Content-Length, CL with TE, TE in HTTP/1.0, a Host of only a port) run on fixed
//! request skeletons with the library string searches replaced by exact stubs (section «request
//! smuggling» below; round 1 without them did not fit: `split("\r\n")` is a two-way search whose
//! skip table forks on every symbolic byte). Which of them are verified, with which
//! `--unwindset`, is in the registry (formal/REGISTRY.toml, `kani.spark-edge-core.http_smuggling`).
//! The stubs (`-Z stubbing`) are named where they are used, each with why it is sound.

use alloc::vec::Vec;
use core::str::pattern::Searcher as _;

use super::*;

/// A request from a template: each `?` is any ASCII byte but CR and LF (the template's line
/// structure stays), every other byte is as written. Header names are as written: in round 1 each
/// lowercase letter was either case, and that alone keeps every `eq_ignore_ascii_case` branch of
/// `parse_end` open for CBMC on every line (no end in 30 min with all the stubs below, 32 GB).
/// What the case of a name can change is checked on its own instead: `parse_end` looks at a name
/// `k` only through `token(k)`, `k.eq_ignore_ascii_case(..)` and `k.to_ascii_lowercase()`, and
/// [`header_names_any_case`] proves all three the same for every case of the names here.
fn fill(t: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(t.len());
    for &c in t {
        let b = if c == b'?' {
            let b: u8 = kani::any();
            kani::assume(b != b'\r' && b != b'\n' && b < 0x80);
            b
        } else {
            c
        };
        v.push(b);
    }
    v
}

/// The names `parse_end` acts on, in any case: a token, equal ignoring case to exactly its own
/// lowercase spelling among them, and lowercased to it. So a request with them in any case is
/// read as the one with them in lowercase.
#[kani::proof]
#[kani::unwind(20)]
fn header_names_any_case() {
    const NAMES: [&str; 5] = ["host", "content-length", "transfer-encoding", "expect", "connection"];
    let mut n = 0;
    while n < NAMES.len() {
        let name = NAMES[n].as_bytes();
        let mut buf = [0u8; 17];
        let mut i = 0;
        while i < name.len() {
            buf[i] = if kani::any() { name[i].to_ascii_uppercase() } else { name[i] };
            i += 1;
        }
        // SAFETY: ASCII.
        let k = unsafe { core::str::from_utf8_unchecked(&buf[..name.len()]) };
        assert!(token(k));
        let mut m = 0;
        while m < NAMES.len() {
            assert!(k.eq_ignore_ascii_case(NAMES[m]) == (m == n));
            m += 1;
        }
        assert!(k.to_ascii_lowercase().as_bytes() == name);
        n += 1;
    }
}

// ---- B1: request smuggling, on fixed skeletons ----
//
// These reach the real `parse_end` on requests built from a template (`fill`): the line ends are
// the template's, the `?` bytes symbolic, the names as written (their case: `header_names_any_case`).
// What did not fit in round 1 (2026-12-11, no end in 600-900 s on 4 GB, nor in 2 h on 32 GB)
// was library code, not ours: the two-way substring search of `split("\r\n")` and `core::slice::memchr` (word-at-a-time, through
// `align_to`) branch on every symbolic byte, and the line bounds they give come out symbolic, so
// everything after them is unrolled over lengths. These are replaced here (`-Z stubbing`), each
// exact on what the harness gives it and checked where it is used:
//
// - `str::from_utf8` by [`from_utf8_ascii`]: the same answer on ASCII, which it asserts.
// - `core::slice::memchr::memchr`/`memrchr` (under `split(char)`, `split_once`, `rsplit_once`) by
//   plain scans [`memchr_naive`]/[`memrchr_naive`]: the definition of first/last occurrence;
//   the same function as core's on short slices (core's `memchr` is this scan below 16 bytes),
//   and [`memchr_stubs_are_memchr`] compares both with core's on any 20 bytes.
// - `StrSearcher::next_match` (the search under `split("\r\n")`) by [`crlf_next_match`]: it
//   answers with the template's next CRLF and asserts that the request's text has a CRLF exactly
//   there and none before it from where the search resumes — the leftmost match, which is what
//   core's two-way search returns (and [`crlf_stub_is_split`] runs the real `split` on every
//   template). Its resume point is kept in a static, set by the harness before each call to
//   `parse`/`parse_head`: `parse_end` has exactly one `split("\r\n")` (one searcher per call),
//   and the stub asserts it is asked about that text only.
// - `str::split_once`/`rsplit_once` (with `':'`) by [`split_once_ascii`]/[`rsplit_once_ascii`]:
//   a byte scan for the delimiter, which [`ascii_char`] asserts is an ASCII char.
// - `Vec::new` by [`vec_new_with_room`]: the same empty vector, with room (no reallocation).
// - and one of ours, `find_end` (proven on any bytes in kani.spark-edge-core.http_framing), by
//   [`find_end_template`]: the template's blank line, asserted to be the request's first one.

/// `str::from_utf8` on ASCII bytes (asserted, so the stub cannot hide a case it is wrong on).
fn from_utf8_ascii(v: &[u8]) -> Result<&str, core::str::Utf8Error> {
    let mut i = 0;
    while i < v.len() {
        assert!(v[i] < 0x80, "the from_utf8 stub is exact on ASCII only");
        i += 1;
    }
    // SAFETY: ASCII is UTF-8.
    Ok(unsafe { core::str::from_utf8_unchecked(v) })
}

/// `core::slice::memchr::memchr` as a plain scan: the first `x` in `text`.
fn memchr_naive(x: u8, text: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < text.len() {
        if text[i] == x {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// `core::slice::memchr::memrchr` as a plain scan: the last `x` in `text`.
fn memrchr_naive(x: u8, text: &[u8]) -> Option<usize> {
    let mut i = text.len();
    while i > 0 {
        i -= 1;
        if text[i] == x {
            return Some(i);
        }
    }
    None
}

/// The two scans are core's `memchr`/`memrchr` on any slice of up to 20 bytes (core's word-wise
/// paths start at 16) and any byte sought.
#[kani::proof]
#[kani::unwind(22)]
fn memchr_stubs_are_memchr() {
    let buf: [u8; 20] = kani::any();
    let (from, len): (usize, usize) = (kani::any(), kani::any());
    kani::assume(from <= 20 && len <= 20 - from);
    let t = &buf[from..from + len];
    let x: u8 = kani::any();
    assert!(core::slice::memchr::memchr(x, t) == memchr_naive(x, t));
    assert!(core::slice::memchr::memrchr(x, t) == memrchr_naive(x, t));
}

/// The delimiter of `split_once`/`rsplit_once` in `parse_end` is a char, always ASCII (`':'`):
/// asserted here, so the two stubs below cannot be used on anything else.
fn ascii_char<P>(p: P) -> u8 {
    assert!(core::any::type_name::<P>() == "char", "the split_once stubs are for a char delimiter");
    // SAFETY: P is char (asserted).
    let c: char = unsafe { core::mem::transmute_copy(&p) };
    core::mem::forget(p);
    assert!(c.is_ascii());
    c as u8
}

/// `str::split_once` with an ASCII char: at the first byte equal to it (in UTF-8 an ASCII byte is
/// only ever that char, so this is the first occurrence of the char).
fn split_once_ascii<'a, P: core::str::pattern::Pattern>(s: &'a str, delimiter: P) -> Option<(&'a str, &'a str)> {
    let c = ascii_char(delimiter);
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == c {
            // SAFETY: i and i + 1 are char boundaries (around an ASCII byte).
            return Some(unsafe { (s.get_unchecked(..i), s.get_unchecked(i + 1..)) });
        }
        i += 1;
    }
    None
}

/// `str::rsplit_once` with an ASCII char: at the last byte equal to it.
fn rsplit_once_ascii<'a, P: core::str::pattern::Pattern>(s: &'a str, delimiter: P) -> Option<(&'a str, &'a str)> {
    let c = ascii_char(delimiter);
    let b = s.as_bytes();
    let mut i = b.len();
    while i > 0 {
        i -= 1;
        if b[i] == c {
            // SAFETY: i and i + 1 are char boundaries (around an ASCII byte).
            return Some(unsafe { (s.get_unchecked(..i), s.get_unchecked(i + 1..)) });
        }
    }
    None
}

/// `Vec::new` in the smuggling harnesses: the same empty vector with room for 8 elements
/// (capacity is not observable by `parse_end`), so the header list and the Transfer-Encoding list
/// never reallocate in the model — each reallocation is a new heap object CBMC has to track.
fn vec_new_with_room<T>() -> Vec<T> {
    Vec::with_capacity(8)
}

/// What [`crlf_next_match`] knows: the template, where the request's head text starts, and where
/// the search resumes.
static mut SPLIT_TEMPLATE: &[u8] = b"";
static mut SPLIT_TEXT: usize = 0;
static mut SPLIT_FROM: usize = 0;

/// Before each `parse`/`parse_head` of `r` (built from template `t`): a fresh search.
fn split_on(t: &'static [u8], r: &[u8]) {
    // SAFETY: Kani runs one thread.
    unsafe {
        SPLIT_TEMPLATE = t;
        SPLIT_TEXT = r.as_ptr() as usize;
        SPLIT_FROM = 0;
    }
}

/// `<StrSearcher as Searcher>::next_match` for `split("\r\n")` over a head built from the
/// template: the next CRLF of the template from where the last match ended (`None` past the last
/// one), asserting that the text has that CRLF and no other one in between — so the answer is the
/// leftmost match, the real search's answer.
// (the lifetimes bounded so they are early-bound generics, as the stubbed impl's are)
fn crlf_next_match<'a: 'a, 'b: 'b>(s: &mut core::str::pattern::StrSearcher<'a, 'b>) -> Option<(usize, usize)> {
    let h = s.haystack().as_bytes();
    // SAFETY: Kani runs one thread.
    let (t, text, from) = unsafe { (SPLIT_TEMPLATE, SPLIT_TEXT, SPLIT_FROM) };
    // the head's text: the template less its final blank line
    let n = t.len() - 4;
    assert!(h.as_ptr() as usize == text && h.len() == n, "the split stub is for the harness's head only");
    let mut i = from;
    while i + 1 < n && !(t[i] == b'\r' && t[i + 1] == b'\n') {
        i += 1;
    }
    let mut j = from;
    while j < i.min(n - 1) {
        assert!(!(h[j] == b'\r' && h[j + 1] == b'\n'), "a CRLF the template does not have");
        j += 1;
    }
    if i + 1 < n {
        assert!(h[i] == b'\r' && h[i + 1] == b'\n');
        // SAFETY: Kani runs one thread.
        unsafe { SPLIT_FROM = i + 2 };
        Some((i, i + 2))
    } else {
        // SAFETY: Kani runs one thread.
        unsafe { SPLIT_FROM = n };
        None
    }
}

/// `find_end` (ours: where the head ends, proven on any bytes up to 32 in
/// kani.spark-edge-core.http_framing) for the request built from the template: the template's
/// first blank line, asserting the request has it there and none before it — so the answer is
/// `find_end`'s own. Without it the end of the head comes out symbolic (CBMC cannot tell that
/// the `?` bytes are not CR or LF without the solver), and so do the head's length and every
/// loop over it.
fn find_end_template(b: &[u8]) -> Option<usize> {
    // SAFETY: Kani runs one thread.
    let (t, text) = unsafe { (SPLIT_TEMPLATE, SPLIT_TEXT) };
    assert!(b.as_ptr() as usize == text && b.len() == t.len(), "the find_end stub is for the harness's request only");
    let mut e = 0;
    while !(t[e] == b'\r' && t[e + 1] == b'\n' && t[e + 2] == b'\r' && t[e + 3] == b'\n') {
        e += 1;
    }
    let mut j = 0;
    while j < e {
        assert!(!(b[j] == b'\r' && b[j + 1] == b'\n' && b[j + 2] == b'\r' && b[j + 3] == b'\n'), "a blank line the template does not have");
        j += 1;
    }
    assert!(b[e] == b'\r' && b[e + 1] == b'\n' && b[e + 2] == b'\r' && b[e + 3] == b'\n');
    Some(e + 4)
}

/// `parse` and `parse_head` of `r` (built from `t`), each with a fresh search.
fn parse_both(t: &'static [u8], r: &[u8]) -> [Parse; 2] {
    split_on(t, r);
    let a = parse(r);
    split_on(t, r);
    let b = parse_head(r);
    [a, b]
}

/// `parse` of `r` (built from `t`).
fn parse_one(t: &'static [u8], r: &[u8]) -> Parse {
    split_on(t, r);
    parse(r)
}

/// The answer is `Bad(400)`. The answer is forgotten, not dropped: a `Head`'s drop glue (and
/// `Parse`'s `==`) would have CBMC walk a header list of unknown length.
fn is_400(p: Parse) -> bool {
    let r = matches!(p, Parse::Bad(400));
    core::mem::forget(p);
    r
}

const TWO_HOST: &[u8] = b"GET / HTTP/1.1\r\nhost:??\r\nhost:??\r\n\r\n";
const TWO_CL: &[u8] = b"POST / HTTP/1.1\r\nHost:a\r\ncontent-length:?\r\ncontent-length:?\r\n\r\n";
const CL_TE: &[u8] = b"POST / HTTP/1.1\r\nHost:a\r\ncontent-length:?\r\ntransfer-encoding:chunked\r\n\r\n";
const TE_CL: &[u8] = b"POST / HTTP/1.1\r\nHost:a\r\ntransfer-encoding:chunked\r\ncontent-length:?\r\n\r\n";
const TE_10: &[u8] = b"POST / HTTP/1.0\r\nHost:a\r\ntransfer-encoding:chunked\r\n\r\n";
const HOST_PORT: &[u8] = b"GET / HTTP/1.1\r\nHost:???\r\n\r\n";

/// The split stub's line ends are the real `split("\r\n")`'s on every template as written (the
/// `?` and letters as they stand: the stub asserts the filled-in request has no other CRLF).
#[kani::proof]
#[kani::unwind(80)]
fn crlf_stub_is_split() {
    for t in [TWO_HOST, TWO_CL, CL_TE, TE_CL, TE_10, HOST_PORT] {
        // SAFETY: the templates are ASCII (core's `from_utf8` is not run here: its word-wise
        // check on a heap address of unknown alignment does not finish).
        let text = unsafe { core::str::from_utf8_unchecked(&t[..t.len() - 4]) };
        let mut start = 0;
        for line in text.split("\r\n") {
            // each line is the text up to the template's next CRLF
            let mut i = start;
            while i + 1 < text.len() && !(t[i] == b'\r' && t[i + 1] == b'\n') {
                i += 1;
            }
            let end = if i + 1 < text.len() { i } else { text.len() };
            assert!(line.as_ptr() as usize == text.as_ptr() as usize + start && line.len() == end - start);
            start = end + 2;
        }
        assert!(start == text.len() + 2);
    }
}

macro_rules! smuggle {
    ($(#[$doc:meta])* $name:ident, $unwind:literal, $body:block) => {
        $(#[$doc])*
        #[kani::proof]
        #[kani::unwind($unwind)]
        #[kani::stub(core::str::from_utf8, from_utf8_ascii)]
        #[kani::stub(core::slice::memchr::memchr, memchr_naive)]
        #[kani::stub(core::slice::memchr::memrchr, memrchr_naive)]
        #[kani::stub(<core::str::pattern::StrSearcher as core::str::pattern::Searcher>::next_match, crlf_next_match)]
        #[kani::stub(super::find_end, find_end_template)]
        #[kani::stub(str::split_once, split_once_ascii)]
        #[kani::stub(str::rsplit_once, rsplit_once_ascii)]
        #[kani::stub(alloc::vec::Vec::new, vec_new_with_room)]
        fn $name() $body
    };
}

smuggle!(
    /// Two Host fields (any two values of 2 bytes, names in any case): 400 by `parse` and by
    /// `parse_head` (the plain HTTP port) — never one of the two hosts.
    smuggle_two_host, 40, {
    let r = fill(TWO_HOST);
    for p in parse_both(TWO_HOST, &r) {
        assert!(is_400(p));
    }
});

smuggle!(
    /// Two Content-Length fields (any 1-byte values, names in any case): 400 by both.
    smuggle_two_content_length, 64, {
    let r = fill(TWO_CL);
    for p in parse_both(TWO_CL, &r) {
        assert!(is_400(p));
    }
});

smuggle!(
    /// Content-Length (any 1-byte value) with `Transfer-Encoding: chunked` (names and coding in
    /// any case), in either order: 400 by `parse` — never «Transfer-Encoding wins».
    smuggle_cl_then_te, 76, {
    let r = fill(CL_TE);
    assert!(is_400(parse_one(CL_TE, &r)));
});

smuggle!(smuggle_te_then_cl, 76, {
    let r = fill(TE_CL);
    assert!(is_400(parse_one(TE_CL, &r)));
});

smuggle!(
    /// `Transfer-Encoding: chunked` (any case) in an HTTP/1.0 request: 400 by `parse`.
    smuggle_te_in_http10, 56, {
    let r = fill(TE_10);
    assert!(is_400(parse_one(TE_10, &r)));
});

smuggle!(
    /// A Host value of any 3 bytes (spaces and tabs around it included): one that is only a port
    /// (`:`, `:8`, `:80`, ` :8` …) is 400 by both; an accepted one names a non-empty host, the
    /// value without the spaces and the port, lowercased.
    smuggle_host_only_port, 32, {
    let r = fill(HOST_PORT);
    let mut v: &[u8] = &r[21..24];
    while let [b' ' | b'\t', rest @ ..] = v {
        v = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = v {
        v = rest;
    }
    let colon = v.iter().rposition(|&c| c == b':');
    let name = &v[..colon.unwrap_or(v.len())];
    for p in parse_both(HOST_PORT, &r) {
        if colon.is_some() && name.is_empty() {
            assert!(matches!(p, Parse::Bad(400)));
        }
        if let Parse::Ok(h) = &p {
            assert!(!h.host.is_empty() && h.host.len() == name.len());
            assert!(h.host.bytes().zip(name.iter()).all(|(a, &b)| a == b.to_ascii_lowercase()));
        }
        kani::cover!(matches!(p, Parse::Ok(_)), "a host is accepted");
        core::mem::forget(p);
    }
});

// ---- B1: the Transfer-Encoding decision, whole ----
//
// `te_refused` decides which requests with Transfer-Encoding go on (as chunked) and which are
// refused; `parse_end` asks it with the request's TE values, version and whether a Content-Length
// came too. Checked here on its own, against the RFC rules written out byte by byte.

/// The codings of Transfer-Encoding values (RFC 9110 5.6.1: split at `,`, SP and HT around a
/// coding dropped, empty elements ignored): how many, the index of the last `chunked` (any case),
/// whether `chunked` came twice.
fn spec_codings(te: &[&[u8]]) -> (usize, Option<usize>, bool) {
    let (mut n, mut at, mut twice) = (0usize, None, false);
    for v in te {
        let (mut start, mut i) = (0, 0);
        while i <= v.len() {
            if i == v.len() || v[i] == b',' {
                let (mut a, mut b) = (start, i);
                while a < b && (v[a] == b' ' || v[a] == b'\t') {
                    a += 1;
                }
                while b > a && (v[b - 1] == b' ' || v[b - 1] == b'\t') {
                    b -= 1;
                }
                if a < b {
                    let c = &v[a..b];
                    if c.len() == 7 && c.iter().zip(b"chunked").all(|(&x, &y)| x | 0x20 == y) {
                        twice |= at.is_some();
                        at = Some(n);
                    }
                    n += 1;
                }
                start = i + 1;
            }
            i += 1;
        }
    }
    (n, at, twice)
}

/// RFC 9112 6.1, 6.3 as the edge applies them: TE in HTTP/1.0 or next to a Content-Length — 400;
/// no coding, `chunked` not last, or twice — 400 (the body's end unknown); codings before a final
/// `chunked` — 501 (not undone by the edge); `chunked` alone — goes on.
fn spec_te(te: &[&[u8]], version: &[u8], clen: bool) -> Option<u16> {
    if version != b"HTTP/1.1" || clen {
        return Some(400);
    }
    match spec_codings(te) {
        (0, _, _) => Some(400),
        (n, Some(at), false) if at + 1 == n => (n > 1).then_some(501),
        _ => Some(400),
    }
}

/// A TE value: any ASCII bytes, any length up to 8.
fn any_value(buf: &mut [u8; 8]) -> &str {
    let n: usize = kani::any();
    kani::assume(n <= buf.len());
    for b in buf.iter_mut() {
        *b = kani::any();
        kani::assume(*b < 0x80);
    }
    // SAFETY: ASCII is UTF-8.
    unsafe { core::str::from_utf8_unchecked(&buf[..n]) }
}

/// With a Content-Length, any Transfer-Encoding is 400 (RFC 9112 §6.1: a request with both is
/// a smuggling attempt): one or two values of any ASCII bytes up to 8 each, any of three versions.
#[kani::proof]
#[kani::unwind(10)]
fn te_with_content_length_is_400() {
    let (mut a, mut b) = ([0u8; 8], [0u8; 8]);
    let both = [any_value(&mut a), any_value(&mut b)];
    let k = if kani::any() { 2 } else { 1 };
    let version = match kani::any::<u8>() {
        0 => "HTTP/1.0",
        1 => "HTTP/1.11",
        _ => "HTTP/1.1",
    };
    assert!(te_refused(&both[..k], version, true) == Some(400));
}

/// Transfer-Encoding in an HTTP/1.0 request is 400 whatever it says (RFC 9112 §6.1: an HTTP/1.0
/// peer may not frame by it), with or without a Content-Length.
#[kani::proof]
#[kani::unwind(10)]
fn te_in_http10_is_400() {
    let (mut a, mut b) = ([0u8; 8], [0u8; 8]);
    let both = [any_value(&mut a), any_value(&mut b)];
    let k = if kani::any() { 2 } else { 1 };
    assert!(te_refused(&both[..k], "HTTP/1.0", kani::any()) == Some(400));
}

/// `te_refused` on one fixed list of Transfer-Encoding values, any of three versions, with or
/// without a Content-Length: exactly the RFC rules above ([`spec_te`]).
fn te_row(te: &[&str]) {
    let version = match kani::any::<u8>() {
        0 => "HTTP/1.0",
        1 => "HTTP/1.11",
        _ => "HTTP/1.1",
    };
    let clen: bool = kani::any();
    let r = te_refused(te, version, clen);
    let mut bytes: [&[u8]; 2] = [b"", b""];
    for (k, v) in te.iter().enumerate() {
        bytes[k] = v.as_bytes();
    }
    assert!(r == spec_te(&bytes[..te.len()], version.as_bytes(), clen));
}

/// The model on fixed lists, one harness per row (`te_table_NN`): with the values concrete CBMC
/// gets through `split`/`trim_matches` in seconds; with symbolic bytes it does not on 4 GB (one
/// value of 4 bytes: no end in 600 s), nor with the row itself symbolic. Rows: the plain, cased
/// and padded `chunked`, empty elements, a coding before it (501), `chunked` twice or not last,
/// no `chunked`, an empty list and near-misses.
macro_rules! te_table {
    ($($name:ident: $te:expr;)*) => {$(
        #[kani::proof]
        #[kani::unwind(20)]
        fn $name() {
            te_row($te);
        }
    )*};
}

te_table! {
    te_table_00: &["chunked"];
    te_table_01: &["Chunked"];
    te_table_02: &["CHUNKED"];
    te_table_03: &[" chunked\t"];
    te_table_05: &["chunked", ""];
    te_table_06: &["gzip, chunked"];
    te_table_07: &["gzip,,chunked"];
    te_table_08: &["gzip", "chunked"];
    te_table_09: &["chunked", "gzip"];
    te_table_11: &["chunked", "chunked"];
    te_table_12: &["identity"];
    te_table_13: &[""];
    te_table_14: &[" , "];
    te_table_15: &["chunkedx"];
    te_table_16: &["xchunked"];
    te_table_17: &["chunk ed"];
}

// Did not fit on 4 GB (2026-12-11): each of these two rows had no end in 120 s (stuck in
// `memchr` under `split(',')`), and the 18 rows with the row number symbolic none in 600 s, while
// every other row is done in 1 to 5 s. Kept for a bigger machine.
te_table! {
    te_unfit_04: &[",chunked,"];
    te_unfit_10: &["chunked, chunked"];
}

/// `te_refused` for one or two TE values of any ASCII bytes up to 8 each, any of three versions,
/// with or without a Content-Length: exactly the RFC rules above. So a request with both lengths,
/// or with TE in HTTP/1.0, is 400 whatever the TE says, and a body goes on as chunked only when
/// `chunked` is the one coding.
///
/// Did not fit on 4 GB (2026-12-11): no end in 900 s; nor one value of up to 4 bytes in 600 s
/// (`split(',')` and `trim_matches` walk the bytes as chars, every symbolic byte forks the UTF-8
/// decoding). Kept for a bigger machine; [`te_row`] checks the same model on fixed lists.
#[kani::proof]
#[kani::unwind(10)]
fn te_refused_is_rfc9112() {
    let (mut a, mut b) = ([0u8; 8], [0u8; 8]);
    let both = [any_value(&mut a), any_value(&mut b)];
    let k = if kani::any() { 2 } else { 1 };
    let version = match kani::any::<u8>() {
        0 => "HTTP/1.0",
        1 => "HTTP/1.11",
        _ => "HTTP/1.1",
    };
    let clen: bool = kani::any();
    let r = te_refused(&both[..k], version, clen);
    let bytes = [both[0].as_bytes(), both[1].as_bytes()];
    assert!(r == spec_te(&bytes[..k], version.as_bytes(), clen));
    if clen || version != "HTTP/1.1" {
        assert!(r == Some(400));
    }
    kani::cover!(r.is_none(), "a chunked body goes on");
    kani::cover!(r == Some(501), "a coding before chunked");
}

/// The first end of a header block in `b`, by an independent scan (not `find_end`).
fn spec_end(b: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i + 4 <= b.len() {
        if b[i] == b'\r' && b[i + 1] == b'\n' && b[i + 2] == b'\r' && b[i + 3] == b'\n' {
            return Some(i + 4);
        }
        i += 1;
    }
    None
}

// ---- B1: finding the head's end, whole and in pieces ----
//
// `parse_end` reads the head as text with `str::split("\r\n")`, `split_once` and `trim`: on
// symbolic bytes CBMC does not get through the two-way substring search even for 8 bytes (900 s,
// 4 GB), so fully symbolic inputs reach the code that finds where a head ends (`parse`,
// `parse_head`, `parse_from`) with `parse_end` stubbed by [`parse_end_seen`], and `parse_end`
// itself is reached through the request skeletons above. That is enough for the claims below:
// `parse_end(b, end, rules)` reads only `b[..end - 4]` (and `end`, `rules`), so two calls with
// the same `end` and `rules` on buffers that agree on their first `end` bytes answer the same.

/// The stub of `parse_end` in the framing harnesses (`-Z stubbing`): checks what the real one
/// relies on — `end` just past a blank line inside `b` (so `b[..end - 4]` is in bounds) — and
/// answers with where the head ends and which rules apply, as a status no real answer uses.
fn parse_end_seen(b: &[u8], end: usize, body_rules: bool) -> Parse {
    assert!(4 <= end && end <= b.len());
    assert!(b[end - 4] == b'\r' && b[end - 3] == b'\n' && b[end - 2] == b'\r' && b[end - 1] == b'\n');
    Parse::Bad(1000 + 2 * end as u16 + body_rules as u16)
}

/// An answer of the framing harnesses as a number (0: `Need`, else what [`parse_end_seen`] gave):
/// with `parse_end` stubbed there is no `Ok`. The answer is forgotten, not dropped — its drop glue
/// (and `Parse`'s `==`) would have CBMC walk a `Head`'s header list of unknown length.
fn code(p: Parse) -> u16 {
    let c = match &p {
        Parse::Need => 0,
        Parse::Bad(s) => *s,
        Parse::Ok(_) => panic!("no Ok with parse_end stubbed"),
    };
    core::mem::forget(p);
    c
}

/// B1 framing: on any bytes up to N `parse`, `parse_head` and `parse_from` (nothing scanned yet)
/// do not panic; `Need` exactly when no blank line has come (the buffer is under [`HEAD_MAX`]);
/// otherwise the head is handed on ending at the first blank line, with the body rules for
/// `parse` and `parse_from` and without them for `parse_head`.
macro_rules! frame_any {
    ($name:ident, $n:expr, $unwind:literal) => {
        #[kani::proof]
        #[kani::unwind($unwind)]
        #[kani::stub(super::parse_end, parse_end_seen)]
        fn $name() {
            let buf: [u8; $n] = kani::any();
            let len: usize = kani::any();
            kani::assume(len <= $n);
            let b = &buf[..len];
            let (r, h) = (code(parse(b)), code(parse_head(b)));
            let mut scanned = 0;
            let f = code(parse_from(b, &mut scanned));
            match spec_end(b) {
                None => assert!(r == 0 && h == 0 && f == 0 && scanned == len),
                Some(e) => {
                    assert!(r == 1000 + 2 * e as u16 + 1 && f == r && scanned == 0);
                    assert!(h == 1000 + 2 * e as u16);
                }
            }
        }
    };
}
frame_any!(frame_any_bytes_16, 16, 18);
frame_any!(frame_any_bytes_32, 32, 34);
// 64 bytes: out of memory on 4 GB after 53 s (2026-12-11).

/// `parse_from` given the first `k` bytes and then all `len` of them answers as `parse` of all
/// of them; `scanned` is `k` while the head is not whole, 0 once an answer is given.
fn split_at(b: &[u8], k: usize) -> u16 {
    let whole = code(parse(b));
    let mut scanned = 0;
    let r1 = code(parse_from(&b[..k], &mut scanned));
    let r = if r1 == 0 {
        assert!(scanned == k);
        code(parse_from(b, &mut scanned))
    } else {
        r1
    };
    assert!(r == whole);
    assert!(scanned == if r == 0 { b.len() } else { 0 });
    r
}

/// B1 framing: any bytes up to N, cut anywhere (in particular inside the blank line): read in two
/// pieces by `parse_from` they hand on the same head as `parse` of the whole (the stubbed
/// `parse_end` answers with where it ends, and the real one reads nothing past that).
macro_rules! split_any {
    ($name:ident, $n:expr, $unwind:literal) => {
        #[kani::proof]
        #[kani::unwind($unwind)]
        #[kani::stub(super::parse_end, parse_end_seen)]
        fn $name() {
            let buf: [u8; $n] = kani::any();
            let (len, k): (usize, usize) = (kani::any(), kani::any());
            kani::assume(len <= $n && k <= len);
            let r = split_at(&buf[..len], k);
            kani::cover!(r != 0, "a head is found");
        }
    };
}
split_any!(parse_from_split_16, 16, 18);
split_any!(parse_from_split_32, 32, 34);
// 64 bytes: out of memory on 4 GB after 151 s (2026-12-11).

// ---- B2: the chunked body ----

/// The decoder's bounds in the chunked harnesses: any up to these.
const MAX_BODY: usize = 4;
const MAX_FRAMING: usize = 10;
const MAX_TRAILER: usize = 6;

/// `tchar` without its loop over the 15 symbols (its `contains` alone needs an unwind of 16,
/// and every loop of the decoder would be unrolled as far): the chunked harnesses put this in its
/// place (`-Z stubbing`), and [`tchar_spec_is_tchar`] proves the two the same on every byte.
fn tchar_spec(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
}

/// The stub of the chunked harnesses is `tchar` itself: the same answer for every byte.
#[kani::proof]
#[kani::unwind(17)]
fn tchar_spec_is_tchar() {
    let b: u8 = kani::any();
    assert!(super::tchar(b) == tchar_spec(b));
}

fn any_decoder() -> (Chunked, usize, usize, usize) {
    let (max, fm, tm): (usize, usize, usize) = (kani::any(), kani::any(), kani::any());
    kani::assume(max <= MAX_BODY && fm <= MAX_FRAMING && tm <= MAX_TRAILER);
    (Chunked::bounded(max, fm, tm), max, fm, tm)
}

/// B2: on any input up to N bytes, any body bound (≤ [`MAX_BODY`]), framing and trailer bounds
/// and any room (`limit`): no panic; it never takes more than it was given; the body it writes is
/// exactly `got()`, at most the bound and at most `limit`; `Need` means all was taken, `Full`
/// that the room is used up inside a chunk; unless refused, taken = body + framing, with framing
/// and trailers within their bounds; a refusal is 400, 413 or 431. Done and Bad are final: fed a
/// byte more (any, any room) it takes nothing, writes nothing and answers the same.
macro_rules! chunked_limits {
    ($name:ident, $n:expr, $unwind:literal) => {
        #[kani::proof]
        #[kani::unwind($unwind)]
        #[kani::stub(super::tchar, tchar_spec)]
        fn $name() {
            let (mut c, max, fm, tm) = any_decoder();
            let input: [u8; $n] = kani::any();
            let len: usize = kani::any();
            let limit: usize = kani::any();
            kani::assume(len <= $n);
            let mut out = Vec::with_capacity($n + 1);
            let (t, r) = c.feed(&input[..len], &mut out, limit);
            assert!(t <= len);
            assert!(out.len() == c.got() && c.got() <= max && c.got() <= limit);
            match r {
                Chunk::Need => assert!(t == len),
                Chunk::Full => assert!(c.got() == limit && c.left() > 0),
                Chunk::Done => assert!(c.done()),
                Chunk::Bad(s) => assert!(matches!(s, 400 | 413 | 431)),
            }
            if !matches!(r, Chunk::Bad(_)) {
                assert!(t == out.len() + c.framing);
                assert!(c.framing <= fm && c.trailer <= tm);
            }
            if matches!(r, Chunk::Done | Chunk::Bad(_)) {
                let more: [u8; 1] = kani::any();
                let before = out.len();
                assert!(c.feed(&more, &mut out, kani::any()) == (0, r));
                assert!(out.len() == before);
            }
        }
    };
}
chunked_limits!(chunked_limits_4, 4, 6);
chunked_limits!(chunked_limits_6, 6, 8);
chunked_limits!(chunked_limits_8, 8, 10);

/// B2: the same input read in two pieces — cut anywhere, and the first piece read with any room
/// (`Full` pauses it; the caller gives the bytes not taken again) — takes as many bytes, ends the
/// same way and writes the same body as read in one piece.
macro_rules! chunked_split {
    ($name:ident, $n:expr, $unwind:literal) => {
        #[kani::proof]
        #[kani::unwind($unwind)]
        #[kani::stub(super::tchar, tchar_spec)]
        fn $name() {
            let (c, max, _, _) = any_decoder();
            let input: [u8; $n] = kani::any();
            let (len, k, room): (usize, usize, usize) = (kani::any(), kani::any(), kani::any());
            kani::assume(len <= $n && k <= len);

            let mut one = c.clone();
            let mut out1 = Vec::with_capacity($n + 1);
            let (t1, r1) = one.feed(&input[..len], &mut out1, max);

            let mut two = c;
            let mut out2 = Vec::with_capacity($n + 1);
            let (ta, ra) = two.feed(&input[..k], &mut out2, room);
            let (t2, r2) = if matches!(ra, Chunk::Done | Chunk::Bad(_)) {
                (ta, ra)
            } else {
                let (tb, rb) = two.feed(&input[ta..len], &mut out2, max);
                (ta + tb, rb)
            };
            assert!(t1 == t2 && r1 == r2 && out1 == out2);
        }
    };
}
chunked_split!(chunked_split_4, 4, 6);
// 6 bytes: out of memory on 4 GB (2026-12-11).

