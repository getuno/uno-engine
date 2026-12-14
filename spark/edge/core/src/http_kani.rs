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

/// [`from_utf8_ascii`] answers as core's `str::from_utf8` on any ASCII bytes up to 16: both `Ok`,
/// with the same bytes (same address and length).
#[kani::proof]
#[kani::unwind(18)]
fn from_utf8_stub_is_core() {
    let b: [u8; 16] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= 16);
    let mut i = 0;
    while i < 16 {
        kani::assume(b[i] < 0x80);
        i += 1;
    }
    let v = &b[..n];
    match (from_utf8_ascii(v), core::str::from_utf8(v)) {
        (Ok(a), Ok(c)) => assert!(a.as_ptr() == c.as_ptr() && a.len() == c.len() && a.len() == n),
        _ => panic!("both are Ok on ASCII"),
    }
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

/// The same answer, as places in `s`: both `None`, or both halves at the same address and length.
fn same_split(a: Option<(&str, &str)>, b: Option<(&str, &str)>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some((a1, a2)), Some((b1, b2))) => {
            a1.as_ptr() == b1.as_ptr() && a1.len() == b1.len() && a2.as_ptr() == b2.as_ptr() && a2.len() == b2.len()
        }
        _ => false,
    }
}

/// [`split_once_ascii`] and [`rsplit_once_ascii`] answer as core's `split_once(':')` and
/// `rsplit_once(':')` on any ASCII text up to 24 bytes (the smuggling harnesses' lines), any
/// number of colons anywhere. `memchr`/`memrchr` under core's search are [`memchr_naive`] /
/// [`memrchr_naive`], themselves compared with core's in [`memchr_stubs_are_memchr`].
#[kani::proof]
#[kani::unwind(26)]
#[kani::stub(core::slice::memchr::memchr, memchr_naive)]
#[kani::stub(core::slice::memchr::memrchr, memrchr_naive)]
fn split_once_stubs_are_core() {
    let b: [u8; 24] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= 24);
    let mut i = 0;
    while i < 24 {
        kani::assume(b[i] < 0x80);
        i += 1;
    }
    // SAFETY: ASCII.
    let s = unsafe { core::str::from_utf8_unchecked(&b[..n]) };
    assert!(same_split(split_once_ascii(s, ':'), s.split_once(':')));
    assert!(same_split(rsplit_once_ascii(s, ':'), s.rsplit_once(':')));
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


// ---- Round 3 (13.12): request smuggling by parts ----
//
// `parse_end` reads the header lines one by one with `field` (moved out of its loop, behaviour
// unchanged). The part: `field` meets [`field_spec`] on any line and any state before it
// ([`field_meets_its_spec`], harnesses `field_colon_NN` / `field_no_colon`); `te_refused` meets [`te_refused_spec`] ([`te_refused_meets_its_spec`]).
// The composition: `parse` / `parse_head` on any head of N lines, with `field` and `te_refused`
// replaced by those specifications ([`smuggle_lines_N`]). One text per specification: the part's
// proof asserts it, the stub assumes it. (Kani 0.68 loop contracts do not take a `for` over
// `str::Split`, and a `Vec` growing under one runs out of memory; function contracts would need
// `kani::Arbitrary` for `Fields`: composition by hand.)

/// A line's field name: what is before its first `:`.
fn name_of(l: &str) -> Option<&str> {
    l.split_once(':').map(|(k, _)| k)
}

/// A line's field value: what is after its first `:`, without the spaces and tabs around it.
fn value_of(l: &str) -> &str {
    l.split_once(':').map_or("", |(_, v)| v.trim_matches(|c| c == ' ' || c == '\t'))
}

/// The line is a field named `n` (any case).
fn is_named(l: &str, n: &str) -> bool {
    name_of(l).is_some_and(|k| k.eq_ignore_ascii_case(n))
}

/// What the smuggling rules look at in [`Fields`]: the Host value, the Content-Length, the
/// Transfer-Encoding values, how many fields so far.
struct View<'a> {
    host: Option<&'a str>,
    clen: Option<usize>,
    te: Vec<&'a str>,
    fields: usize,
}

fn view<'a>(f: &Fields<'a>) -> View<'a> {
    View { host: f.host, clen: f.clen, te: f.te.clone(), fields: f.headers.len() }
}

/// How many fields and Transfer-Encoding values may come before a line in [`field_spec`]
/// (proven for any state up to this: [`field_meets_its_spec`]).
const FIELDS_BEFORE: usize = 5;

/// When [`field_spec`] applies: at most [`FIELDS_BEFORE`] fields and TE values before the line.
fn field_pre(pre: &View) -> bool {
    pre.fields <= FIELDS_BEFORE && pre.te.len() <= FIELDS_BEFORE
}

/// The same slice: the same place and length (so also the same text). `field` stores slices of the
/// line, so the spec says which slice — stronger than equal text, and with no `memcmp` in the model
/// (comparing the TE values by text unwound `memcmp` 1426 times and ran CBMC out of memory).
fn same(a: &str, b: &str) -> bool {
    a.as_ptr() == b.as_ptr() && a.len() == b.len()
}

fn same_opt(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => same(a, b),
        _ => false,
    }
}

fn same_all(a: &[&str], b: &[&str]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if !same(a[i], b[i]) {
            return false;
        }
        i += 1;
    }
    true
}

/// What [`field_spec`] reads of a line: which of the fields the smuggling rules look at it is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Host,
    ContentLength,
    TransferEncoding,
    Other,
}

/// The line's [`Kind`] by its name (any case); a line with no `:` is `Other`. (A name is one name,
/// so at most one of the three matches.)
fn kind_of(l: &str) -> Kind {
    if is_named(l, "host") {
        Kind::Host
    } else if is_named(l, "content-length") {
        Kind::ContentLength
    } else if is_named(l, "transfer-encoding") {
        Kind::TransferEncoding
    } else {
        Kind::Other
    }
}

/// What `field` does with line `l`, from state `pre` to `post`, answering `r`: [`field_spec_kind`]
/// of the line's kind and value. This is the only definition — the field proofs
/// (`field_colon_NN`) check `field` against it, and the composition ([`smuggle_kinds`]) assumes
/// [`field_spec_kind`] of any kind and value, so both read the same meaning.
fn field_spec(l: &str, pre: &View, post: &View, r: Result<(), u16>) -> bool {
    let k = kind_of(l);
    // the value only where it is read (Host, Transfer-Encoding)
    let v = if k == Kind::Host || k == Kind::TransferEncoding { value_of(l) } else { "" };
    field_spec_kind(k, v, pre, post, r)
}

/// [`field_spec`] by a line's kind `k` and value `v`: a refusal is 400 (431 only at MAX_PAIRS
/// fields); a line taken is one more field and —
/// a Host line: there was no Host before, and now the Host is the value (that slice);
/// a Content-Length line: there was none before, and now there is one;
/// a Transfer-Encoding line: its value (that slice) is added at the end of the TE values;
/// any other line: Host, Content-Length and TE values stay as they were.
fn field_spec_kind(k: Kind, v: &str, pre: &View, post: &View, r: Result<(), u16>) -> bool {
    match r {
        Err(st) => st == 400 || (st == 431 && pre.fields == spark_proto::MAX_PAIRS),
        Ok(()) => {
            post.fields == pre.fields + 1
                && if k == Kind::Host { pre.host.is_none() && same_opt(post.host, Some(v)) } else { same_opt(post.host, pre.host) }
                && if k == Kind::ContentLength { pre.clen.is_none() && post.clen.is_some() } else { post.clen == pre.clen }
                && if k == Kind::TransferEncoding {
                    let n = pre.te.len();
                    post.te.len() == n + 1 && same_all(&post.te[..n], &pre.te) && same(post.te[n], v)
                } else {
                    same_all(&post.te, &pre.te)
                }
        }
    }
}

/// The length of a line in [`field_meets_its_spec`] and [`smuggle_lines_N`].
const LINE: usize = 24;

/// A string of any ASCII bytes but CR and LF, of any length up to `N`, in `buf`.
fn any_ascii<const N: usize>(buf: &mut [u8; N]) -> &str {
    *buf = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= N);
    let mut i = 0;
    while i < n {
        kani::assume(buf[i] < 0x80 && buf[i] != b'\r' && buf[i] != b'\n');
        i += 1;
    }
    // SAFETY: ASCII.
    unsafe { core::str::from_utf8_unchecked(&buf[..n]) }
}

/// `field` on any line of up to [`LINE`] ASCII bytes but CR and LF whose first `:` is at `colon`
/// (`None`: no `:` at all) — any name, any value, any length past the colon; the 25 harnesses `field_colon_NN` and
/// `field_no_colon` together take every line of [`smuggle_lines_N`] —, in HTTP/1.0 or 1.1, after
/// any state [`field_pre`] allows (Host none or any value of up to 4 bytes, Content-Length none or
/// any, up to [`FIELDS_BEFORE`] TE values and fields, keep-alive and Expect any): no panic, and it
/// meets [`field_spec`]. (One harness for all lines — the colon's place symbolic — had not ended
/// symbolic execution in 32 min: every length after it was symbolic. Fixing the place by
/// assumptions alone still left `split_once`'s answer symbolic — 10 min for one place —, so
/// `split_once` is [`split_once_at_colon`]: the place given, checked against the line; the
/// line's length stays symbolic.)
fn field_meets_its_spec(colon: Option<usize>) {
    let mut lb: [u8; LINE] = kani::any();
    let mut i = 0;
    while i < LINE {
        kani::assume(lb[i] < 0x80 && lb[i] != b'\r' && lb[i] != b'\n');
        if colon.is_none_or(|c| i < c) {
            kani::assume(lb[i] != b':');
        }
        i += 1;
    }
    if let Some(c) = colon {
        lb[c] = b':';
    }
    let n: usize = kani::any();
    kani::assume(n <= LINE && colon.is_none_or(|c| c < n));
    // SAFETY: ASCII.
    let l = unsafe { core::str::from_utf8_unchecked(&lb[..n]) };
    let version = if kani::any() { "HTTP/1.1" } else { "HTTP/1.0" };
    let mut hb = [0u8; 4];
    let mut tb = [0u8; 4];
    let host = if kani::any() { Some(any_ascii(&mut hb)) } else { None };
    let tv = any_ascii(&mut tb);
    // room for the line's field from the start: capacity is not observable by `field`, and the
    // model then has no reallocation in it
    let mut f = Fields {
        host,
        clen: kani::any(),
        te: Vec::with_capacity(FIELDS_BEFORE + 1),
        expect_continue: kani::any(),
        keep_alive: kani::any(),
        headers: Vec::with_capacity(FIELDS_BEFORE + 1),
    };
    let (nt, nf): (usize, usize) = (kani::any(), kani::any());
    kani::assume(nt <= FIELDS_BEFORE && nf <= FIELDS_BEFORE);
    let mut i = 0;
    while i < nt {
        f.te.push(tv);
        i += 1;
    }
    let mut i = 0;
    while i < nf {
        f.headers.push((String::new(), String::new()));
        i += 1;
    }
    // SAFETY: one thread; read only by split_once_at_colon.
    unsafe { COLON = colon.unwrap_or(NO_COLON) };
    let pre = view(&f);
    let r = field(l, version, &mut f);
    let post = view(&f);
    assert!(field_spec(l, &pre, &post, r));
    // dropping the fields' strings is not `field`'s code (it unwound to 26 for nothing)
    core::mem::forget((f, pre, post));
}

/// Where the first `:` of the line in [`field_meets_its_spec`] is ([`NO_COLON`]: none), a
/// constant in each harness.
static mut COLON: usize = NO_COLON;
const NO_COLON: usize = usize::MAX;

/// `str::split_once(':')` on the line of [`field_meets_its_spec`], split at [`COLON`] — exactly
/// `split_once`, as asserted: the delimiter is `:`, no `:` before `COLON` (none at all for
/// [`NO_COLON`]) and a `:` at it. (Asserts, not branches: the split place stays concrete.)
fn split_once_at_colon<'a, P: core::str::pattern::Pattern>(s: &'a str, delimiter: P) -> Option<(&'a str, &'a str)> {
    assert!(ascii_char(delimiter) == b':', "the stub is for split_once(':')");
    // SAFETY: one thread; set by the harness before the call.
    let at = unsafe { COLON };
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && i < at {
        assert!(b[i] != b':');
        i += 1;
    }
    if at == NO_COLON {
        return None;
    }
    assert!(at < b.len() && b[at] == b':');
    // SAFETY: at and at + 1 are char boundaries (around an ASCII byte).
    Some(unsafe { (s.get_unchecked(..at), s.get_unchecked(at + 1..)) })
}

macro_rules! field_colon {
    ($($name:ident $colon:expr;)*) => {$(
        #[kani::proof]
        #[kani::unwind(26)]
        #[kani::stub(core::slice::memchr::memchr, memchr_naive)]
        #[kani::stub(core::slice::memchr::memrchr, memrchr_naive)]
        #[kani::stub(str::split_once, split_once_at_colon)]
        fn $name() {
            field_meets_its_spec($colon);
        }
    )*};
}
field_colon! {
    field_no_colon None;
    field_colon_00 Some(0); field_colon_01 Some(1); field_colon_02 Some(2); field_colon_03 Some(3);
    field_colon_04 Some(4); field_colon_05 Some(5); field_colon_06 Some(6); field_colon_07 Some(7);
    field_colon_08 Some(8); field_colon_09 Some(9); field_colon_11 Some(11);
    field_colon_12 Some(12); field_colon_13 Some(13); field_colon_14 Some(14); field_colon_15 Some(15);
    field_colon_16 Some(16); field_colon_18 Some(18); field_colon_19 Some(19);
    field_colon_20 Some(20); field_colon_21 Some(21); field_colon_22 Some(22); field_colon_23 Some(23);
}

/// `str::trim` in [`field_colon_10`]: any piece of the string that starts and ends on character
/// boundaries — `trim` returns one of them, so this is a superset of what it can return. In
/// `field` `trim` is called only on the pieces of a Connection value (`v.split(',')`), and its
/// result is only compared with "close" and "keep-alive", so a superset of results covers every
/// behaviour. Why: with the real `trim` (UTF-8 decoding from both ends of every piece) the
/// colon-at-10 case — the only one where the name can be "connection" — ran out of memory in
/// symbolic execution after about 2 h (14 GB, spark-kani-tmp, 14.12).
fn trim_any(s: &str) -> &str {
    let a: usize = kani::any();
    let b: usize = kani::any();
    kani::assume(a <= b && b <= s.len() && s.is_char_boundary(a) && s.is_char_boundary(b));
    // SAFETY: a <= b <= len, both on character boundaries.
    unsafe { s.get_unchecked(a..b) }
}

/// [`field_meets_its_spec`] with the colon at 10 — the length of "connection" — and `str::trim` by
/// [`trim_any`]; the other positions are [`field_colon!`].
#[kani::proof]
#[kani::unwind(26)]
#[kani::stub(core::slice::memchr::memchr, memchr_naive)]
#[kani::stub(core::slice::memchr::memrchr, memrchr_naive)]
#[kani::stub(str::split_once, split_once_at_colon)]
#[kani::stub(str::trim, trim_any)]
fn field_colon_10() {
    field_meets_its_spec(Some(10));
}

/// `Vec::push` in [`field_colon_17`]: `push` when there is room — write the element at `len`,
/// `len + 1` — and a failed check if there is none. The harness gives every list room for one
/// more than it fills ([`FIELDS_BEFORE`] + 1) and `field` pushes at most one into each, so the
/// check holds, and the proof checks it; nothing is assumed (the growth of a vector is not
/// modelled). Why: CBMC cannot see that `push`'s "grow" branch never runs (the length is
/// symbolic), and each grow is a new heap object with a copy of the old one; with the colon at
/// 17 — the length of "transfer-encoding", the one case with a second push (`f.te`) — the solver
/// ran out of memory after 42 min (14 GB, spark-kani-tmp, 14.12).
fn push_in_room<T, A: core::alloc::Allocator>(v: &mut Vec<T, A>, x: T) {
    let n = v.len();
    assert!(n < v.capacity(), "push_in_room: no room");
    // SAFETY: n < capacity, so the slot is inside the allocation and not initialised yet.
    unsafe {
        v.as_mut_ptr().add(n).write(x);
        v.set_len(n + 1);
    }
}

/// [`field_meets_its_spec`] with the colon at 17 — the length of "transfer-encoding" — and
/// `Vec::push` by [`push_in_room`]; the other positions are [`field_colon!`].
#[kani::proof]
#[kani::unwind(26)]
#[kani::stub(core::slice::memchr::memchr, memchr_naive)]
#[kani::stub(core::slice::memchr::memrchr, memrchr_naive)]
#[kani::stub(str::split_once, split_once_at_colon)]
#[kani::stub(alloc::vec::Vec::push, push_in_room)]
fn field_colon_17() {
    field_meets_its_spec(Some(17));
}

/// What `te_refused` does for the versions `parse_end` lets through (1.0, 1.1): with a
/// Content-Length, or in HTTP/1.0, the request is refused with 400 (RFC 9112 6.1).
fn te_refused_spec(version: &str, clen: bool, r: Option<u16>) -> bool {
    !(version == "HTTP/1.0" || clen) || r == Some(400)
}

/// `te_refused` meets [`te_refused_spec`] for any Transfer-Encoding values (up to three of any
/// ASCII bytes up to 8 each): the three cases of the spec, each with its version and
/// Content-Length as given (the values are not read in them).
#[kani::proof]
#[kani::unwind(10)]
fn te_refused_meets_its_spec() {
    let (mut a, mut b, mut c) = ([0u8; 8], [0u8; 8], [0u8; 8]);
    let vals = [any_ascii(&mut a), any_ascii(&mut b), any_ascii(&mut c)];
    let n: usize = kani::any();
    kani::assume(n <= 3);
    let te = &vals[..n];
    assert!(te_refused_spec("HTTP/1.1", true, te_refused(te, "HTTP/1.1", true)));
    assert!(te_refused_spec("HTTP/1.0", true, te_refused(te, "HTTP/1.0", true)));
    assert!(te_refused_spec("HTTP/1.0", false, te_refused(te, "HTTP/1.0", false)));
}

/// `te_refused` in [`smuggle_lines_N`]: any answer [`te_refused_spec`] allows (the version is
/// asserted to be one of the two it is proven for).
fn te_refused_by_spec(_te: &[&str], version: &str, clen: bool) -> Option<u16> {
    assert!(version == "HTTP/1.1" || version == "HTTP/1.0");
    let r: Option<u16> = kani::any();
    kani::assume(te_refused_spec(version, clen, r));
    r
}

/// `field` in [`smuggle_lines_N`]: any outcome [`field_spec`] allows (its precondition
/// [`field_pre`] asserted). The outcomes are drawn from: Host, Content-Length, TE values each
/// either as before or as `field` may set them (the line's value, any length, the value added),
/// one field more (a placeholder: the field list goes only to the app, the rules never read
/// it), keep-alive and Expect any — every outcome of the real `field` on a line taken is among
/// these, and [`field_spec`] keeps those it allows; a refusal leaves `parse_end` at once, so the
/// state after one is not looked at.
fn field_by_spec<'a>(l: &'a str, _version: &str, f: &mut Fields<'a>) -> Result<(), u16> {
    let pre = view(f);
    assert!(field_pre(&pre), "field_spec is proven up to FIELDS_BEFORE fields");
    let r: Result<(), u16> = if kani::any() { Ok(()) } else { Err(kani::any()) };
    if kani::any() {
        f.host = Some(value_of(l));
    }
    if kani::any() {
        f.clen = Some(kani::any());
    }
    if kani::any() {
        f.te.push(value_of(l));
    }
    f.headers.push((String::new(), String::new()));
    f.expect_continue = kani::any();
    f.keep_alive = kani::any();
    kani::assume(field_spec(l, &pre, &view(f), r));
    r
}

/// The request line of [`smuggle_lines_N`]'s heads; the version's last digit is chosen.
const REQ_LINE: &[u8] = b"GET / HTTP/1.1\r\n";
/// Where the head's text (without its final blank line) and each line start; set by the harness.
static mut HEAD_TEXT: usize = 0;
static mut HEAD_LINES: usize = 0;
static mut HEAD_FROM: usize = 0;
/// The length of each header line of the head (the harness's `SL`).
static mut HEAD_LINE_LEN: usize = 0;

/// `split("\r\n")`'s search over a head of [`smuggle_lines_N`]: the request line, then lines of
/// [`HEAD_LINE_LEN`] bytes each, CRLF after each. The harness fills the lines with bytes other than CR and
/// LF, so these are the only CRLFs: the real search's answers. (No loop: the global unwinding
/// bound stays at a line's length.)
fn crlf_lines<'a: 'a, 'b: 'b>(s: &mut core::str::pattern::StrSearcher<'a, 'b>) -> Option<(usize, usize)> {
    let h = s.haystack().as_bytes();
    // SAFETY: Kani runs one thread.
    let (text, lines, from, line) = unsafe { (HEAD_TEXT, HEAD_LINES, HEAD_FROM, HEAD_LINE_LEN) };
    assert!(h.as_ptr() as usize == text && h.len() == REQ_LINE.len() - 2 + lines * (line + 2), "the split stub is for the harness's head only");
    let at = if from == 0 { REQ_LINE.len() - 2 } else { from + line };
    if at + 1 < h.len() {
        assert!(h[at] == b'\r' && h[at + 1] == b'\n');
        // SAFETY: Kani runs one thread.
        unsafe { HEAD_FROM = at + 2 };
        Some((at, at + 2))
    } else {
        // SAFETY: Kani runs one thread.
        unsafe { HEAD_FROM = h.len() };
        None
    }
}

/// `find_end` for a head of [`smuggle_lines_N`]: its end, the only blank line (the lines have
/// no CR or LF). `find_end` itself is proven on any bytes up to 32 (kani.spark-edge-core.http_framing).
fn find_end_lines(b: &[u8]) -> Option<usize> {
    // SAFETY: Kani runs one thread.
    let text = unsafe { HEAD_TEXT };
    assert!(b.as_ptr() as usize == text);
    let n = b.len();
    assert!(b[n - 4] == b'\r' && b[n - 3] == b'\n' && b[n - 2] == b'\r' && b[n - 1] == b'\n');
    Some(n)
}

/// `str::from_utf8` on a head of [`smuggle_lines_N`]: the harness builds it of ASCII only, where
/// the real one answers `Ok` with the same bytes.
fn from_utf8_built(v: &[u8]) -> Result<&str, core::str::Utf8Error> {
    // SAFETY: the harness's heads are ASCII.
    Ok(unsafe { core::str::from_utf8_unchecked(v) })
}

/// The answer is forgotten, not dropped (as [`is_400`]).
fn bad(p: &Parse) -> Option<u16> {
    match p {
        Parse::Bad(st) => Some(*st),
        _ => None,
    }
}

/// Any head of `N` header lines in any order: each line any `$len` ASCII bytes but CR and LF
/// (24 — [`LINE`], the longest `field` is proven on — or 20)
/// (a field of any name — Host, Content-Length, Transfer-Encoding in any case, or another, or
/// not a field at all — with any value; a shorter field is the same with spaces after its value,
/// which are not part of it), HTTP/1.1 or 1.0. With `field` and `te_refused` by their proven
/// specifications ([`field_by_spec`], [`te_refused_by_spec`]), by `parse` and by `parse_head`:
/// two Host lines — 400; two Content-Length lines — 400; and by `parse` (the body rules):
/// Content-Length and Transfer-Encoding — 400; Transfer-Encoding in HTTP/1.0 — 400. A head
/// either takes has exactly one Host line, and its host is that line's value without the port,
/// lowercased, not empty (so a Host of only a port is refused).
macro_rules! smuggle_lines {
    ($name:ident, $n:literal, $len:literal, $unwind:literal) => {
        #[kani::proof]
        #[kani::unwind($unwind)]
        #[kani::stub(core::str::from_utf8, from_utf8_built)]
        #[kani::stub(core::slice::memchr::memchr, memchr_naive)]
        #[kani::stub(core::slice::memchr::memrchr, memrchr_naive)]
        #[kani::stub(<core::str::pattern::StrSearcher as core::str::pattern::Searcher>::next_match, crlf_lines)]
        #[kani::stub(super::find_end, find_end_lines)]
        #[kani::stub(str::split_once, split_once_ascii)]
        #[kani::stub(str::rsplit_once, rsplit_once_ascii)]
        #[kani::stub(super::field, field_by_spec)]
        #[kani::stub(super::te_refused, te_refused_by_spec)]
        #[kani::stub(alloc::vec::Vec::new, vec_new_with_room)]
        #[kani::stub(alloc::vec::Vec::push, push_in_room)]
        fn $name() {
            const N: usize = $n;
            const SL: usize = $len;
            const LEN: usize = REQ_LINE.len() + N * (SL + 2) + 2;
            let mut r = [0u8; LEN];
            r[..REQ_LINE.len()].copy_from_slice(REQ_LINE);
            let http10: bool = kani::any();
            if http10 {
                r[REQ_LINE.len() - 3] = b'0';
            }
            let mut k = 0;
            while k < N {
                let at = REQ_LINE.len() + k * (SL + 2);
                let line: [u8; SL] = kani::any();
                let mut i = 0;
                while i < SL {
                    kani::assume(line[i] < 0x80 && line[i] != b'\r' && line[i] != b'\n');
                    i += 1;
                }
                r[at..at + SL].copy_from_slice(&line);
                r[at + SL] = b'\r';
                r[at + SL + 1] = b'\n';
                k += 1;
            }
            r[LEN - 2] = b'\r';
            r[LEN - 1] = b'\n';
            // the lines as `field` gets them
            // SAFETY: ASCII (assumed above).
            let line = |k: usize| unsafe { core::str::from_utf8_unchecked(&r[REQ_LINE.len() + k * (SL + 2)..][..SL]) };
            let (mut hosts, mut cls, mut tes, mut host_line) = (0, 0, 0, 0);
            let mut k = 0;
            while k < N {
                if is_named(line(k), "host") {
                    hosts += 1;
                    host_line = k;
                }
                cls += is_named(line(k), "content-length") as usize;
                tes += is_named(line(k), "transfer-encoding") as usize;
                k += 1;
            }
            let mut body_rules = true;
            for p in [parse as fn(&[u8]) -> Parse, parse_head] {
                // SAFETY: Kani runs one thread.
                unsafe {
                    HEAD_TEXT = r.as_ptr() as usize;
                    HEAD_LINES = N;
                    HEAD_LINE_LEN = SL;
                    HEAD_FROM = 0;
                }
                let a = p(&r);
                if hosts >= 2 || cls >= 2 {
                    assert!(bad(&a) == Some(400));
                }
                if body_rules && tes >= 1 && (cls >= 1 || http10) {
                    assert!(bad(&a) == Some(400));
                }
                if let Parse::Ok(h) = &a {
                    assert!(hosts == 1);
                    let v = value_of(line(host_line));
                    let name = v.rsplit_once(':').map_or(v, |(h, _)| h);
                    assert!(!h.host.is_empty() && h.host.len() == name.len());
                    let mut i = 0;
                    while i < name.len() {
                        assert!(h.host.as_bytes()[i] == name.as_bytes()[i].to_ascii_lowercase());
                        i += 1;
                    }
                }
                kani::cover!(matches!(a, Parse::Ok(_)), "a head is taken");
                core::mem::forget(a);
                body_rules = false;
            }
        }
    };
}
smuggle_lines!(smuggle_lines_2, 2, 24, 26);
smuggle_lines!(smuggle_lines_3, 3, 24, 26);
smuggle_lines!(smuggle_lines_4, 4, 24, 26);
// the same with lines of 20 bytes ("transfer-encoding:" and a 2-byte value still fit)
smuggle_lines!(smuggle_lines_2_20, 2, 20, 22);
smuggle_lines!(smuggle_lines_3_20, 3, 20, 22);

/// The most lines [`smuggle_kinds`] takes (within [`field_pre`]: at most [`FIELDS_BEFORE`] before
/// a line).
const KIND_LINES: usize = FIELDS_BEFORE + 1;
/// The longest value a line of [`smuggle_kinds`] has.
const KIND_VALUE: usize = 8;
/// Line `i` of [`smuggle_kinds`]: its kind and value (pointer and length in the harness's
/// buffer), and which line `field` is asked about next; set by the harness.
static mut KINDS: [Kind; KIND_LINES] = [Kind::Other; KIND_LINES];
static mut VALUES: [(*const u8, usize); KIND_LINES] = [(core::ptr::null(), 0); KIND_LINES];
static mut NEXT_LINE: usize = 0;
static mut KIND_N: usize = 0;

/// `field` in [`smuggle_kinds`]: line `i` (by the order `parse_end` asks, the head's order) is
/// any line of kind `KINDS[i]` with value `VALUES[i]` — any outcome [`field_spec_kind`] allows for
/// them (its precondition [`field_pre`] asserted), drawn as in [`field_by_spec`]. Every real line
/// has some kind and value ([`field_spec`] is [`field_spec_kind`] of them), and the harness takes
/// every kind and value, so this covers every line `field` may get. The value is a slice of the
/// harness's own buffer, not of the line: `parse_end` reads the Host only by its bytes (character
/// check, `rsplit_once(':')`, lowercasing into a new string), the TE values only through
/// `te_refused` (by its specification here, which does not read them), and never by where they
/// are in the head; [`field_spec_kind`] compares them by address and length with this same value.
fn field_by_kind<'a>(l: &'a str, _version: &str, f: &mut Fields<'a>) -> Result<(), u16> {
    // SAFETY: Kani runs one thread.
    let (i, n) = unsafe { (NEXT_LINE, KIND_N) };
    assert!(i < n && l == "x", "field is asked about the head's lines, in order");
    // SAFETY: as above.
    let (k, (at, len)) = unsafe { (KINDS[i], VALUES[i]) };
    unsafe { NEXT_LINE = i + 1 };
    // SAFETY: the harness's value buffer outlives `parse` (it is the harness's local), ASCII. (A
    // pointer, not an address: an integer cast back to a pointer may point anywhere for CBMC.)
    let v: &'a str = unsafe { core::str::from_utf8_unchecked(core::slice::from_raw_parts(at, len)) };
    let pre = view(f);
    assert!(field_pre(&pre), "field_spec is proven up to FIELDS_BEFORE fields");
    let r: Result<(), u16> = if kani::any() { Ok(()) } else { Err(kani::any()) };
    if kani::any() {
        f.host = Some(v);
    }
    if kani::any() {
        f.clen = Some(kani::any());
    }
    if kani::any() {
        f.te.push(v);
    }
    f.headers.push((String::new(), String::new()));
    f.expect_continue = kani::any();
    f.keep_alive = kani::any();
    kani::assume(field_spec_kind(k, v, &pre, &view(f), r));
    r
}

/// The smuggling rules on any head of `N` header lines of any kinds — Host, Content-Length,
/// Transfer-Encoding, other — with any values up to [`KIND_VALUE`] ASCII bytes, in any order,
/// HTTP/1.1 or HTTP/1.0 (`http10`): with `field` by [`field_by_kind`] (so by its proven
/// specification, on lines of any length `field` is proven on) and `te_refused` by
/// [`te_refused_by_spec`], by `parse` and by `parse_head`: two Host lines — 400; two
/// Content-Length lines — 400; and by `parse` (the body rules): Content-Length and
/// Transfer-Encoding — 400; Transfer-Encoding in HTTP/1.0 — 400. A head either takes has exactly
/// one Host line, and its host is that line's value without the port, lowercased, not empty. The
/// head's bytes are fixed (each line is `x`: `field` is the only reader of a line), so
/// `split("\r\n")` and `find_end` are the real ones; `from_utf8` is [`from_utf8_ascii`] (it asserts
/// every byte is ASCII, where the answer is the same bytes: the real one's validation branches on the
/// buffer's alignment, which the model does not fix).
fn smuggle_kinds<const N: usize>(http10: bool) {
    // the head: request line, N lines "x", blank line
    let mut r = [b'x'; 64];
    let rl: &[u8] = if http10 { b"GET / HTTP/1.0\r\n" } else { REQ_LINE };
    r[..rl.len()].copy_from_slice(rl);
    let mut at = rl.len();
    let mut k = 0;
    while k < N {
        r[at + 1] = b'\r';
        r[at + 2] = b'\n';
        at += 3;
        k += 1;
    }
    r[at] = b'\r';
    r[at + 1] = b'\n';
    let head = &r[..at + 2];
    // the lines' kinds and values
    let mut bufs = [[0u8; KIND_VALUE]; KIND_LINES];
    let (mut hosts, mut cls, mut tes, mut host_line) = (0, 0, 0, 0);
    let mut k = 0;
    while k < N {
        let kind = match kani::any::<u8>() % 4 {
            0 => Kind::Host,
            1 => Kind::ContentLength,
            2 => Kind::TransferEncoding,
            _ => Kind::Other,
        };
        let b: [u8; KIND_VALUE] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= KIND_VALUE);
        let mut i = 0;
        while i < KIND_VALUE {
            kani::assume(b[i] < 0x80);
            i += 1;
        }
        bufs[k] = b;
        // SAFETY: Kani runs one thread.
        unsafe {
            KINDS[k] = kind;
            VALUES[k] = (bufs[k].as_ptr(), len);
        }
        if kind == Kind::Host {
            hosts += 1;
            host_line = k;
        }
        cls += (kind == Kind::ContentLength) as usize;
        tes += (kind == Kind::TransferEncoding) as usize;
        k += 1;
    }
    let mut body_rules = true;
    for p in [parse as fn(&[u8]) -> Parse, parse_head] {
        // SAFETY: Kani runs one thread.
        unsafe {
            NEXT_LINE = 0;
            KIND_N = N;
        }
        let a = p(head);
        if hosts >= 2 || cls >= 2 {
            assert!(bad(&a) == Some(400));
        }
        if body_rules && tes >= 1 && (cls >= 1 || http10) {
            assert!(bad(&a) == Some(400));
        }
        if let Parse::Ok(h) = &a {
            assert!(hosts == 1);
            // SAFETY: as in field_by_kind.
            let v = unsafe { core::str::from_utf8_unchecked(&bufs[host_line][..VALUES[host_line].1]) };
            let name = v.rsplit_once(':').map_or(v, |(h, _)| h);
            assert!(!h.host.is_empty() && h.host.len() == name.len());
            let mut i = 0;
            while i < name.len() {
                assert!(h.host.as_bytes()[i] == name.as_bytes()[i].to_ascii_lowercase());
                i += 1;
            }
        }
        kani::cover!(matches!(a, Parse::Ok(_)), "a head is taken");
        core::mem::forget(a);
        body_rules = false;
    }
}

macro_rules! smuggle_kinds {
    ($($name:ident $n:literal $http10:literal $unwind:literal;)*) => {$(
        #[kani::proof]
        // the head is 16 + 3N + 2 bytes (the unwind covers it), the values 8; loops over the values
        // get 9 by --unwindset (formal/kani_unwindset_run.sh), the unwinding checks stay on
        #[kani::unwind($unwind)]
        #[kani::stub(core::str::from_utf8, from_utf8_ascii)]
        #[kani::stub(core::slice::memchr::memchr, memchr_naive)]
        #[kani::stub(core::slice::memchr::memrchr, memrchr_naive)]
        #[kani::stub(str::rsplit_once, rsplit_once_ascii)]
        #[kani::stub(super::field, field_by_kind)]
        #[kani::stub(super::te_refused, te_refused_by_spec)]
        #[kani::stub(alloc::vec::Vec::new, vec_new_with_room)]
        #[kani::stub(alloc::vec::Vec::push, push_in_room)]
        fn $name() {
            smuggle_kinds::<$n>($http10);
        }
    )*};
}
// NOT proven (kani.spark-edge-core.http_smuggling is did_not_fit): on the same code 2_11 is
// green in one checkout and fails five __rust_dealloc checks in another (only the crate hash
// differs); 3_10 and 4_11 fail the same way. See the registry entry.
smuggle_kinds! {
    smuggle_kinds_2_11 2 false 34; smuggle_kinds_2_10 2 true 34;
    smuggle_kinds_3_11 3 false 34; smuggle_kinds_3_10 3 true 34;
    smuggle_kinds_4_11 4 false 34; smuggle_kinds_4_10 4 true 34;
}
