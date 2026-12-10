// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Property-based tests for Borders B1 & B2 (`edge/core/src/http.rs`):
//!   - B1 (`http_head`):
//!     * no panics and strict determinism on arbitrary byte sequences up to 8 KiB;
//!     * anti-smuggling: duplicate `Content-Length`, `Content-Length` + `Transfer-Encoding`
//!       in any order/case, `Transfer-Encoding` in HTTP/1.0, duplicate `Host` -> refused (`400`);
//!     * `te_refused` exhaustive invariants;
//!     * `parse_from` incremental split-invariance against `parse` under arbitrary chunk cuts;
//!     * `to_https` redirect safety (single header block, single `Location: https://...`, no CRLF injection).
//!   - B2 (`open_chunked` / `Chunked`):
//!     * no panics/overflow, strict `max` and `limit` bounds, terminal-state stability up to 8 KiB;
//!     * split-invariance: feeding any chunked stream (valid, with extensions/trailers, or hostile)
//!       in any arbitrary chunking (including empty chunks, 1-byte chunks, and `Chunk::Full` pauses)
//!       produces the exact same total consumed bytes, final `Chunk` state, and decoded body;
//!     * `field_ok` & `hop_by_hop` sanitization;
//!     * `response_head_open` framing and anti-splitting invariants;
//!     * multi-chunk `chunk_prefix` / `CHUNK_END` / `LAST_CHUNK` round-trip.
//!
//! Kani harnesses for the same properties are planned, not in this tree (VERIFICATION.md: B1, B2).

use proptest::prelude::*;
use spark_edge_core::http::{
    chunk_prefix, field_ok, hop_by_hop, parse, parse_from, parse_head, response_head_open,
    te_refused, to_https, Chunk, Chunked, Parse, BODY_MAX, CHUNK_END, HEAD_MAX, LAST_CHUNK,
};

fn cfg(cases: u32) -> ProptestConfig {
    ProptestConfig {
        cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// Strategy for a valid RFC 9110 token (`[A-Za-z0-9!#$%&'*+-.^_`|~]{1,12}`).
fn arb_token() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop::sample::select(
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.".to_vec(),
        ),
        1..=12,
    )
    .prop_map(|v| String::from_utf8(v).unwrap())
}

/// Strategy for a valid HTTP Host value (optional `:port`).
fn arb_host_value() -> impl Strategy<Value = String> {
    let label = prop::collection::vec(
        prop::sample::select(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-".to_vec()),
        1..=8,
    )
    .prop_map(|v| String::from_utf8(v).unwrap());
    (prop::collection::vec(label, 1..=3), prop::option::of(1u16..=65535)).prop_map(|(parts, port)| {
        let h = parts.join(".");
        match port {
            Some(p) => format!("{h}:{p}"),
            None => h,
        }
    })
}

/// Strategy for a valid HTTP request path starting with `/`.
fn arb_path() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop::sample::select(
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/-_.~?=&%+".to_vec(),
        ),
        0..=32,
    )
    .prop_map(|mut v| {
        v.insert(0, b'/');
        String::from_utf8(v).unwrap()
    })
}

/// Strategy for a valid safe header value (printable ASCII + HTAB).
fn arb_header_val() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop::sample::select(
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _-.,;:/=+\t".to_vec(),
        ),
        0..=24,
    )
    .prop_map(|v| String::from_utf8(v).unwrap())
}

/// Strategy that randomly mixes ASCII case of a static string.
fn arb_case(s: &'static str) -> impl Strategy<Value = String> {
    prop::collection::vec(any::<bool>(), s.len()).prop_map(move |flips| {
        s.bytes()
            .zip(flips)
            .map(|(b, up)| if up { b.to_ascii_uppercase() } else { b.to_ascii_lowercase() } as char)
            .collect()
    })
}

/// Strategy for arbitrary HTTP-like byte streams up to 8 KiB (mixing raw random bytes with
/// HTTP delimiters `\r\n`, `: `, `HTTP/1.1`, `Content-Length`, `Transfer-Encoding`).
fn arb_http_bytes_8k() -> impl Strategy<Value = Vec<u8>> {
    let frags: Vec<Vec<u8>> = vec![
        b"GET / HTTP/1.1\r\n".to_vec(),
        b"POST /api HTTP/1.0\r\n".to_vec(),
        b"HEAD //evil.test HTTP/1.1\r\n".to_vec(),
        b"Host: a.test\r\n".to_vec(),
        b"Host: :80\r\n".to_vec(),
        b"Content-Length: 0\r\n".to_vec(),
        b"Content-Length: 5\r\n".to_vec(),
        b"Transfer-Encoding: chunked\r\n".to_vec(),
        b"Connection: close\r\n".to_vec(),
        b"Expect: 100-continue\r\n".to_vec(),
        b"\r\n".to_vec(),
        b"\r\n\r\n".to_vec(),
        b": ".to_vec(),
        b" folded\r\n".to_vec(),
    ];
    prop_oneof![
        2 => prop::collection::vec(any::<u8>(), 0..=8192),
        3 => prop::collection::vec(
            prop_oneof![
                3 => prop::sample::select(frags),
                1 => prop::collection::vec(any::<u8>(), 0..=32),
            ],
            0..=32,
        )
        .prop_map(|parts| {
            let mut out: Vec<u8> = parts.into_iter().flatten().collect();
            out.truncate(8192);
            out
        }),
    ]
}

fn arb_valid_chunked() -> impl Strategy<Value = Vec<u8>> {
    (
        prop::collection::vec(
            (
                prop::collection::vec(any::<u8>(), 1..=64),
                prop::option::of(arb_header_val()),
                0usize..=4, // leading zeros
            ),
            0..=8,
        ),
        prop::collection::vec((arb_token(), arb_header_val()), 0..=4),
        prop::collection::vec(any::<u8>(), 0..=16), // trailing bytes after final CRLF
    )
        .prop_map(|(chunks, trailers, tail)| {
            let mut wire = Vec::new();
            for (data, ext, zeros) in chunks {
                for _ in 0..zeros {
                    wire.push(b'0');
                }
                wire.extend_from_slice(format!("{:x}", data.len()).as_bytes());
                if let Some(e) = ext {
                    wire.extend_from_slice(b" ;");
                    wire.extend_from_slice(e.as_bytes());
                }
                wire.extend_from_slice(b"\r\n");
                wire.extend_from_slice(&data);
                wire.extend_from_slice(b"\r\n");
            }
            wire.extend_from_slice(b"0\r\n");
            for (k, v) in trailers {
                wire.extend_from_slice(k.as_bytes());
                wire.extend_from_slice(b": ");
                wire.extend_from_slice(v.as_bytes());
                wire.extend_from_slice(b"\r\n");
            }
            wire.extend_from_slice(b"\r\n");
            wire.extend_from_slice(&tail);
            wire
        })
}

/// Strategy for chunked wire streams (mix of valid chunked bodies with extensions/trailers
/// and adversarial/random bytes) up to 4 KiB.
fn arb_chunked_wire() -> impl Strategy<Value = Vec<u8>> {
    let mutated_valid = (arb_valid_chunked(), any::<usize>(), any::<u8>()).prop_map(|(mut w, idx, b)| {
        if !w.is_empty() {
            let i = idx % w.len();
            w[i] = b;
        }
        w
    });

    prop_oneof![
        3 => arb_valid_chunked(),
        2 => mutated_valid,
        2 => prop::collection::vec(any::<u8>(), 0..=512),
    ]
}

// ---------------------------------------------------------------------------
// Border B1: edge/core `http_head`
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(cfg(512))]

    /// Totality, determinism, and structural bounds of `http::parse` and `http::parse_head`
    /// on any byte sequence up to 8 KiB.
    #[test]
    fn prop_http_head_no_panic_deterministic_up_to_8k(input in arb_http_bytes_8k()) {
        let r1 = parse(&input);
        let r2 = parse(&input);
        prop_assert_eq!(&r1, &r2, "http::parse must be deterministic");

        if let Parse::Ok(h) = &r1 {
            prop_assert!(h.head_len >= 4 && h.head_len <= input.len() && h.head_len <= HEAD_MAX);
            prop_assert!(!h.method.is_empty());
            prop_assert!(h.path.starts_with('/'));
            prop_assert!(h.headers.len() <= spark_proto::MAX_PAIRS);
            prop_assert!(h.body_len <= BODY_MAX);

            let mut cl_count = 0usize;
            let mut host_count = 0usize;
            let mut has_te = false;
            for (k, v) in &h.headers {
                prop_assert!(!k.is_empty());
                prop_assert!(!k.bytes().any(|c| c == b':' || c <= b' ' || c == 0x7f));
                prop_assert!(!v.bytes().any(|c| c == b'\r' || c == b'\n' || c == 0));
                if k == "content-length" {
                    cl_count += 1;
                }
                if k == "host" {
                    host_count += 1;
                }
                if k == "transfer-encoding" {
                    has_te = true;
                }
            }
            prop_assert_eq!(host_count, 1, "accepted Head must have exactly one Host");
            prop_assert!(cl_count <= 1, "accepted Head must have at most one Content-Length");
            prop_assert!(!(cl_count > 0 && has_te), "CL + TE smuggling must never be accepted");
            prop_assert_eq!(h.chunked, has_te);
            if h.chunked {
                prop_assert!(!h.http10, "chunked TE must never be accepted in HTTP/1.0");
            }
        }

        let rh1 = parse_head(&input);
        let rh2 = parse_head(&input);
        prop_assert_eq!(&rh1, &rh2, "http::parse_head must be deterministic");
        if let Parse::Ok(h) = &rh1 {
            prop_assert!(h.head_len >= 4 && h.head_len <= input.len() && h.head_len <= HEAD_MAX);
        }
    }

    /// Anti-smuggling invariants on structured requests:
    ///  - two `Content-Length` headers (even identical values) -> `Bad(400)`;
    ///  - `Content-Length` + `Transfer-Encoding` (either order, any case) -> `Bad(400)`;
    ///  - `Transfer-Encoding` in `HTTP/1.0` -> `Bad(400)`;
    ///  - two `Host` headers -> `Bad(400)`.
    #[test]
    fn prop_http_head_smuggling_always_refused(
        host in arb_host_value(),
        path in arb_path(),
        cl1 in 0usize..=1024,
        cl2 in 0usize..=1024,
        cl_name1 in arb_case("content-length"),
        cl_name2 in arb_case("content-length"),
        te_name in arb_case("transfer-encoding"),
        te_val in arb_case("chunked"),
        te_first in any::<bool>(),
    ) {
        // 1. Duplicate Content-Length -> 400
        let dup_cl = format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\n{cl_name1}: {cl1}\r\n{cl_name2}: {cl2}\r\n\r\n"
        );
        prop_assert_eq!(parse(dup_cl.as_bytes()), Parse::Bad(400), "duplicate CL must be 400");

        // 2. Content-Length + Transfer-Encoding (either order) -> 400
        let cl_te = if te_first {
            format!("POST {path} HTTP/1.1\r\nHost: {host}\r\n{te_name}: {te_val}\r\n{cl_name1}: {cl1}\r\n\r\n")
        } else {
            format!("POST {path} HTTP/1.1\r\nHost: {host}\r\n{cl_name1}: {cl1}\r\n{te_name}: {te_val}\r\n\r\n")
        };
        prop_assert_eq!(parse(cl_te.as_bytes()), Parse::Bad(400), "CL+TE smuggling must be 400");

        // 3. Transfer-Encoding in HTTP/1.0 -> 400
        let te_10 = format!("POST {path} HTTP/1.0\r\nHost: {host}\r\n{te_name}: {te_val}\r\n\r\n");
        prop_assert_eq!(parse(te_10.as_bytes()), Parse::Bad(400), "TE in HTTP/1.0 must be 400");

        // 4. Duplicate Host -> 400
        let dup_host = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nHost: {host}\r\n\r\n");
        prop_assert_eq!(parse(dup_host.as_bytes()), Parse::Bad(400), "duplicate Host must be 400");
    }

    /// Direct `te_refused` invariant.
    #[test]
    fn prop_http_head_te_refused_invariants(
        ver_idx in 0usize..3,
        clen in any::<bool>(),
        fields in prop::collection::vec(
            prop::collection::vec(
                prop::sample::select(vec![
                    "", " ", "\t", "chunked", "CHUNKED", "Chunked", "gzip", "deflate", "br", "identity",
                ]),
                0..=4,
            )
            .prop_map(|items| items.join(", ")),
            1..=3,
        ),
    ) {
        let version = ["HTTP/1.1", "HTTP/1.0", "HTTP/2"][ver_idx];
        let refs: Vec<&str> = fields.iter().map(String::as_str).collect();
        let res = te_refused(&refs, version, clen);

        if clen || version != "HTTP/1.1" {
            prop_assert_eq!(res, Some(400));
            return Ok(());
        }

        let codings: Vec<&str> = refs
            .iter()
            .flat_map(|f| f.split(','))
            .map(|c| c.trim_matches(|ch| ch == ' ' || ch == '\t'))
            .filter(|c| !c.is_empty())
            .collect();

        if res.is_none() {
            prop_assert_eq!(codings.len(), 1);
            prop_assert!(codings[0].eq_ignore_ascii_case("chunked"));
        } else {
            prop_assert!(matches!(res, Some(400) | Some(501)));
            // Must accept iff the single non-empty coding is `chunked`.
            prop_assert!(!(codings.len() == 1 && codings[0].eq_ignore_ascii_case("chunked")));
        }
    }

    /// Incremental `parse_from` equivalence to `parse` across arbitrary multi-step growth
    /// (including 1-byte increments and repeated zero-growth polls).
    #[test]
    fn prop_http_head_parse_from_matches_parse(
        input in arb_http_bytes_8k(),
        raw_cuts in prop::collection::vec(any::<usize>(), 0..=24),
    ) {
        let mut cuts: Vec<usize> = raw_cuts.iter().map(|&c| c % (input.len() + 1)).collect();
        cuts.sort_unstable();
        cuts.push(input.len());

        let mut scanned = 0usize;
        for end in cuts {
            let step = parse_from(&input[..end], &mut scanned);
            let direct = parse(&input[..end]);
            prop_assert_eq!(&step, &direct);
            match step {
                Parse::Need => {
                    prop_assert_eq!(scanned, end.min(HEAD_MAX));
                }
                Parse::Ok(_) | Parse::Bad(_) => {
                    prop_assert_eq!(scanned, 0, "scanned must reset to 0 on terminal Parse");
                    break;
                }
            }
        }
    }

    /// `to_https` redirect invariants: single UTF-8 header block ending in `\r\n\r\n`,
    /// status 301 (GET/HEAD) or 308 (others), single `location: https://...`, `connection: close`,
    /// no CRLF/NUL injection, and `//evil` paths sanitized to `/`.
    #[test]
    fn prop_http_head_to_https_no_header_injection(
        method in prop::sample::select(vec!["GET", "HEAD", "POST", "PUT", "DELETE"]),
        path in prop_oneof![arb_path(), Just("//evil.test/steal".to_string())],
        host in arb_host_value(),
    ) {
        let raw = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let Parse::Ok(h) = parse_head(raw.as_bytes()) else {
            return Ok(());
        };
        let resp = to_https(&h);
        let end = resp.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4);
        prop_assert!(end.is_some(), "to_https must emit header terminator");
        let end = end.unwrap();
        let head = core::str::from_utf8(&resp[..end]).expect("redirect head must be UTF-8");
        let want_prefix = if method == "GET" || method == "HEAD" { "HTTP/1.1 301 " } else { "HTTP/1.1 308 " };
        prop_assert!(head.starts_with(want_prefix));

        let mut loc_count = 0usize;
        let mut close_seen = false;
        for line in head[..head.len() - 4].split("\r\n").skip(1) {
            prop_assert!(!line.bytes().any(|c| c == b'\r' || c == b'\n' || c == 0));
            if let Some(loc) = line.strip_prefix("location: ") {
                prop_assert!(loc.starts_with("https://"));
                if path.starts_with("//") {
                    let want = format!("https://{}/", h.host);
                    prop_assert_eq!(loc, want.as_str(), "protocol-relative // path must collapse to /");
                }
                loc_count += 1;
            }
            if line == "connection: close" {
                close_seen = true;
            }
        }
        prop_assert_eq!(loc_count, 1);
        prop_assert!(close_seen);
    }
}

/// Found while writing these properties: `Host: :80` passed the
/// character check, and stripping the port left an empty host (a redirect to `https:///`). Now a 400.
#[test]
fn host_with_only_a_port_is_refused() {
    for h in [":80", ":", ":443"] {
        let r = parse(format!("GET / HTTP/1.1\r\nHost: {h}\r\n\r\n").as_bytes());
        assert!(matches!(r, Parse::Bad(400)), "Host `{h}`");
    }
}

// ---------------------------------------------------------------------------
// Border B2: edge/core `open_chunked` (`Chunked`, `field_ok`, `hop_by_hop`, `response_head_open`)
// ---------------------------------------------------------------------------

/// Feed `wire` into `dec` split at arbitrary `cuts`, optionally inserting empty chunks and
/// optionally throttling `limit` in small steps (`Chunk::Full` -> grant more room).
fn feed_chunked_split(
    mut dec: Chunked,
    wire: &[u8],
    cuts: &[usize],
    insert_empty: bool,
    step_limit: Option<usize>,
) -> (usize, Chunk, Vec<u8>) {
    let mut pts: Vec<usize> = cuts.iter().map(|&c| c % (wire.len() + 1)).collect();
    pts.sort_unstable();
    pts.push(wire.len());

    let mut pieces: Vec<&[u8]> = Vec::with_capacity(pts.len() * 2);
    let mut prev = 0;
    for &end in &pts {
        if insert_empty {
            pieces.push(&[]);
        }
        pieces.push(&wire[prev..end]);
        prev = end;
    }
    if insert_empty {
        pieces.push(&[]);
    }

    let mut out = Vec::new();
    let mut total_consumed = 0usize;
    let mut cur_limit = step_limit.unwrap_or(usize::MAX);
    let mut last_st = Chunk::Need;

    for piece in pieces {
        let mut off = 0usize;
        loop {
            let (n, st) = dec.feed(&piece[off..], &mut out, cur_limit);
            off += n;
            total_consumed += n;
            last_st = st;
            match st {
                Chunk::Full => {
                    assert_eq!(out.len(), cur_limit);
                    let inc = step_limit.unwrap_or(1).max(1);
                    cur_limit = cur_limit.saturating_add(inc);
                }
                Chunk::Need => {
                    assert_eq!(off, piece.len());
                    break;
                }
                Chunk::Done | Chunk::Bad(_) => {
                    return (total_consumed, st, out);
                }
            }
        }
    }
    (total_consumed, last_st, out)
}

proptest! {
    #![proptest_config(cfg(512))]

    /// `Chunked::feed` never panics or overflows on arbitrary bytes up to 8 KiB and arbitrary
    /// bounds; decoded output respects `max` and `limit`, `out.len() == dec.got()`, and terminal
    /// states (`Done` / `Bad`) stay terminal and consume 0 extra bytes.
    #[test]
    fn prop_open_chunked_bounds_and_terminal_up_to_8k(
        input in prop_oneof![
            2 => prop::collection::vec(any::<u8>(), 0..=8192),
            3 => arb_chunked_wire(),
        ],
        max in 0usize..=4096,
        framing_max in 0usize..=4096,
        trailer_max in 0usize..=1024,
        limit in 0usize..=4096,
        extra in prop::collection::vec(any::<u8>(), 0..=16),
    ) {
        let mut dec = Chunked::bounded(max, framing_max, trailer_max);
        let mut out = Vec::new();
        let (consumed, st) = dec.feed(&input, &mut out, limit);

        prop_assert!(consumed <= input.len());
        prop_assert_eq!(out.len(), dec.got());
        prop_assert!(out.len() <= max);
        prop_assert!(out.len() <= limit);

        match st {
            Chunk::Done => {
                prop_assert!(dec.done());
                prop_assert_eq!(dec.left(), 0);
                let (c2, st2) = dec.feed(&extra, &mut out, limit);
                prop_assert_eq!((c2, st2), (0, Chunk::Done));
            }
            Chunk::Bad(code) => {
                prop_assert!(code == 400 || code == 413 || code == 431);
                prop_assert!(!dec.done());
                let (c2, st2) = dec.feed(&extra, &mut out, limit);
                prop_assert_eq!((c2, st2), (0, Chunk::Bad(code)));
            }
            Chunk::Full => {
                prop_assert_eq!(out.len(), limit);
            }
            Chunk::Need => {
                prop_assert_eq!(consumed, input.len());
            }
        }
    }

    /// Main Border B2 property — split-invariance: feeding ANY chunked stream (valid, with
    /// extensions/trailers, mutated, or random bytes) under ANY split (random cuts, empty chunks,
    /// `Chunk::Full` backpressure steps, and 1-byte-at-a-time split) produces the EXACT same
    /// `(total_consumed, final_state, decoded_body)` as feeding it whole in one call.
    #[test]
    fn prop_open_chunked_split_invariance(
        wire in arb_chunked_wire(),
        cuts in prop::collection::vec(any::<usize>(), 0..=32),
        insert_empty in any::<bool>(),
        max in 0usize..=1024,
        framing_max in 1usize..=2048,
        trailer_max in 1usize..=512,
        step_lim in prop::option::of(1usize..=32),
    ) {
        let mut whole_dec = Chunked::bounded(max, framing_max, trailer_max);
        let mut whole_out = Vec::new();
        let (n_whole, st_whole) = whole_dec.feed(&wire, &mut whole_out, usize::MAX);

        let (n_split, st_split, split_out) = feed_chunked_split(
            Chunked::bounded(max, framing_max, trailer_max),
            &wire,
            &cuts,
            insert_empty,
            step_lim,
        );
        prop_assert_eq!(n_split, n_whole, "total consumed bytes must be split-invariant");
        prop_assert_eq!(st_split, st_whole, "final Chunk state must be split-invariant");
        prop_assert_eq!(&split_out, &whole_out, "decoded payload must be split-invariant");

        // Also test 1-byte-at-a-time split on wires <= 256 bytes.
        if wire.len() <= 256 {
            let one_byte_cuts: Vec<usize> = (0..=wire.len()).collect();
            let (n_one, st_one, out_one) = feed_chunked_split(
                Chunked::bounded(max, framing_max, trailer_max),
                &wire,
                &one_byte_cuts,
                false,
                None,
            );
            prop_assert_eq!(n_one, n_whole);
            prop_assert_eq!(st_one, st_whole);
            prop_assert_eq!(&out_one, &whole_out);
        }
    }

    /// `field_ok` & `hop_by_hop` sanitization invariants.
    #[test]
    fn prop_open_chunked_field_ok_and_hop_by_hop(
        k_bytes in prop::collection::vec(any::<u8>(), 0..=24),
        v_bytes in prop::collection::vec(any::<u8>(), 0..=24),
        hop_name in prop_oneof![
            arb_case("content-length"),
            arb_case("transfer-encoding"),
            arb_case("connection"),
            arb_case("keep-alive"),
            arb_case("upgrade"),
            arb_case("te"),
            arb_case("trailer"),
            (arb_case("proxy-"), arb_token()).prop_map(|(p, t)| format!("{p}{t}")),
        ],
    ) {
        prop_assert!(hop_by_hop(&hop_name), "hop-by-hop header `{hop_name}` must be caught");

        if let (Ok(k), Ok(v)) = (core::str::from_utf8(&k_bytes), core::str::from_utf8(&v_bytes)) {
            if field_ok(k, v) {
                prop_assert!(!k.is_empty());
                prop_assert!(!k.bytes().any(|c| c == b':' || c <= b' ' || c == 0x7f));
                prop_assert!(!v.bytes().any(|c| (c < 0x20 && c != b'\t') || c == 0x7f));
            }
        }
    }

    /// `response_head_open` invariants for any status, flags, and untrusted app headers
    /// (including hostile CRLF/NUL/hop-by-hop injection attempts).
    #[test]
    fn prop_open_chunked_response_head_invariants(
        status in any::<u16>(),
        keep in any::<bool>(),
        head_only in any::<bool>(),
        chunked in any::<bool>(),
        app_headers in prop::collection::vec(
            (
                prop_oneof![
                    arb_token(),
                    arb_case("content-length"),
                    arb_case("transfer-encoding"),
                    arb_case("connection"),
                    Just("Proxy-Authenticate".to_string()),
                    Just("Bad\r\nHeader".to_string()),
                ],
                prop_oneof![
                    arb_header_val(),
                    Just("ok\r\nInjected: yes".to_string()),
                    Just("val\0nul".to_string()),
                ],
            ),
            0..=6,
        ),
    ) {
        let (head, body) = response_head_open(status, &app_headers, keep, head_only, chunked);

        let st = if (100..=999).contains(&status) { status } else { 500 };
        let no_body = head_only || st < 200 || st == 204 || st == 304;
        prop_assert_eq!(body, !no_body);

        let end = head.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4);
        prop_assert_eq!(end, Some(head.len()), "response_head_open must be a single header block");

        let text = core::str::from_utf8(&head).expect("open head must be valid UTF-8");
        let mut te_chunked = 0usize;
        let mut conn_keep = 0usize;
        let mut conn_close = 0usize;
        for line in text[..text.len() - 4].split("\r\n").skip(1) {
            prop_assert!(!line.bytes().any(|c| c == b'\r' || c == b'\n' || c == 0));
            let (name, val) = line.split_once(':').expect("header line must contain colon");
            prop_assert!(!name.eq_ignore_ascii_case("content-length"));
            if name.eq_ignore_ascii_case("transfer-encoding") {
                prop_assert_eq!(val.trim(), "chunked");
                te_chunked += 1;
            }
            if name.eq_ignore_ascii_case("connection") {
                match val.trim() {
                    "keep-alive" => conn_keep += 1,
                    "close" => conn_close += 1,
                    other => prop_assert!(false, "unexpected connection value: {other}"),
                }
            }
        }

        prop_assert_eq!(te_chunked, usize::from(body && chunked));
        let expect_keep = keep && (chunked || no_body);
        prop_assert_eq!(conn_keep, usize::from(expect_keep));
        prop_assert_eq!(conn_close, usize::from(!expect_keep));
    }

    /// Multi-chunk round-trip: `chunk_prefix` + `CHUNK_END` + `LAST_CHUNK` decoded by `Chunked::feed`
    /// both whole and under arbitrary splits recovers the exact concatenated payload.
    #[test]
    fn prop_open_chunked_multi_chunk_roundtrip(
        chunks in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..=64), 0..=16),
        cuts in prop::collection::vec(any::<usize>(), 0..=24),
    ) {
        let mut wire = Vec::new();
        let mut expected = Vec::new();
        for c in &chunks {
            wire.extend_from_slice(&chunk_prefix(c.len()));
            wire.extend_from_slice(c);
            wire.extend_from_slice(CHUNK_END);
            expected.extend_from_slice(c);
        }
        wire.extend_from_slice(LAST_CHUNK);

        let mut dec = Chunked::new(expected.len());
        let mut out = Vec::new();
        let (consumed, st) = dec.feed(&wire, &mut out, usize::MAX);
        prop_assert_eq!(consumed, wire.len());
        prop_assert_eq!(st, Chunk::Done);
        prop_assert_eq!(&out, &expected);

        let (n_s, st_s, out_s) = feed_chunked_split(Chunked::new(expected.len()), &wire, &cuts, true, Some(7));
        prop_assert_eq!(n_s, wire.len());
        prop_assert_eq!(st_s, Chunk::Done);
        prop_assert_eq!(out_s, expected);
    }
}
