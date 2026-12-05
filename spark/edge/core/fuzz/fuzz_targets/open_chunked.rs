// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The head and the body framing of an answer of unknown length (`http::response_head_open`,
//! `chunk_prefix`, `CHUNK_END`, `LAST_CHUNK`, as `Edge::respond_open` / `open_piece` /
//! `respond_end` put them on the wire) from any app fields, any status and any pieces.
//!
//! Checked: no panic; the head is one well-formed header block (`check::well_formed`) with no
//! `content-length` and none of the app's hop-by-hop fields; `transfer-encoding: chunked` exactly
//! when a body follows and the request is HTTP/1.1, `connection` once and keep-alive only where the
//! end of the body is not the connection's; the pieces framed as the edge frames them (an empty one
//! skipped: it would be the last chunk) read back by a chunked reader — whole, in any split — as
//! their concatenation, ending exactly at the last chunk, and never "done" before it.
#![no_main]
use libfuzzer_sys::fuzz_target;
use spark_edge_core::http;

#[path = "check.rs"]
mod check;

fuzz_target!(|data: &[u8]| {
    if data.len() < 5 {
        return;
    }
    let status = u16::from_le_bytes([data[0], data[1]]);
    let flags = data[2];
    let (keep, head_only, chunked) = (flags & 1 != 0, flags & 2 != 0, flags & 4 != 0);
    let n_fields = (data[3] % 8) as usize;
    let split = data[4] as usize;
    // the rest: fields (name, value) and then the pieces, separated by 0xff
    let mut parts = data[5..].split(|&b| b == 0xff);
    let mut headers = Vec::new();
    for _ in 0..n_fields {
        let (Some(k), Some(v)) = (parts.next(), parts.next()) else { break };
        headers.push((String::from_utf8_lossy(k).into_owned(), String::from_utf8_lossy(v).into_owned()));
    }
    let pieces: Vec<&[u8]> = parts.collect();

    let (head, body) = http::response_head_open(status, &headers, keep, head_only, chunked);
    let end = check::well_formed(&head);
    assert_eq!(end, head.len(), "one header block, nothing after it");
    let text = std::str::from_utf8(&head).expect("the head is text");
    let lines: Vec<String> = text[..text.len() - 4].split("\r\n").skip(1).map(|l| l.to_ascii_lowercase()).collect();
    let st = if (100..=999).contains(&status) { status } else { 500 };
    assert!(text.starts_with(&format!("HTTP/1.1 {st} ")), "{text:?}");
    let no_body = head_only || st < 200 || st == 204 || st == 304;
    assert_eq!(body, !no_body, "{text:?}");
    let name = |l: &String| l.split_once(':').map(|(k, _)| k.to_string()).unwrap_or_default();
    assert!(!lines.iter().any(|l| name(l) == "content-length"), "no length: {text:?}");
    let te: Vec<&String> = lines.iter().filter(|l| name(l) == "transfer-encoding").collect();
    if body && chunked {
        assert!(te.len() == 1 && te[0] == "transfer-encoding: chunked", "{text:?}");
    } else {
        assert!(te.is_empty(), "{text:?}");
    }
    let conn: Vec<&String> = lines.iter().filter(|l| name(l) == "connection").collect();
    let kept = keep && (chunked || no_body);
    assert!(conn.len() == 1 && conn[0] == if kept { "connection: keep-alive" } else { "connection: close" }, "{text:?}");
    for l in &lines {
        let n = name(l);
        assert!(!http::hop_by_hop(&n) || n == "connection" || n == "transfer-encoding", "the app's {n}: {text:?}");
    }
    if !(body && chunked) {
        return;
    }
    // the body as the edge writes it
    let mut wire = Vec::new();
    let mut want = Vec::new();
    for p in &pieces {
        if p.is_empty() {
            continue;
        }
        wire.extend_from_slice(&http::chunk_prefix(p.len()));
        wire.extend_from_slice(p);
        wire.extend_from_slice(http::CHUNK_END);
        want.extend_from_slice(p);
    }
    let body_end = wire.len();
    wire.extend_from_slice(http::LAST_CHUNK);
    // read back in pieces of `split + 1` bytes (and whole)
    for step in [split + 1, wire.len()] {
        let mut dec = http::Chunked::bounded(usize::MAX, usize::MAX, usize::MAX);
        let mut out = Vec::new();
        let mut at = 0;
        let mut done = false;
        while at < wire.len() {
            let to = (at + step).min(wire.len());
            let (n, st) = dec.feed(&wire[at..to], &mut out, usize::MAX);
            match st {
                http::Chunk::Done => {
                    assert_eq!(at + n, wire.len(), "done exactly at the last chunk");
                    done = true;
                    break;
                }
                http::Chunk::Need => assert_eq!(n, to - at, "all of it taken"),
                x => panic!("{x:?} at {at} of {}", wire.len()),
            }
            at = to;
        }
        assert!(done, "the last chunk ends the body");
        assert!(out == want, "the pieces read back in order");
    }
    // cut before the last chunk (a source that broke off): never whole
    let mut dec = http::Chunked::bounded(usize::MAX, usize::MAX, usize::MAX);
    let mut out = Vec::new();
    let (_, st) = dec.feed(&wire[..body_end], &mut out, usize::MAX);
    assert_eq!(st, http::Chunk::Need, "a body cut short is not whole");
    assert!(out == want);
});
