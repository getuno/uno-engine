// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later

//! Property-based tests for boundary B8 (`fetch/core`: `dns.rs` and `http.rs`):
//! - DNS parser totality, determinism, query/answer round-trip, CNAME chain & loop bounds,
//!   compression pointer loop termination, and `Resolver` inflight bounds.
//! - HTTP/1.1 `RespParser` totality, determinism, split-invariance (whole vs arbitrary cuts
//!   vs `streamed`), chunked transfer framing, Content-Length/interim/EOF validation, and
//!   request head serialization safety.

use core::net::Ipv4Addr;
use std::collections::BTreeSet;

use proptest::prelude::*;
use smoltcp::iface::SocketSet;
use spark_fetch_core::dns::{
    Answer, DnsConfig, DnsFail, MAX_ADDRS, Parsed, Resolver, norm, parse_answer, query_packet,
};
use spark_fetch_core::http::{
    BadResp, HEAD_MAX, HOP_BY_HOP, METHODS, Progress, RespParser, is_token, request_head,
    request_head_absolute, value_ok,
};
use spark_proto::RespHead;
use url::Url;

fn cfg() -> ProptestConfig {
    ProptestConfig {
        cases: 512,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// Build an uncompressed DNS wire name from a valid dotted hostname.
fn encode_dns_name(name: &str) -> Vec<u8> {
    let q = query_packet(0, name).expect("valid dns name");
    q[12..q.len() - 4].to_vec()
}

/// Build a DNS response packet matching `(id, name)` with given flags/rcode and records.
fn build_dns_answer(
    id: u16,
    name: &str,
    f1: u8,
    f2: u8,
    recs: &[(&str, u16, u16, u32, Vec<u8>)],
) -> Vec<u8> {
    let mut p = query_packet(id, name).expect("valid dns name");
    p[2] = f1;
    p[3] = f2;
    let an = recs.len() as u16;
    p[6..8].copy_from_slice(&an.to_be_bytes());
    for (owner, typ, class, ttl, data) in recs {
        p.extend_from_slice(&encode_dns_name(owner));
        p.extend_from_slice(&typ.to_be_bytes());
        p.extend_from_slice(&class.to_be_bytes());
        p.extend_from_slice(&ttl.to_be_bytes());
        p.extend_from_slice(&(data.len() as u16).to_be_bytes());
        p.extend_from_slice(data);
    }
    p
}

fn arb_dns_label() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            Just(b'a'),
            Just(b'b'),
            Just(b'c'),
            Just(b'0'),
            Just(b'9'),
            Just(b'-'),
        ],
        1..=12,
    )
    .prop_map(|v| String::from_utf8(v).unwrap())
}

fn arb_valid_dns_name() -> impl Strategy<Value = String> {
    prop::collection::vec(arb_dns_label(), 1..=4).prop_map(|labels| labels.join("."))
}

fn arb_ipv4() -> impl Strategy<Value = Ipv4Addr> {
    (any::<u8>(), any::<u8>(), any::<u8>(), any::<u8>())
        .prop_map(|(a, b, c, d)| Ipv4Addr::new(a, b, c, d))
}

/// Feed `bytes` through `RespParser::new` in the given chunks, then call `eof(clean)` if not done.
fn parse_chunks(
    bytes: &[u8],
    chunk_sizes: &[usize],
    max_body: usize,
    head_req: bool,
    clean_eof: bool,
) -> Result<(RespHead, Vec<u8>), BadResp> {
    let mut p = RespParser::new(max_body, head_req);
    let mut off = 0usize;
    let mut i = 0usize;
    while off < bytes.len() {
        let step = chunk_sizes[i % chunk_sizes.len()].max(1);
        let end = (off + step).min(bytes.len());
        i += 1;
        if p.feed(&bytes[off..end])? == Progress::Done {
            return Ok(p.take());
        }
        off = end;
    }
    match p.eof(clean_eof)? {
        Progress::Done => Ok(p.take()),
        _ => Err(BadResp::Truncated),
    }
}

/// Feed `bytes` through `RespParser::streamed`, draining `take_body()` after every chunk.
fn parse_streamed_chunks(
    bytes: &[u8],
    chunk_sizes: &[usize],
    max_body: usize,
    head_req: bool,
    clean_eof: bool,
) -> Result<(RespHead, Vec<u8>), BadResp> {
    let mut p = RespParser::streamed(max_body, head_req);
    let mut body = Vec::new();
    let mut off = 0usize;
    let mut i = 0usize;
    while off < bytes.len() {
        let step = chunk_sizes[i % chunk_sizes.len()].max(1);
        let end = (off + step).min(bytes.len());
        i += 1;
        let prog = p.feed(&bytes[off..end])?;
        if p.pending() > 0 {
            body.extend_from_slice(&p.take_body());
        }
        if prog == Progress::Done {
            let (head, rest) = p.take();
            body.extend_from_slice(&rest);
            return Ok((head, body));
        }
        off = end;
    }
    match p.eof(clean_eof)? {
        Progress::Done => {
            let (head, rest) = p.take();
            body.extend_from_slice(&rest);
            Ok((head, body))
        }
        _ => Err(BadResp::Truncated),
    }
}

/// Strategy generating a mix of completely arbitrary bytes and mutated HTTP/1.1 responses.
fn arb_http_bytes(max_len: usize) -> impl Strategy<Value = Vec<u8>> {
    let raw = prop::collection::vec(any::<u8>(), 0..=max_len);
    let mutated = (
        prop_oneof![
            Just(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec()),
            Just(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;a=b\r\nhello\r\n0\r\nX-T: 1\r\n\r\n".to_vec()),
            Just(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\nbody".to_vec()),
            Just(b"HTTP/1.1 204 No Content\r\nContent-Length: 99\r\n\r\n".to_vec()),
            Just(b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec()),
            Just(b"HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\n12345".to_vec()),
        ],
        prop::collection::vec((0u8..4, any::<usize>(), any::<u8>()), 0..=10),
    )
        .prop_map(move |(mut b, edits)| {
            for (op, idx, val) in edits {
                let len = b.len();
                match op {
                    0 if len < max_len => b.insert(idx % (len + 1), val),
                    1 if len > 0 => b[idx % len] = val,
                    2 if len > 0 => {
                        b.remove(idx % len);
                    }
                    _ if len > 0 => b.truncate(idx % (len + 1)),
                    _ => {}
                }
            }
            b
        });
    prop_oneof![raw, mutated]
}

fn arb_dns_bytes(max_len: usize) -> impl Strategy<Value = Vec<u8>> {
    let raw = prop::collection::vec(any::<u8>(), 0..=max_len);
    let mutated = (
        any::<u16>(),
        prop::collection::vec((0u8..4, any::<usize>(), any::<u8>()), 0..=12),
    )
        .prop_map(move |(id, edits)| {
            let mut p = build_dns_answer(
                id,
                "a.test",
                0x81,
                0x80,
                &[
                    ("a.test", 5, 1, 60, encode_dns_name("b.test")),
                    ("b.test", 1, 1, 30, vec![1, 2, 3, 4]),
                ],
            );
            for (op, idx, val) in edits {
                let len = p.len();
                match op {
                    0 if len < max_len => p.insert(idx % (len + 1), val),
                    1 if len > 0 => p[idx % len] = val,
                    2 if len > 0 => {
                        p.remove(idx % len);
                    }
                    _ if len > 0 => p.truncate(idx % (len + 1)),
                    _ => {}
                }
            }
            p
        });
    prop_oneof![raw, mutated]
}

proptest! {
    #![proptest_config(cfg())]

    // ------------------------------------------------------------------------
    // Part A: DNS (fetch/core/src/dns.rs)
    // ------------------------------------------------------------------------

    /// `dns::parse_answer` never panics on arbitrary or mutated bytes up to 4 KiB,
    /// is strictly deterministic, and always upholds `MAX_ADDRS` and uniqueness.
    #[test]
    fn dns_parse_answer_totality_and_determinism(
        pkt in arb_dns_bytes(4096),
        id in any::<u16>(),
        name in prop_oneof![Just("a.test".to_string()), arb_valid_dns_name()],
        match_id in any::<bool>(),
    ) {
        let query_id = if match_id && pkt.len() >= 2 {
            u16::from_be_bytes([pkt[0], pkt[1]])
        } else {
            id
        };
        let r1 = parse_answer(&pkt, query_id, &name);
        let r2 = parse_answer(&pkt, query_id, &name);
        prop_assert_eq!(&r1, &r2);

        if let Parsed::Answer(Answer::Addrs(addrs), _) = r1 {
            prop_assert!(!addrs.is_empty() && addrs.len() <= MAX_ADDRS);
            let unique: BTreeSet<Ipv4Addr> = addrs.iter().copied().collect();
            prop_assert_eq!(unique.len(), addrs.len());
        }
    }

    /// `dns::norm` (one trailing dot; askable names are fixed points), `dns::query_packet` validation contract, and round-trip
    /// through `dns::parse_answer` across A records, RCODEs, TC flag, and wrong id/name.
    #[test]
    fn dns_query_packet_and_answer_roundtrip(
        id in any::<u16>(),
        name in arb_valid_dns_name(),
        raw_str in ".{0,300}",
        a_recs in prop::collection::vec((arb_ipv4(), any::<u32>(), any::<bool>()), 0..=16),
    ) {
        // `norm` lowercases and drops one trailing dot, no more: `a..` becomes `a.`, which
        // `query_packet` refuses (an empty label). Every name that can be asked is a fixed point.
        let n1 = norm(&raw_str);
        prop_assert_eq!(&n1, &raw_str.strip_suffix('.').unwrap_or(&raw_str).to_ascii_lowercase());
        prop_assert!(!n1.bytes().any(|b| b.is_ascii_uppercase()));
        if query_packet(id, &n1).is_some() {
            prop_assert_eq!(&norm(&n1), &n1);
        }
        if raw_str.ends_with("..") {
            prop_assert!(query_packet(id, &n1).is_none());
        }

        // `query_packet` accepts iff non-empty, <= 253 bytes, and every dot-separated label is 1..=63 bytes.
        let expected_valid = !raw_str.is_empty()
            && raw_str.len() <= 253
            && raw_str.split('.').all(|l| !l.is_empty() && l.len() <= 63);
        prop_assert_eq!(query_packet(id, &raw_str).is_some(), expected_valid);

        // Valid name round-trip: TC, NXDOMAIN, SERVFAIL, and wrong id/name rejection.
        let tc = build_dns_answer(id, &name, 0x83, 0x80, &[]);
        prop_assert_eq!(parse_answer(&tc, id, &name), Parsed::Answer(Answer::Fail(DnsFail::Truncated), 0));
        prop_assert_eq!(parse_answer(&tc, id.wrapping_add(1), &name), Parsed::NotOurs);
        prop_assert_eq!(parse_answer(&tc, id, "other.invalid"), Parsed::NotOurs);

        let nxd = build_dns_answer(id, &name, 0x81, 0x83, &[]);
        prop_assert_eq!(parse_answer(&nxd, id, &name), Parsed::Answer(Answer::NxDomain, u32::MAX));

        for rcode in [1u8, 2, 4, 5] {
            let sf = build_dns_answer(id, &name, 0x81, 0x80 | rcode, &[]);
            prop_assert_eq!(parse_answer(&sf, id, &name), Parsed::ServerFail);
        }

        // A records: matching owner & class IN are collected (deduped, capped at MAX_ADDRS)
        // with minimum TTL; records for another owner are ignored.
        let mut wire_recs = Vec::new();
        let mut exp_addrs: Vec<Ipv4Addr> = Vec::new();
        let mut exp_ttl = u32::MAX;
        for (ip, ttl, is_ours) in &a_recs {
            let owner = if *is_ours { name.as_str() } else { "unrelated.invalid" };
            wire_recs.push((owner, 1u16, 1u16, *ttl, ip.octets().to_vec()));
            if *is_ours {
                if exp_addrs.len() < MAX_ADDRS && !exp_addrs.contains(ip) {
                    exp_addrs.push(*ip);
                }
                exp_ttl = exp_ttl.min(*ttl);
            }
        }
        let ans = build_dns_answer(id, &name, 0x81, 0x80, &wire_recs);
        let parsed = parse_answer(&ans, id, &name);
        if exp_addrs.is_empty() {
            prop_assert_eq!(parsed, Parsed::Answer(Answer::NoData, u32::MAX));
        } else {
            prop_assert_eq!(parsed, Parsed::Answer(Answer::Addrs(exp_addrs), exp_ttl));
        }
    }

    /// CNAME chains (up to `MAX_CNAME = 8`), CNAME cycles, and DNS compression pointer loops
    /// terminate cleanly without panicking and respect TTL/depth bounds.
    #[test]
    fn dns_cname_chains_loops_and_pointer_loops(
        id in any::<u16>(),
        chain_len in 0usize..=12,
        make_cycle in any::<bool>(),
        ttls in prop::collection::vec(1u32..=3600, 14..=14),
        target_ip in arb_ipv4(),
        ptr_off in 0u16..=512,
    ) {
        let names: Vec<String> = (0..=chain_len).map(|i| format!("h{i}.example")).collect();
        let mut recs: Vec<(&str, u16, u16, u32, Vec<u8>)> = Vec::new();
        for i in 0..chain_len {
            recs.push((names[i].as_str(), 5, 1, ttls[i], encode_dns_name(&names[i + 1])));
        }
        if make_cycle {
            // Point the end back to h0 to create a cycle with no A record.
            recs.push((names[chain_len].as_str(), 5, 1, ttls[chain_len], encode_dns_name(&names[0])));
        } else {
            recs.push((names[chain_len].as_str(), 1, 1, ttls[chain_len], target_ip.octets().to_vec()));
        }

        let pkt = build_dns_answer(id, &names[0], 0x81, 0x80, &recs);
        let got = parse_answer(&pkt, id, &names[0]);
        if make_cycle || chain_len > 8 {
            prop_assert_eq!(got, Parsed::Answer(Answer::NoData, u32::MAX));
        } else {
            let min_ttl = ttls[..=chain_len].iter().copied().min().unwrap();
            prop_assert_eq!(got, Parsed::Answer(Answer::Addrs(vec![target_ip]), min_ttl));
        }

        // Self-pointing and arbitrary compression pointer in the answer RR must terminate cleanly.
        let mut loop_pkt = build_dns_answer(id, "a.test", 0x81, 0x80, &[]);
        loop_pkt[7] = 1;
        let self_off = (loop_pkt.len() as u16) | 0xc000;
        loop_pkt.extend_from_slice(&self_off.to_be_bytes());
        prop_assert_eq!(parse_answer(&loop_pkt, id, "a.test"), Parsed::NotOurs);

        // Arbitrary pointer target (possibly out of bounds or backward loop) in CNAME RDATA.
        let mut ptr_pkt = build_dns_answer(id, "a.test", 0x81, 0x80, &[]);
        ptr_pkt[7] = 1;
        ptr_pkt.extend_from_slice(&encode_dns_name("a.test"));
        ptr_pkt.extend_from_slice(&5u16.to_be_bytes()); // CNAME
        ptr_pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
        ptr_pkt.extend_from_slice(&60u32.to_be_bytes());
        ptr_pkt.extend_from_slice(&2u16.to_be_bytes()); // rdlen = 2
        let pword = 0xc000u16 | (ptr_off & 0x3fff);
        ptr_pkt.extend_from_slice(&pword.to_be_bytes());
        // Must never panic; must be deterministic.
        let r1 = parse_answer(&ptr_pkt, id, "a.test");
        let r2 = parse_answer(&ptr_pkt, id, "a.test");
        prop_assert_eq!(r1, r2);
    }

    /// `Resolver::lookup` enforces `inflight_max`, rejects bad names without opening sockets,
    /// and reports `NoResolver` when no servers are configured.
    #[test]
    fn dns_resolver_inflight_and_error_bounds(
        inflight_max in 1usize..=6,
        names in prop::collection::vec(
            prop_oneof![
                arb_valid_dns_name(),
                Just("".to_string()),
                Just("bad..name".to_string()),
                Just("x".repeat(64)),
            ],
            1..=16,
        ),
    ) {
        // No servers -> always NoResolver.
        let mut no_srv = Resolver::new(DnsConfig::new(vec![]));
        let mut socks = SocketSet::new(vec![]);
        let mut next_port = 40000u16;
        let mut alloc_port = || {
            let p = next_port;
            next_port = next_port.wrapping_add(1);
            Some(p)
        };
        prop_assert_eq!(
            no_srv.lookup("a.test", 0, &mut socks, &mut alloc_port, 1),
            Some(Answer::Fail(DnsFail::NoResolver))
        );
        prop_assert_eq!(no_srv.inflight(), 0);

        let mut cfg = DnsConfig::new(vec![Ipv4Addr::new(1, 1, 1, 1)]);
        cfg.inflight_max = inflight_max;
        cfg.timeout_ms = 500;
        let mut res = Resolver::new(cfg);

        for (i, n) in names.iter().enumerate() {
            let ans = res.lookup(n, 0, &mut socks, &mut alloc_port, i as u16);
            if query_packet(0, n).is_none() {
                prop_assert_eq!(ans, Some(Answer::Fail(DnsFail::BadName)));
            } else {
                prop_assert_eq!(ans, None);
            }
            prop_assert!(res.inflight() <= inflight_max);
        }

        // Advance past timeout and reap all sockets cleanly.
        res.poll(1_000, &mut socks);
        let mut freed = 0usize;
        res.reap(&mut socks, &mut |_| freed += 1);
        prop_assert_eq!(res.inflight(), 0);
        prop_assert!(freed <= inflight_max);
    }

    // ------------------------------------------------------------------------
    // Part B: HTTP/1.1 (fetch/core/src/http.rs)
    // ------------------------------------------------------------------------

    /// `RespParser` never panics on arbitrary or mutated bytes up to 8 KiB, is strictly
    /// deterministic, and always upholds status and `max_body` invariants.
    #[test]
    fn http_resp_parser_totality_and_determinism(
        bytes in arb_http_bytes(8192),
        max_body in 0usize..=4096,
        head_req in any::<bool>(),
        clean_eof in any::<bool>(),
    ) {
        let r1 = parse_chunks(&bytes, &[bytes.len().max(1)], max_body, head_req, clean_eof);
        let r2 = parse_chunks(&bytes, &[bytes.len().max(1)], max_body, head_req, clean_eof);
        prop_assert_eq!(&r1, &r2);

        if let Ok((head, body)) = r1 {
            prop_assert!((200..=999).contains(&head.status));
            prop_assert!(body.len() <= max_body);
            if head_req || head.status == 204 || head.status == 304 {
                prop_assert!(body.is_empty());
            }
        }
    }

    /// Split-invariance of `RespParser` on arbitrary bytes (`<= 4 KiB`):
    /// whole-buffer feed, arbitrary chunk cuts, 1-byte cuts, and `RespParser::streamed`
    /// all agree on accept/reject and produce identical `(RespHead, Vec<u8>)` on success.
    #[test]
    fn http_resp_parser_split_invariance(
        bytes in arb_http_bytes(4096),
        chunk_sizes in prop::collection::vec(1usize..=64, 1..=32),
        max_body in 0usize..=2048,
        head_req in any::<bool>(),
        clean_eof in any::<bool>(),
    ) {
        let whole = parse_chunks(&bytes, &[bytes.len().max(1)], max_body, head_req, clean_eof);
        let split = parse_chunks(&bytes, &chunk_sizes, max_body, head_req, clean_eof);
        let streamed = parse_streamed_chunks(&bytes, &chunk_sizes, max_body, head_req, clean_eof);

        prop_assert_eq!(&whole, &split);
        prop_assert_eq!(&whole, &streamed);

        // Also check 1-byte-at-a-time splits on shorter inputs to keep runtime snappy.
        if bytes.len() <= 512 {
            let one_by_one = parse_chunks(&bytes, &[1], max_body, head_req, clean_eof);
            prop_assert_eq!(&whole, &one_by_one);
        }
    }

    /// Chunked transfer-encoding round-trip, extensions, trailers, truncation, and
    /// `max_body` enforcement under arbitrary chunk splits.
    #[test]
    fn http_chunked_roundtrip_and_bounds(
        chunks in prop::collection::vec(
            (
                prop::collection::vec(any::<u8>(), 1..=64),
                any::<bool>(), // uppercase hex
                any::<bool>(), // chunk extension
                any::<bool>(), // CRLF vs bare LF
            ),
            0..=10,
        ),
        trailers in prop::collection::vec(0usize..=3, 0..=3),
        trailing_junk in prop::collection::vec(any::<u8>(), 0..=16),
        split_sizes in prop::collection::vec(1usize..=19, 1..=24),
        max_body in 0usize..=400,
    ) {
        let mut wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        let mut expected = Vec::new();
        for (data, upper, ext, crlf) in &chunks {
            let nl: &[u8] = if *crlf { b"\r\n" } else { b"\n" };
            let size_s = if *upper {
                format!("{:X}", data.len())
            } else {
                format!("{:x}", data.len())
            };
            wire.extend_from_slice(size_s.as_bytes());
            if *ext {
                wire.extend_from_slice(b";ext=val");
            }
            wire.extend_from_slice(nl);
            wire.extend_from_slice(data);
            wire.extend_from_slice(nl);
            expected.extend_from_slice(data);
        }
        wire.extend_from_slice(b"0\r\n");
        for (idx, _) in trailers.iter().enumerate() {
            wire.extend_from_slice(format!("X-Tr-{idx}: ok\r\n").as_bytes());
        }
        wire.extend_from_slice(b"\r\n");
        let exact_end = wire.len();
        wire.extend_from_slice(&trailing_junk);

        let whole = parse_chunks(&wire, &[wire.len()], max_body, false, true);
        let split = parse_chunks(&wire, &split_sizes, max_body, false, true);
        let streamed = parse_streamed_chunks(&wire, &split_sizes, max_body, false, true);

        prop_assert_eq!(&whole, &split);
        prop_assert_eq!(&whole, &streamed);

        if expected.len() > max_body {
            prop_assert_eq!(whole, Err(BadResp::BodyTooLarge));
        } else {
            let (head, body) = whole.unwrap();
            prop_assert_eq!(head.status, 200);
            prop_assert_eq!(body, expected);

            // Truncating before the final CRLF must report `BadResp::Truncated`.
            let short = parse_chunks(&wire[..exact_end - 1], &split_sizes, max_body, false, true);
            prop_assert_eq!(short, Err(BadResp::Truncated));
        }
    }

    /// Conflicting or malformed `Content-Length`, oversized bodies, interim 1xx limits,
    /// and clean vs unclean `ToClose` EOF behavior.
    #[test]
    fn http_framing_smuggling_and_limits(
        cl1 in 0u64..=1000,
        cl2 in 0u64..=1000,
        comma_style in any::<bool>(),
        body in prop::collection::vec(any::<u8>(), 0..=64),
        extra in prop::collection::vec(any::<u8>(), 0..=16),
        n_interim in 0usize..=20,
    ) {
        // Conflicting Content-Length must always fail with BadResp::Length.
        if cl1 != cl2 {
            let req = if comma_style {
                format!("HTTP/1.1 200 OK\r\nContent-Length: {cl1}, {cl2}\r\n\r\n")
            } else {
                format!("HTTP/1.1 200 OK\r\nContent-Length: {cl1}\r\nContent-Length: {cl2}\r\n\r\n")
            };
            prop_assert_eq!(parse_chunks(req.as_bytes(), &[7], 2000, false, true), Err(BadResp::Length));
        } else {
            // Identical duplicate Content-Length is accepted if body fits.
            let mut msg = format!("HTTP/1.1 200 OK\r\nContent-Length: {0}\r\nContent-Length: {0}\r\n\r\n", body.len()).into_bytes();
            msg.extend_from_slice(&body);
            msg.extend_from_slice(&extra);
            let (h, got) = parse_chunks(&msg, &[5], body.len(), false, false).unwrap();
            prop_assert_eq!(h.status, 200);
            prop_assert_eq!(got, body.clone());
        }

        // Interim 1xx count: <= 16 succeeds, > 16 returns BadResp::Interim.
        let mut msg = Vec::new();
        for _ in 0..n_interim {
            msg.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        msg.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let r = parse_chunks(&msg, &[13], 64, false, true);
        if n_interim > 16 {
            prop_assert_eq!(r, Err(BadResp::Interim));
        } else {
            prop_assert_eq!(r.unwrap().0.status, 200);
        }

        // ToClose requires clean EOF (TLS close_notify / clean TCP FIN).
        let mut close_msg = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        close_msg.extend_from_slice(&body);
        prop_assert_eq!(parse_chunks(&close_msg, &[5], 128, false, false), Err(BadResp::Truncated));
        let (h, got) = parse_chunks(&close_msg, &[5], 128, false, true).unwrap();
        prop_assert_eq!(h.status, 200);
        prop_assert_eq!(got, body);
    }

    /// `request_head` / `request_head_absolute` never inject CRLF/NUL and always emit a
    /// syntactically valid HTTP/1.1 request head parseable by `httparse`.
    #[test]
    fn http_request_head_serialization_and_validators(
        method_idx in 0usize..METHODS.len(),
        scheme in prop_oneof![Just("http"), Just("https")],
        host in arb_valid_dns_name(),
        port in prop::option::of(1u16..=65535),
        path_seg in "[a-zA-Z0-9._~-]{0,20}",
        query in prop::option::of("[a-zA-Z0-9=&_-]{1,20}"),
        user in prop::option::of("[a-zA-Z0-9_-]{1,10}"),
        pass in prop::option::of("[a-zA-Z0-9_-]{1,10}"),
        headers in prop::collection::vec(
            ("[a-zA-Z][a-zA-Z0-9-]{0,15}", "[ -~\\t]{0,32}"),
            0..=6,
        ),
        body_len in 0usize..=100_000,
        ua in "[ -~]{1,24}",
        any_str in ".{0,64}",
    ) {
        // Validator safety: any CR, LF, NUL, or DEL must be rejected by both `is_token` and `value_ok`.
        if any_str.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0 | 0x7f)) {
            prop_assert!(!is_token(&any_str));
            prop_assert!(!value_ok(&any_str));
        }

        let method = METHODS[method_idx];
        let mut url_s = format!("{scheme}://");
        if let Some(u) = &user {
            url_s.push_str(u);
            if let Some(p) = &pass {
                url_s.push(':');
                url_s.push_str(p);
            }
            url_s.push('@');
        }
        url_s.push_str(&host);
        url_s.push_str(".example");
        if let Some(p) = port {
            url_s.push_str(&format!(":{p}"));
        }
        url_s.push('/');
        url_s.push_str(&path_seg);
        if let Some(q) = &query {
            url_s.push('?');
            url_s.push_str(q);
        }
        let url = Url::parse(&url_s).unwrap();

        let filtered: Vec<(String, String)> = headers
            .into_iter()
            .filter(|(k, v)| {
                is_token(k)
                    && value_ok(v)
                    && !HOP_BY_HOP.iter().any(|h| k.eq_ignore_ascii_case(h))
            })
            .collect();

        let extra = vec![("X-Uno-Spark".to_string(), "test".to_string())];

        for raw in [
            request_head(method, &url, &filtered, &extra, body_len, &ua),
            request_head_absolute(method, &url, &filtered, &extra, body_len, &ua),
        ] {
            prop_assert!(raw.ends_with(b"\r\n\r\n"));
            prop_assert!(!raw.contains(&0));
            // Must not contain an embedded empty line before the final CRLFCRLF.
            let body_prefix = &raw[..raw.len() - 4];
            prop_assert!(!body_prefix.windows(4).any(|w| w == b"\r\n\r\n"));
            prop_assert!(raw.len() <= HEAD_MAX);

            let mut hdrs = [httparse::EMPTY_HEADER; 64];
            let mut req = httparse::Request::new(&mut hdrs);
            let status = req.parse(&raw);
            prop_assert_eq!(status, Ok(httparse::Status::Complete(raw.len())));
            prop_assert_eq!(req.method, Some(method));
            prop_assert_eq!(req.version, Some(1));
            let has_conn_close = req.headers.iter().any(|h| {
                h.name.eq_ignore_ascii_case("connection") && h.value == b"close"
            });
            prop_assert!(has_conn_close);
        }
    }
}

/// Found by `dns_query_packet_and_answer_roundtrip`: the property claimed `norm` is idempotent, but
/// it drops only one trailing dot (`..` -> `.` -> ``). That is the rule; a name with two trailing
/// dots is not one the stub resolver will ask for.
#[test]
fn norm_drops_one_trailing_dot_only() {
    assert_eq!(norm(".."), ".");
    assert_eq!(norm("A.."), "a.");
    assert_eq!(query_packet(0, &norm("a..")), None);
    assert!(query_packet(0, &norm("A.example.")).is_some());
}
