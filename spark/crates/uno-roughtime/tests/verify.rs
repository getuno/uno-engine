// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Verification against real answers recorded on 12.11.2026 (scripts/roughtime-record.py) and
//! against a server played here (several requests in one tree, and every way an answer can lie).

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha512};
use uno_roughtime::{Bad, Interval, Reply, Server, Version, agree, parse_servers, request, verify, window};

const SERVERS: &str = "cloudflare:162.159.200.1:2003:0x8000000b:0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg=,\
int08h:51.81.57.55:2002:0x8000000c:AW5uAoTSTDfG5NfY1bTh08GUnOqlRb+HVhbJ3ODJvsE=,\
roughtime.se:192.36.143.134:2002:0x8000000c:S3AzfZJ5CjSdkJ21ZJGbxqdYP/SoE8fXKY0+aicsehI=,\
txryan:149.56.214.17:2002:1:iBVjxg/1j7y1+kQUTBYdTabxCppesU/07D4PMDJk2WA=";

struct Fixture {
    server: Server,
    req: Vec<u8>,
    resp: Vec<u8>,
    /// this machine's clock at sending and receiving, unix ms
    t: (u64, u64),
}

fn fixtures() -> Vec<Fixture> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/");
    parse_servers(SERVERS)
        .unwrap()
        .into_iter()
        .map(|s| {
            let rd = |ext: &str| std::fs::read(format!("{dir}{}.{ext}", s.name)).unwrap();
            let t = String::from_utf8(rd("t")).unwrap();
            let t: Vec<u64> = t.split_whitespace().map(|x| x.parse::<u64>().unwrap() / 1000).collect();
            Fixture { req: rd("req"), resp: rd("resp"), t: (t[0], t[1]), server: s }
        })
        .collect()
}

fn nonce_of(req: &[u8]) -> [u8; 32] {
    // NONC is the third value of a draft-12 request (VER, SRV, NONC), the second of a draft-11 one
    let n = u32::from_le_bytes(req[12..16].try_into().unwrap()) as usize;
    let tags: Vec<u32> = (0..n).map(|i| u32::from_le_bytes(req[12 + 4 * n + 4 * i..16 + 4 * n + 4 * i].try_into().unwrap())).collect();
    let offs: Vec<usize> = std::iter::once(0).chain((0..n - 1).map(|i| u32::from_le_bytes(req[16 + 4 * i..20 + 4 * i].try_into().unwrap()) as usize)).collect();
    let i = tags.iter().position(|t| *t == u32::from_le_bytes(*b"NONC")).unwrap();
    let base = 12 + 8 * n;
    req[base + offs[i]..base + offs[i] + 32].try_into().unwrap()
}

#[test]
fn every_recorded_answer_verifies_and_our_request_is_the_recorded_one_byte_for_byte() {
    let fx = fixtures();
    assert_eq!(fx.len(), 4);
    for f in &fx {
        assert_eq!(request(&f.server, &nonce_of(&f.req)).as_slice(), f.req.as_slice(), "{}", f.server.name);
        let r = verify(&f.server, &f.req, &f.resp).unwrap_or_else(|e| panic!("{}: {e:?}", f.server.name));
        // the recorder's clock (NTP-kept) is within what the server signed, give or take 2 s
        let (lo, hi) = ((r.midp_s - r.radi_s as u64) * 1000, (r.midp_s + r.radi_s as u64) * 1000);
        assert!(lo <= f.t.1 + 2_000 && f.t.0 <= hi + 2_000, "{}: {r:?} vs {:?}", f.server.name, f.t);
        assert!((1..=5).contains(&r.radi_s), "{}: {r:?}", f.server.name);
    }
}

#[test]
fn the_four_servers_agree_with_each_other_and_with_the_recorder() {
    // the recorder's clock as the "monotonic" one: the offset is then its error, about 0
    let ws: Vec<Interval> = fixtures().iter().map(|f| window(&verify(&f.server, &f.req, &f.resp).unwrap(), f.t.0, f.t.1)).collect();
    let a = agree(&ws, 2).unwrap();
    assert_eq!((a.agree, a.answered), (4, 4));
    assert!(a.at.lo <= 1_000 && a.at.hi >= -1_000, "{a:?}");
    assert!(a.at.width() <= 2_000, "{a:?}");
}

#[test]
fn a_recorded_answer_does_not_verify_for_another_request() {
    // a replay: the same answer for a request with another nonce (what an attacker who recorded
    // it, or a fetch PD that keeps answers, would hand us)
    for f in fixtures() {
        let mut n = nonce_of(&f.req);
        n[0] ^= 1;
        let other = request(&f.server, &n);
        let e = verify(&f.server, &other, &f.resp).unwrap_err();
        let want = if f.server.version == Version::Draft11 { Bad::Path } else { Bad::Nonce };
        assert_eq!(e, want, "{}", f.server.name);
    }
    // draft 12 echoes the nonce; with the echo made to match, the tree still refuses it
    let f = &fixtures()[1];
    let mut n = nonce_of(&f.req);
    n[5] ^= 0x80;
    let other = request(&f.server, &n);
    let mut resp = f.resp.clone();
    let at = resp.windows(32).position(|w| w == nonce_of(&f.req)).unwrap();
    resp[at..at + 32].copy_from_slice(&n);
    assert_eq!(verify(&f.server, &other, &resp), Err(Bad::Path));
}

#[test]
fn an_answer_is_nothing_under_another_key_or_version() {
    let fx = fixtures();
    for (i, f) in fx.iter().enumerate() {
        let mut s = f.server.clone();
        s.key = fx[(i + 1) % fx.len()].server.key;
        // SRV differs too, so the request is not the one answered: check the answer against the
        // bytes that were sent, with the wrong key pinned
        assert_eq!(verify(&s, &f.req, &f.resp), Err(Bad::Delegation), "{}", f.server.name);
        let mut s = f.server.clone();
        s.version = if s.version == Version::Draft11 { Version::Draft12 } else { Version::Draft11 };
        assert!(verify(&s, &f.req, &f.resp).is_err(), "{}", f.server.name);
    }
}

#[test]
fn every_single_flipped_bit_and_every_cut_of_a_recorded_answer_is_refused() {
    for f in fixtures() {
        for i in 0..f.resp.len() {
            for bit in [0x01u8, 0x80] {
                let mut r = f.resp.clone();
                r[i] ^= bit;
                assert!(verify(&f.server, &f.req, &r).is_err(), "{}: byte {i} bit {bit:#x} passed", f.server.name);
            }
        }
        for n in 0..f.resp.len() {
            assert!(verify(&f.server, &f.req, &f.resp[..n]).is_err(), "{}: cut at {n}", f.server.name);
        }
        let mut longer = f.resp.clone();
        longer.extend_from_slice(&[0; 4]);
        assert_eq!(verify(&f.server, &f.req, &longer), Err(Bad::Frame));
    }
}

#[test]
fn random_answers_never_panic_and_never_verify() {
    let fx = fixtures();
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut rnd = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for i in 0..20_000 {
        let f = &fx[i % fx.len()];
        let len = (rnd() % 600) as usize;
        let mut b: Vec<u8> = (0..len).map(|_| rnd() as u8).collect();
        if i % 3 == 0 && len >= 12 {
            // well framed, random inside; or a recorded answer with a few random bytes
            b[..8].copy_from_slice(b"ROUGHTIM");
            b[8..12].copy_from_slice(&((len - 12) as u32).to_le_bytes());
        } else if i % 3 == 1 {
            b = f.resp.clone();
            for _ in 0..1 + rnd() % 4 {
                let at = (rnd() as usize) % b.len();
                b[at] = rnd() as u8;
            }
        }
        if b == f.resp {
            continue;
        }
        assert!(verify(&f.server, &f.req, &b).is_err());
    }
}

// ---------------------------------------------------------------- a server of our own

fn tag(s: &str) -> u32 {
    let mut b = [0u8; 4];
    b[..s.len()].copy_from_slice(s.as_bytes());
    u32::from_le_bytes(b)
}

fn msg(mut pairs: Vec<(u32, Vec<u8>)>) -> Vec<u8> {
    pairs.sort_by_key(|p| p.0);
    let mut o = (pairs.len() as u32).to_le_bytes().to_vec();
    let mut off = 0u32;
    for (_, v) in &pairs[..pairs.len() - 1] {
        off += v.len() as u32;
        o.extend_from_slice(&off.to_le_bytes());
    }
    for (t, _) in &pairs {
        o.extend_from_slice(&t.to_le_bytes());
    }
    for (_, v) in &pairs {
        o.extend_from_slice(v);
    }
    o
}

fn h(prefix: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut d = Sha512::new();
    d.update([prefix]);
    for p in parts {
        d.update(p);
    }
    d.finalize()[..32].to_vec()
}

/// How the played server answers (each field a way to lie).
#[derive(Clone)]
struct Play {
    midp: u64,
    radi: u32,
    mint: u64,
    maxt: u64,
    typ: u32,
    ver: u32,
    vers: Vec<u32>,
    /// sign the delegation with this long-term key instead (another server's)
    other_long: bool,
    /// the time signed with the delegation context instead of the response one
    swap_ctx: bool,
}

const NOW: u64 = 1_794_450_000;

fn play() -> Play {
    Play { midp: NOW, radi: 1, mint: NOW - 3600, maxt: NOW + 3600, typ: 1, ver: 1, vers: vec![1, 0x8000000c], other_long: false, swap_ctx: false }
}

fn long() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn our_server() -> Server {
    Server { name: "ours".into(), ip: [192, 0, 2, 1], port: 2002, version: Version::Rfc, key: long().verifying_key().to_bytes() }
}

/// Answers to all `reqs` at once (one tree), the answer to `reqs[i]`.
fn answer(p: &Play, reqs: &[Vec<u8>], i: usize) -> Vec<u8> {
    let online = SigningKey::from_bytes(&[9; 32]);
    let lt = if p.other_long { SigningKey::from_bytes(&[8; 32]) } else { long() };
    // the tree: leaves padded to a power of two with the last one
    let mut level: Vec<Vec<u8>> = reqs.iter().map(|r| h(0, &[r])).collect();
    while !level.len().is_power_of_two() {
        level.push(level.last().unwrap().clone());
    }
    let mut path = Vec::new();
    let mut at = i;
    while level.len() > 1 {
        path.extend_from_slice(&level[at ^ 1]);
        level = level.chunks(2).map(|c| h(1, &[&c[0], &c[1]])).collect();
        at /= 2;
    }
    let root = level[0].clone();
    let dele = msg(vec![(tag("PUBK"), online.verifying_key().to_bytes().to_vec()), (tag("MINT"), p.mint.to_le_bytes().to_vec()), (tag("MAXT"), p.maxt.to_le_bytes().to_vec())]);
    let dctx: &[u8] = b"Roughtime v1 delegation signature\0";
    let rctx: &[u8] = b"Roughtime v1 response signature\0";
    let dsig = lt.sign(&[dctx, &dele].concat()).to_bytes().to_vec();
    let srep = msg(vec![
        (tag("VER"), p.ver.to_le_bytes().to_vec()),
        (tag("RADI"), p.radi.to_le_bytes().to_vec()),
        (tag("MIDP"), p.midp.to_le_bytes().to_vec()),
        (tag("VERS"), p.vers.iter().flat_map(|v| v.to_le_bytes()).collect()),
        (tag("ROOT"), root),
    ]);
    let ssig = online.sign(&[if p.swap_ctx { dctx } else { rctx }, &srep].concat()).to_bytes().to_vec();
    let cert = msg(vec![(tag("SIG"), dsig), (tag("DELE"), dele)]);
    let nonce = reqs[i][12 + 8 * 5 + 4 + 32..12 + 8 * 5 + 4 + 32 + 32].to_vec(); // VER 4, SRV 32, then NONC
    let m = msg(vec![
        (tag("SIG"), ssig),
        (tag("NONC"), nonce),
        (tag("TYPE"), p.typ.to_le_bytes().to_vec()),
        (tag("PATH"), path),
        (tag("SREP"), srep),
        (tag("CERT"), cert),
        (tag("INDX"), (i as u32).to_le_bytes().to_vec()),
    ]);
    [b"ROUGHTIM".as_slice(), &(m.len() as u32).to_le_bytes(), &m].concat()
}

fn reqs(n: usize) -> Vec<Vec<u8>> {
    (0..n).map(|i| request(&our_server(), &[i as u8 + 1; 32]).to_vec()).collect()
}

#[test]
fn a_request_answered_in_a_batch_verifies_by_its_path_and_only_its_own() {
    let s = our_server();
    for n in [1, 2, 3, 5, 8] {
        let rs = reqs(n);
        for i in 0..n {
            let a = answer(&play(), &rs, i);
            assert_eq!(verify(&s, &rs[i], &a), Ok(Reply { midp_s: NOW, radi_s: 1 }), "{n} {i}");
            // the neighbour's answer (its nonce, its index) is not ours
            if n > 1 {
                let j = (i + 1) % n;
                assert!(verify(&s, &rs[i], &answer(&play(), &rs, j)).is_err(), "{n} {i}");
            }
        }
    }
    // the right path with a wrong index, and an index with bits left past the path
    let rs = reqs(4);
    let mut a = answer(&play(), &rs, 2);
    let at = a.len() - 4;
    a[at..].copy_from_slice(&3u32.to_le_bytes());
    assert_eq!(verify(&s, &rs[2], &a), Err(Bad::Path));
    a[at..].copy_from_slice(&(2u32 | 1 << 2).to_le_bytes());
    assert_eq!(verify(&s, &rs[2], &a), Err(Bad::Path));
}

#[test]
fn a_server_that_lies_in_any_field_is_refused() {
    let s = our_server();
    let rs = reqs(2);
    let cases: Vec<(Play, Bad)> = vec![
        (Play { midp: NOW + 7200, ..play() }, Bad::Window),
        (Play { midp: NOW - 7200, ..play() }, Bad::Window),
        (Play { radi: 0, ..play() }, Bad::Radius),
        (Play { radi: 11, ..play() }, Bad::Radius),
        (Play { typ: 0, ..play() }, Bad::Type),
        (Play { ver: 0x8000000c, ..play() }, Bad::Version),
        (Play { vers: vec![0x8000000c], ..play() }, Bad::Version),
        (Play { other_long: true, ..play() }, Bad::Delegation),
        (Play { swap_ctx: true, ..play() }, Bad::Signature),
    ];
    for (p, want) in cases {
        assert_eq!(verify(&s, &rs[0], &answer(&p, &rs, 0)), Err(want));
    }
    // a request reflected back at us is not an answer
    assert!(verify(&s, &rs[0], &rs[0]).is_err());
}

#[test]
fn agreement_outvotes_a_liar_and_refuses_what_is_not_a_majority() {
    let iv = |lo: i64, hi: i64| Interval { lo, hi };
    // three honest ±1 s around 0, one 60 s off: the three agree, the liar is out
    let a = agree(&[iv(-1000, 1000), iv(-800, 1200), iv(-1200, 900), iv(59_000, 61_000)], 2).unwrap();
    assert_eq!((a.agree, a.answered, a.at), (3, 4, iv(-800, 900)));
    // one server alone, even if it is the only one that answered: nothing
    assert_eq!(agree(&[iv(-1000, 1000)], 2), None);
    assert_eq!(agree(&[iv(-1000, 1000)], 1), None);
    // two that agree of two; two of three
    assert_eq!(agree(&[iv(-1000, 1000), iv(0, 2000)], 2).unwrap().at, iv(0, 1000));
    assert_eq!(agree(&[iv(-1000, 1000), iv(0, 2000), iv(9000, 11_000)], 2).unwrap().agree, 2);
    // two against two: no answer
    assert_eq!(agree(&[iv(-1000, 1000), iv(-500, 1500), iv(9000, 11_000), iv(9500, 11_500)], 2), None);
    // three that do not overlap at all
    assert_eq!(agree(&[iv(0, 1), iv(10, 11), iv(20, 21)], 2), None);
    // a wide interval bridging two that disagree: two majorities, neither taken
    assert_eq!(agree(&[iv(0, 1000), iv(500, 3000), iv(2000, 2500)], 2), None);
    // the same with a fourth on one side settles it
    assert_eq!(agree(&[iv(0, 1000), iv(500, 3000), iv(2000, 2500), iv(2100, 2600)], 2).unwrap().at, iv(2100, 2500));
    // touching ends agree (closed intervals); a reversed one is nonsense
    assert_eq!(agree(&[iv(0, 1000), iv(1000, 2000)], 2).unwrap().at, iv(1000, 1000));
    assert_eq!(agree(&[iv(0, 1000), iv(2000, 1000)], 2), None);
    // all eight agreeing
    let all: Vec<Interval> = (0..8).map(|i| iv(-1000 + i * 10, 1000 + i * 10)).collect();
    assert_eq!(agree(&all, 2).unwrap().at, iv(-930, 1000));
}

#[test]
fn a_window_is_wider_by_the_round_trip() {
    let r = Reply { midp_s: 1_794_450_000, radi_s: 1 };
    let w = window(&r, 10_000, 10_300);
    assert_eq!(w, Interval { lo: 1_794_450_000_000 - 1000 - 10_300, hi: 1_794_450_000_000 + 1000 - 10_000 });
    assert_eq!(w.width(), 2_300);
}

// ---------------------------------------------------------------- draft 11's unsigned VER

/// The tags and values of a message (the recorded answers are well formed).
fn pairs_of(b: &[u8]) -> Vec<(u32, Vec<u8>)> {
    let rd = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    let n = rd(0) as usize;
    let base = 4 + 4 * (n - 1) + 4 * n;
    let ends: Vec<usize> = (0..n).map(|i| if i + 1 < n { base + rd(4 + 4 * i) as usize } else { b.len() }).collect();
    (0..n).map(|i| (rd(4 + 4 * (n - 1) + 4 * i), b[if i == 0 { base } else { ends[i - 1] }..ends[i]].to_vec())).collect()
}

fn framed(m: Vec<u8>) -> Vec<u8> {
    let mut a = b"ROUGHTIM".to_vec();
    a.extend_from_slice(&(m.len() as u32).to_le_bytes());
    a.extend_from_slice(&m);
    a
}

#[test]
fn draft11_empty_or_oversized_ver_does_not_panic() {
    // A draft-11 answer carries its version outside the signed part, so anyone who can put a UDP
    // packet in front of the node can change it. Cloudflare's recorded answer with VER emptied
    // (a length of 0 is a multiple of 4, so the message parses) or grown to 8 bytes that start with
    // the right version: refused as a missing VER, before any signature is looked at, never a panic.
    let f = fixtures().into_iter().find(|f| f.server.version == Version::Draft11).unwrap();
    let ver = tag("VER");
    let outer = pairs_of(&f.resp[12..]);
    assert!(outer.iter().any(|(t, v)| *t == ver && v.len() == 4), "the recorded answer has a 4-byte VER");
    let with_ver = |v: Vec<u8>| framed(msg(outer.iter().map(|(t, x)| (*t, if *t == ver { v.clone() } else { x.clone() })).collect()));
    let good = outer.iter().find(|(t, _)| *t == ver).unwrap().1.clone();
    // rebuilt as it was, it still verifies: only VER differs in the cases below
    assert!(verify(&f.server, &f.req, &with_ver(good.clone())).is_ok());
    let mut long = good.clone();
    long.extend_from_slice(&[0; 4]);
    for v in [vec![], long, [good.clone(), good].concat()] {
        assert_eq!(verify(&f.server, &f.req, &with_ver(v.clone())), Err(Bad::Missing(ver)), "VER of {} bytes", v.len());
    }
}
