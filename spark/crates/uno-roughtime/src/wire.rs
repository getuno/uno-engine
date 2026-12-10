// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The wire (RFC 10049 §5–6): a framed message of tag–value pairs, the request, and the checks an
//! answer must pass before its time means anything (§5.4, plus the nonce, the type and the version
//! we asked for).

use crate::{REQUEST_LEN, RADI_MAX_S, Server, Version};
use alloc::vec::Vec;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha512};

const MAGIC: &[u8; 8] = b"ROUGHTIM";

const fn tag(s: &[u8]) -> u32 {
    let mut b = [0u8; 4];
    let mut i = 0;
    while i < s.len() {
        b[i] = s[i];
        i += 1;
    }
    u32::from_le_bytes(b)
}

pub const SIG: u32 = tag(b"SIG");
pub const VER: u32 = tag(b"VER");
pub const SRV: u32 = tag(b"SRV");
pub const NONC: u32 = tag(b"NONC");
pub const DELE: u32 = tag(b"DELE");
pub const TYPE: u32 = tag(b"TYPE");
pub const PATH: u32 = tag(b"PATH");
pub const RADI: u32 = tag(b"RADI");
pub const PUBK: u32 = tag(b"PUBK");
pub const MIDP: u32 = tag(b"MIDP");
pub const SREP: u32 = tag(b"SREP");
pub const VERS: u32 = tag(b"VERS");
pub const MINT: u32 = tag(b"MINT");
pub const ROOT: u32 = tag(b"ROOT");
pub const CERT: u32 = tag(b"CERT");
pub const MAXT: u32 = tag(b"MAXT");
pub const INDX: u32 = tag(b"INDX");
pub const ZZZZ: u32 = tag(b"ZZZZ");

/// The signature contexts: ASCII and a zero byte, before the signed value. RFC 10049 §5.2.1 and
/// §5.2.6 spell it «Roughtime»; the drafts «RoughTime»; draft 11 (and Google's Roughtime) puts two
/// dashes after the delegation's. Each verified against a live server's answer (tests/fixtures).
fn contexts(v: Version) -> (&'static [u8], &'static [u8]) {
    match v {
        Version::Rfc => (b"Roughtime v1 delegation signature\0", b"Roughtime v1 response signature\0"),
        Version::Draft12 => (b"RoughTime v1 delegation signature\0", b"RoughTime v1 response signature\0"),
        Version::Draft11 => (b"RoughTime v1 delegation signature--\0", b"RoughTime v1 response signature\0"),
    }
}

/// Tags in one message at most (ours have 7; the servers' 5–9).
const TAGS_MAX: usize = 32;
/// PATH hashes at most (§5.2.4).
const PATH_MAX: usize = 32;

/// Why an answer is nothing. None of them is the server's word about the time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bad {
    /// Not `ROUGHTIM` with the length of what follows.
    Frame,
    /// A message that does not parse: counts, offsets, tags out of order, sizes not of four.
    Message,
    /// A tag the answer must have is missing or has the wrong length.
    Missing(u32),
    /// `TYPE` is not 1 (a request coming back, or a reflection).
    Type,
    /// The version is not the one asked for (or not among the server's own list).
    Version,
    /// The nonce is not ours: a replayed or misdirected answer.
    Nonce,
    /// The delegation is not signed by the pinned long-term key.
    Delegation,
    /// The online key's signature over the time does not verify.
    Signature,
    /// The time is outside the delegation's window.
    Window,
    /// Our request is not a leaf of the tree the server signed.
    Path,
    /// `RADI` is 0 or over [`RADI_MAX_S`].
    Radius,
}

/// What a verified answer says: the time was in `(midp_s - radi_s, midp_s + radi_s)` (Unix
/// seconds) at a moment between the request's sending and the answer's receiving.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply {
    pub midp_s: u64,
    pub radi_s: u32,
}

/// A parsed message: its tags and their values.
pub struct Msg<'a> {
    tags: [u32; TAGS_MAX],
    vals: [&'a [u8]; TAGS_MAX],
    n: usize,
}

impl<'a> Msg<'a> {
    /// §5.1: `N`, `N - 1` offsets, `N` tags strictly ascending, the values; offsets multiples of
    /// four, ascending, within the message; the message a multiple of four long.
    pub fn parse(b: &'a [u8]) -> Result<Msg<'a>, Bad> {
        let rd = |i: usize| -> Result<u32, Bad> { Ok(u32::from_le_bytes(b.get(i..i + 4).ok_or(Bad::Message)?.try_into().unwrap())) };
        if b.len() % 4 != 0 {
            return Err(Bad::Message);
        }
        let n = rd(0)? as usize;
        if n > TAGS_MAX {
            return Err(Bad::Message);
        }
        let mut m = Msg { tags: [0; TAGS_MAX], vals: [&[]; TAGS_MAX], n };
        if n == 0 {
            return if b.len() == 4 { Ok(m) } else { Err(Bad::Message) };
        }
        let head = 4 + 4 * (n - 1) + 4 * n;
        if b.len() < head {
            return Err(Bad::Message);
        }
        let vals = &b[head..];
        let mut start = 0usize;
        for i in 0..n {
            let end = if i + 1 < n { rd(4 + 4 * i)? as usize } else { vals.len() };
            if end % 4 != 0 || end < start || end > vals.len() {
                return Err(Bad::Message);
            }
            let t = rd(4 + 4 * (n - 1) + 4 * i)?;
            if i > 0 && t <= m.tags[i - 1] {
                return Err(Bad::Message);
            }
            m.tags[i] = t;
            m.vals[i] = &vals[start..end];
            start = end;
        }
        Ok(m)
    }

    pub fn get(&self, t: u32) -> Option<&'a [u8]> {
        self.tags[..self.n].binary_search(&t).ok().map(|i| self.vals[i])
    }

    fn need(&self, t: u32, len: usize) -> Result<&'a [u8], Bad> {
        self.get(t).filter(|v| v.len() == len).ok_or(Bad::Missing(t))
    }

    fn need_msg(&self, t: u32) -> Result<(&'a [u8], Msg<'a>), Bad> {
        let v = self.get(t).ok_or(Bad::Missing(t))?;
        Ok((v, Msg::parse(v)?))
    }
}

/// `b` is exactly 4 bytes long (from `need(_, 4)`, a `[a..a + 4]` slice or a `chunks(4)` of a length that is a multiple of 4).
fn u32_of(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().unwrap())
}

/// `b` is exactly 8 bytes long (from `need(_, 8)`).
fn u64_of(b: &[u8]) -> u64 {
    u64::from_le_bytes(b[..8].try_into().unwrap())
}

/// SHA-512 cut to 32 bytes (§5.3.4) of `prefix ‖ parts`.
fn h(prefix: u8, parts: &[&[u8]]) -> [u8; 32] {
    let mut d = Sha512::new();
    d.update([prefix]);
    for p in parts {
        d.update(p);
    }
    let mut o = [0u8; 32];
    o.copy_from_slice(&d.finalize()[..32]);
    o
}

/// `SRV` (§5.1.3): which long-term key we expect to answer.
pub fn srv(key: &[u8; 32]) -> [u8; 32] {
    h(0xff, &[key])
}

fn message(out: &mut [u8], pairs: &[(u32, &[u8])]) -> usize {
    let n = pairs.len();
    let mut w = 0;
    let mut put = |out: &mut [u8], b: &[u8]| {
        out[w..w + b.len()].copy_from_slice(b);
        w += b.len();
    };
    put(out, &(n as u32).to_le_bytes());
    let mut off = 0u32;
    for (_, v) in &pairs[..n - 1] {
        off += v.len() as u32;
        put(out, &off.to_le_bytes());
    }
    for (t, _) in pairs {
        put(out, &t.to_le_bytes());
    }
    for (_, v) in pairs {
        put(out, v);
    }
    w
}

/// The request to `server` with `nonce` (§5.1), padded with `ZZZZ` to [`REQUEST_LEN`]: `VER` (the
/// server's one version), `NONC`, and from draft 12 on `TYPE` 0 and `SRV`. The same bytes as
/// scripts/roughtime-record.py makes (the fixtures' requests).
pub fn request(server: &Server, nonce: &[u8; 32]) -> [u8; REQUEST_LEN] {
    let ver = server.version.number().to_le_bytes();
    let srv = srv(&server.key);
    let zeros = [0u8; REQUEST_LEN];
    let mut out = [0u8; REQUEST_LEN];
    out[..8].copy_from_slice(MAGIC);
    // tags in ascending order: VER, SRV, NONC, TYPE, ZZZZ
    // 4 + 8 N - 4 bytes of counts, offsets and tags, then the values before the padding
    let fixed: usize = match server.version {
        Version::Draft11 => 8 * 3 + 4 + 32,
        _ => 8 * 5 + 4 + 32 + 32 + 4,
    };
    let pad = &zeros[..REQUEST_LEN - 12 - fixed];
    let len = match server.version {
        Version::Draft11 => message(&mut out[12..], &[(VER, &ver), (NONC, nonce), (ZZZZ, pad)]),
        _ => message(&mut out[12..], &[(VER, &ver), (SRV, &srv), (NONC, nonce), (TYPE, &0u32.to_le_bytes()), (ZZZZ, pad)]),
    };
    debug_assert_eq!(12 + len, REQUEST_LEN);
    out[8..12].copy_from_slice(&(len as u32).to_le_bytes());
    out
}

fn verify_sig(key: &[u8; 32], ctx: &[u8], signed: &[u8], sig: &[u8], why: Bad) -> Result<(), Bad> {
    let k = VerifyingKey::from_bytes(key).map_err(|_| why)?;
    let s = Signature::from_slice(sig).map_err(|_| why)?;
    let mut m = Vec::with_capacity(ctx.len() + signed.len());
    m.extend_from_slice(ctx);
    m.extend_from_slice(signed);
    k.verify_strict(&m, &s).map_err(|_| why)
}

/// Checks `answer` to our `request` (the very bytes sent) from `server` (§5.4): the frame; the
/// type, nonce and version (from draft 12 on, where the answer has them); the delegation signed
/// by the pinned key; the time signed by the delegated key and within the delegation; our request
/// a leaf of the signed tree; a usable radius. Only then the time.
pub fn verify(server: &Server, request: &[u8], answer: &[u8]) -> Result<Reply, Bad> {
    if answer.len() < 12 || &answer[..8] != MAGIC || u32_of(&answer[8..12]) as usize != answer.len() - 12 {
        return Err(Bad::Frame);
    }
    let req = request.get(12..).ok_or(Bad::Frame).and_then(Msg::parse)?;
    let nonce = req.need(NONC, 32)?;
    let m = Msg::parse(&answer[12..])?;
    let sig = m.need(SIG, 64)?;
    let (srep_b, srep) = m.need_msg(SREP)?;
    let (_, cert) = m.need_msg(CERT)?;
    let path = m.get(PATH).ok_or(Bad::Missing(PATH))?;
    let indx = u32_of(m.need(INDX, 4)?);
    if path.len() % 32 != 0 || path.len() / 32 > PATH_MAX {
        return Err(Bad::Missing(PATH));
    }
    let rfc = server.version != Version::Draft11;
    // the echo of our nonce: required from draft 12 on, checked wherever it is
    match m.get(NONC) {
        Some(n) if n != nonce => return Err(Bad::Nonce),
        None if rfc => return Err(Bad::Missing(NONC)),
        _ => {}
    }
    if rfc {
        if u32_of(m.need(TYPE, 4)?) != 1 {
            return Err(Bad::Type);
        }
        // the version is signed (inside SREP), and the server's list must name it
        let v = u32_of(srep.need(VER, 4)?);
        let vers = srep.get(VERS).ok_or(Bad::Missing(VERS))?;
        if v != server.version.number() || vers.len() % 4 != 0 || !vers.chunks(4).any(|c| u32_of(c) == v) {
            return Err(Bad::Version);
        }
    } else if u32_of(m.need(VER, 4)?) != server.version.number() {
        // draft 11: unsigned, outside SREP; exactly 4 bytes (an empty one parses: 0 is a multiple of 4)
        return Err(Bad::Version);
    }
    // the delegation, by the pinned key
    let csig = cert.need(SIG, 64)?;
    let (dele_b, dele) = cert.need_msg(DELE)?;
    let (ctx_dele, ctx_srep) = contexts(server.version);
    verify_sig(&server.key, ctx_dele, dele_b, csig, Bad::Delegation)?;
    let pubk: [u8; 32] = dele.need(PUBK, 32)?.try_into().unwrap();
    let (mint, maxt) = (u64_of(dele.need(MINT, 8)?), u64_of(dele.need(MAXT, 8)?));
    // the time, by the delegated key
    verify_sig(&pubk, ctx_srep, srep_b, sig, Bad::Signature)?;
    let midp_s = u64_of(srep.need(MIDP, 8)?);
    let radi_s = u32_of(srep.need(RADI, 4)?);
    let root = srep.need(ROOT, 32)?;
    if midp_s < mint || midp_s > maxt {
        return Err(Bad::Window);
    }
    // our request in the signed tree: the whole request from draft 12 on, the nonce in draft 11
    let mut node = if rfc { h(0x00, &[request]) } else { h(0x00, &[nonce]) };
    let mut i = indx;
    for sib in path.chunks(32) {
        node = if i & 1 == 0 { h(0x01, &[&node, sib]) } else { h(0x01, &[sib, &node]) };
        i >>= 1;
    }
    if i != 0 || node != root {
        return Err(Bad::Path);
    }
    if radi_s == 0 || radi_s > RADI_MAX_S {
        return Err(Bad::Radius);
    }
    Ok(Reply { midp_s, radi_s })
}
