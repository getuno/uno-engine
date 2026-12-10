// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The apps' secrets in the fetch PD: the node's secrets key, the
//! deploys' secrets opened with it, and the gateway's rule for putting them into a request.
//!
//! A cell of the node's entry sees `env.NAME` as `__UNO_SECRET_NAME_<nonce>__` (the nonce is the
//! call's: 16 random bytes of the manager, 32 lowercase hex digits here). Only the fetch PD holds
//! the values; it swaps this call's placeholders for them in a request to a host the secret
//! allows, and refuses (`Denied`) a request that would carry one anywhere else. The rule is the
//! gateway's, line for line: `crates/spark-gw/src/secrets.rs` (`Secrets::substitute`, `eq`,
//! `hmac`) and the secret part of `Fetcher::outgoing` in `crates/spark-gw/src/fetch.rs` (no
//! placeholder in the host, substitution never changes where the request goes, no redirects for
//! a request that carries a secret). `tests/secrets.rs` runs the gateway's own code next to this.
//!
//! Values are zeroed when a set is replaced or forgotten. Nothing here logs.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use spark_proto::{ErrCode, ReqHead};
use spark_seal::NodeKey;
use url::Url;
use zeroize::Zeroize;

use crate::http::HOP_BY_HOP;

const PREFIX: &str = "__UNO_SECRET_";
/// A deploy's exit address routes (Clean exit IP) are its secrets `__UNO_EXIT_<CC>` the
/// gateway sealed: `a.b.c.d:port` and, after a space, the proxy's `Basic …`. Only the fetcher
/// reads them ([`Secrets::exit_route`]); a placeholder, `SecretEq` or `SecretHmac` of one is a
/// name the deploy does not have (`NotFound`).
pub const EXIT_PREFIX: &str = "__UNO_EXIT_";
/// Names the system reserves (`spark_gw::NODE_RESERVED`): `__UNO_AI` (env.AI's key),
/// `__UNO_MACHINES` (env.UNO's), the exit routes. An app's request never gets one put in — its
/// placeholder is a name the deploy does not have (`NotFound`), whatever nonce it carries; only a
/// request the manager makes itself ([`prepare_system`], `FETCH_SYSTEM` on the ring, which a cell
/// cannot set) gets `__UNO_AI` / `__UNO_MACHINES`, and only in its headers.
pub const RESERVED_PREFIX: &str = "__UNO_";
const SUFFIX: &str = "__";
/// The call's nonce (`spark_bmsg::FETCH_NONCE_LEN`).
pub const NONCE_LEN: usize = 16;
/// Deploys whose secrets the PD keeps at most. One more is refused, nobody is evicted.
pub const DEPLOYS_MAX: usize = 4096;
/// All deploys' secrets together at most (names, values, hosts, and [`ITEM_COST`] per secret):
/// out of the PD's 64 MiB heap, next to the fetches' budget (`fetch::MEM_BUDGET`, 20 MiB). Over it — refused.
pub const BYTES_MAX: usize = 8 << 20;
/// What one secret costs in [`BYTES_MAX`] besides its bytes (the map's node, the vectors).
pub const ITEM_COST: usize = 128;
/// The answer's list (names and readable values, postcard) at most: `spark_bmsg::FETCH_TAKEN_MAX`.
pub const TAKEN_MAX: usize = 64 << 10;

/// The gateway's `valid_name`.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// The nonce as the gateway's `nonce()` writes it: lowercase hex.
pub fn nonce_hex(n: &[u8; NONCE_LEN]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(2 * NONCE_LEN);
    for b in n {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

pub fn host_allowed(patterns: &[String], host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    // one trailing dot is the same host written in full (`api.telegram.org.`, as before 10.11);
    // any other empty label (`.w.test`, `a..w.test`, `w.test..`) is no host a secret is for
    // (fuzz secrets_prepare of the node's copy, 10.11: `*.w.test` matched `.w.test`)
    let host = host.strip_suffix('.').unwrap_or(&host);
    if host.is_empty() || host.split('.').any(str::is_empty) {
        return false;
    }
    patterns.iter().any(|p| {
        let p = p.to_ascii_lowercase();
        // the owner's pattern written in full (`api.telegram.org.`) is the same host too
        let p = p.strip_suffix('.').unwrap_or(&p);
        match p.strip_prefix("*.") {
            Some(suffix) => host.len() > suffix.len() && host.ends_with(&alloc::format!(".{suffix}")),
            None => host == p,
        }
    })
}

/// `a.b.c.d:port[ Basic …]` → the proxy (IPv4, a port that is not 0; the credentials one token
/// of printable ASCII without spaces after the scheme).
pub fn parse_route(v: &[u8]) -> Option<crate::fetch::Via> {
    let t = core::str::from_utf8(v).ok()?;
    let (addr, basic) = t.split_once(' ').unwrap_or((t, ""));
    let (ip, port) = addr.rsplit_once(':')?;
    let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
    if !basic.is_empty() && !(basic.starts_with("Basic ") && basic.len() > 6 && basic[6..].bytes().all(|b| b.is_ascii_graphic())) {
        return None;
    }
    Some(crate::fetch::Via { addr: ip.parse().ok()?, port, basic: String::from(basic) })
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// One secret (the gateway's `Secret`).
pub struct Secret {
    pub value: Vec<u8>,
    /// exact host names, or `*.example.com` for subdomains
    pub hosts: Vec<String>,
    /// the guest gets the raw value from `env`
    pub readable: bool,
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

/// One deploy's secrets (the gateway's `Secrets`).
#[derive(Default)]
pub struct Secrets {
    map: BTreeMap<String, Secret>,
}

impl Secrets {
    /// As the gateway's: a bad name is refused.
    pub fn insert(&mut self, name: &str, s: Secret) -> Result<(), ()> {
        if !valid_name(name) {
            return Err(());
        }
        self.map.insert(name.to_string(), s);
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<&Secret> {
        self.map.get(name)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// A secret the app's own calls may use (not one of the system's: an exit route, a key).
    fn app_secret(&self, name: &str) -> Result<&Secret, ErrCode> {
        self.map.get(name).filter(|_| !name.starts_with(RESERVED_PREFIX)).ok_or(ErrCode::NotFound)
    }

    /// The route of the exit address in `country` (`DE`) the gateway sealed for the deploy.
    pub fn exit_route(&self, country: &str) -> Option<crate::fetch::Via> {
        parse_route(&self.map.get(&alloc::format!("{EXIT_PREFIX}{country}"))?.value)
    }

    pub fn placeholder(name: &str, nonce: &str) -> String {
        alloc::format!("{PREFIX}{name}_{nonce}{SUFFIX}")
    }

    /// The gateway's `Secrets::substitute`: this call's placeholders in `data` for a request to
    /// `host`. Another nonce's placeholders stay as they are; one of a secret this deploy does not
    /// have — `NotFound`; one not allowed for `host` — `Denied`, nothing is sent.
    /// A name the system reserves ([`RESERVED_PREFIX`]) is one the app's request does not have.
    pub fn substitute(&self, data: &[u8], host: &str, nonce: &str) -> Result<(Vec<u8>, usize), ErrCode> {
        self.substitute_as(data, host, nonce, false)
    }

    /// `system` false: the app's names only (a reserved one — `NotFound`). `system` true (a
    /// request of the manager's own): the reserved names but exit routes only; the app's
    /// placeholders stay as they are, as the gateway sends the text of its own calls.
    fn substitute_as(&self, data: &[u8], host: &str, nonce: &str, system: bool) -> Result<(Vec<u8>, usize), ErrCode> {
        let tail = alloc::format!("_{nonce}{SUFFIX}");
        let mut out = Vec::with_capacity(data.len());
        let mut i = 0;
        let mut n = 0;
        while i < data.len() {
            if data[i..].starts_with(PREFIX.as_bytes()) {
                let rest = &data[i + PREFIX.len()..];
                if let Some(pos) = find(rest, tail.as_bytes()) {
                    let name = core::str::from_utf8(&rest[..pos]).unwrap_or("");
                    let reserved = name.starts_with(RESERVED_PREFIX);
                    if valid_name(name) && reserved == system {
                        let s = match self.map.get(name).filter(|_| !name.starts_with(EXIT_PREFIX)) {
                            Some(s) => s,
                            None => {
                                out.zeroize();
                                return Err(ErrCode::NotFound);
                            }
                        };
                        if !host_allowed(&s.hosts, host) {
                            out.zeroize();
                            return Err(ErrCode::Denied);
                        }
                        out.extend_from_slice(&s.value);
                        i += PREFIX.len() + pos + tail.len();
                        n += 1;
                        continue;
                    }
                    if valid_name(name) && reserved && !system {
                        // the system's key in an app's request: never, as a name it does not have
                        out.zeroize();
                        return Err(ErrCode::NotFound);
                    }
                }
            }
            out.push(data[i]);
            i += 1;
        }
        Ok((out, n))
    }

    /// The gateway's `Secrets::eq`: constant time over the secret's length.
    pub fn eq(&self, name: &str, data: &[u8]) -> Result<bool, ErrCode> {
        let s = self.app_secret(name)?;
        let a = &s.value;
        let mut diff = (a.len() ^ data.len()) as u8 | ((a.len() != data.len()) as u8);
        for (i, x) in a.iter().enumerate() {
            diff |= x ^ data.get(i).copied().unwrap_or(0);
        }
        Ok(core::hint::black_box(diff) == 0)
    }

    /// The gateway's `Secrets::hmac`: HMAC-SHA256 only.
    pub fn hmac(&self, name: &str, alg: &str, data: &[u8]) -> Result<Vec<u8>, ErrCode> {
        if alg != "sha256" {
            return Err(ErrCode::BadArg);
        }
        let s = self.app_secret(name)?;
        // HMAC takes a key of any length
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&s.value).map_err(|_| ErrCode::Internal)?;
        m.update(data);
        Ok(m.finalize().into_bytes().to_vec())
    }

    /// What the deploy's secrets cost in [`BYTES_MAX`].
    fn cost(&self) -> usize {
        self.map.iter().map(|(n, s)| ITEM_COST + n.len() + s.value.len() + s.hosts.iter().map(|h| h.len() + 24).sum::<usize>()).sum()
    }

    /// The manager's list: every name (the manager checks an exit route is held by it and keeps
    /// `__UNO_*` out of the app's `env`), the value only of a readable secret, never of an exit route.
    fn listing(&self) -> Vec<(String, Option<Vec<u8>>)> {
        self.map.iter().map(|(n, s)| (n.clone(), (s.readable && !n.starts_with(EXIT_PREFIX)).then(|| s.value.clone()))).collect()
    }
}

/// A request with this call's secrets in place ([`prepare`]).
pub struct Prepared {
    pub head: ReqHead,
    pub body: Vec<u8>,
    /// how many placeholders were replaced: a request that carries a secret follows no redirect
    pub used: usize,
}

impl Drop for Prepared {
    fn drop(&mut self) {
        if self.used > 0 {
            self.head.url.zeroize();
            for (_, v) in &mut self.head.headers {
                v.zeroize();
            }
            self.body.zeroize();
        }
    }
}

/// The secret part of the gateway's `Fetcher::outgoing`, in its order: the URL parses (`BadArg`),
/// http or https (`Denied`), a host (`BadArg`), no placeholder in the host (`Denied`: it would be
/// expanded into the name of a wildcard-allowed domain), the body within `max_body` (`TooLarge`);
/// then this call's placeholders in the URL, the headers (hop-by-hop ones dropped first, as the
/// gateway drops them) and the body, for the URL's host; the URL after substitution must still
/// parse and go to the same scheme, host and port (`Denied` otherwise).
pub fn prepare(secrets: &Secrets, nonce: &str, h: &ReqHead, body: &[u8], max_body: usize) -> Result<Prepared, ErrCode> {
    let parsed = Url::parse(&h.url).map_err(|_| ErrCode::BadArg)?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ErrCode::Denied);
    }
    let host = parsed.host_str().ok_or(ErrCode::BadArg)?.to_string();
    if host_has_placeholder(&host) {
        return Err(ErrCode::Denied);
    }
    if body.len() > max_body {
        return Err(ErrCode::TooLarge);
    }
    // `used` 1 until the end: a refusal half way drops (and zeroes) what was put in so far
    let mut p = Prepared { head: ReqHead { method: h.method.clone(), url: String::new(), headers: Vec::with_capacity(h.headers.len()) }, body: Vec::new(), used: 1 };
    let (url, n_url) = secrets.substitute(h.url.as_bytes(), &host, nonce)?;
    p.head.url = utf8(url)?;
    let after = Url::parse(&p.head.url).map_err(|_| ErrCode::BadArg)?;
    if after.scheme() != parsed.scheme() || after.host_str() != parsed.host_str() || after.port_or_known_default() != parsed.port_or_known_default() {
        return Err(ErrCode::Denied);
    }
    let mut used = n_url;
    for (k, v) in &h.headers {
        if HOP_BY_HOP.contains(&k.to_ascii_lowercase().as_str()) {
            continue;
        }
        let (v, n) = secrets.substitute(v.as_bytes(), &host, nonce)?;
        used += n;
        let v = utf8(v)?;
        p.head.headers.push((k.clone(), v));
    }
    let (b, n_body) = secrets.substitute(body, &host, nonce)?;
    p.body = b;
    p.used = used + n_body;
    Ok(p)
}

/// A request the manager makes itself (`env.AI`, `env.UNO`; `FETCH_SYSTEM` on the ring): the
/// checks of [`prepare`], then this call's placeholders of the system's keys (`__UNO_AI`,
/// `__UNO_MACHINES`) in the headers only, for the URL's host. The URL and the body carry the app's
/// text (a model prompt, a machine's command): nothing is put in there, so an app cannot have a
/// system key written where it would read it back. The app's own placeholders are left as text.
pub fn prepare_system(secrets: &Secrets, nonce: &str, h: &ReqHead, body: &[u8], max_body: usize) -> Result<Prepared, ErrCode> {
    let parsed = Url::parse(&h.url).map_err(|_| ErrCode::BadArg)?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ErrCode::Denied);
    }
    let host = parsed.host_str().ok_or(ErrCode::BadArg)?.to_string();
    if host_has_placeholder(&host) {
        return Err(ErrCode::Denied);
    }
    if body.len() > max_body {
        return Err(ErrCode::TooLarge);
    }
    let mut p = Prepared { head: ReqHead { method: h.method.clone(), url: h.url.clone(), headers: Vec::with_capacity(h.headers.len()) }, body: Vec::new(), used: 1 };
    let mut used = 0;
    for (k, v) in &h.headers {
        if HOP_BY_HOP.contains(&k.to_ascii_lowercase().as_str()) {
            continue;
        }
        let (v, n) = secrets.substitute_as(v.as_bytes(), &host, nonce, true)?;
        used += n;
        let v = utf8(v)?;
        p.head.headers.push((k.clone(), v));
    }
    p.body = body.to_vec();
    p.used = used;
    Ok(p)
}

/// [`prepare`] for a request whose body comes in parts (large
/// bodies): the same checks in the same order with the body's length (`body_len`, before
/// substitution, as the gateway measures it) and this call's placeholders in the URL and the
/// headers; the body's go through a [`BodyScan`] as it comes. `body` of the result is empty.
pub fn prepare_head(secrets: &Secrets, nonce: &str, h: &ReqHead, body_len: usize, max_body: usize) -> Result<Prepared, ErrCode> {
    let parsed = Url::parse(&h.url).map_err(|_| ErrCode::BadArg)?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ErrCode::Denied);
    }
    let host = parsed.host_str().ok_or(ErrCode::BadArg)?.to_string();
    if host_has_placeholder(&host) {
        return Err(ErrCode::Denied);
    }
    if body_len > max_body {
        return Err(ErrCode::TooLarge);
    }
    let mut p = Prepared { head: ReqHead { method: h.method.clone(), url: String::new(), headers: Vec::with_capacity(h.headers.len()) }, body: Vec::new(), used: 1 };
    let (url, n_url) = secrets.substitute(h.url.as_bytes(), &host, nonce)?;
    p.head.url = utf8(url)?;
    let after = Url::parse(&p.head.url).map_err(|_| ErrCode::BadArg)?;
    if after.scheme() != parsed.scheme() || after.host_str() != parsed.host_str() || after.port_or_known_default() != parsed.port_or_known_default() {
        return Err(ErrCode::Denied);
    }
    let mut used = n_url;
    for (k, v) in &h.headers {
        if HOP_BY_HOP.contains(&k.to_ascii_lowercase().as_str()) {
            continue;
        }
        let (v, n) = secrets.substitute(v.as_bytes(), &host, nonce)?;
        used += n;
        let v = utf8(v)?;
        p.head.headers.push((k.clone(), v));
    }
    p.used = used;
    Ok(p)
}

/// A placeholder at most: `__UNO_SECRET_` + a name of 64 + `_` + the nonce's 32 hex digits + `__`.
pub const PLACEHOLDER_MAX: usize = PREFIX.len() + 64 + 1 + 2 * NONCE_LEN + SUFFIX.len();

/// What a [`BodyScan`] found in a piece, in order.
pub enum Seg<'a> {
    /// bytes that go as they are
    Text(&'a [u8]),
    /// this call's placeholder of the app's secret `name` (one the deploy has, allowed for the
    /// host): its value goes in its place
    Secret(&'a str, &'a Secret),
}

/// This call's placeholders in a request body that comes in pieces: the rule of
/// [`Secrets::substitute`] over the whole body, piece by piece, with fewer than
/// [`PLACEHOLDER_MAX`] bytes held back between two pieces. The first refusal (`NotFound`,
/// `Denied`) is the one `substitute` would give for the whole. The fetch PD runs it twice: once
/// to count (the values' lengths go into `Content-Length` before the first byte is sent), once to
/// put the values in as the body goes out.
pub struct BodyScan {
    host: String,
    tail: Vec<u8>,
    carry: Vec<u8>,
}

impl BodyScan {
    /// For a request to `host` of the call with `nonce` (lowercase hex).
    pub fn new(host: &str, nonce: &str) -> BodyScan {
        BodyScan { host: host.to_string(), tail: alloc::format!("_{nonce}{SUFFIX}").into_bytes(), carry: Vec::new() }
    }

    /// The bytes of a placeholder of secret `name` of this call.
    pub fn placeholder_len(&self, name: &str) -> usize {
        PREFIX.len() + name.len() + self.tail.len()
    }

    /// The next `piece` of the body (`last`: nothing comes after it): its text and placeholders
    /// to `out`, in order; what may be the start of a placeholder is held back for the next piece.
    pub fn step(&mut self, secrets: &Secrets, piece: &[u8], last: bool, out: &mut dyn FnMut(Seg)) -> Result<(), ErrCode> {
        let mut buf = core::mem::take(&mut self.carry);
        let data: &[u8] = if buf.is_empty() {
            piece
        } else {
            buf.extend_from_slice(piece);
            &buf
        };
        let p = PREFIX.as_bytes();
        let mut i = 0;
        let mut lit = 0;
        while i < data.len() {
            if data[i] != b'_' {
                i += 1;
                continue;
            }
            let rest = &data[i..];
            if rest.len() < p.len() {
                if !last && p.starts_with(rest) {
                    break; // may be one: the next piece says
                }
                i += 1;
                continue;
            }
            if !rest.starts_with(p) {
                i += 1;
                continue;
            }
            let after = &rest[p.len()..];
            let w = after.len().min(64 + self.tail.len());
            match find(&after[..w], &self.tail) {
                Some(pos) => {
                    // the first `_<nonce>__` after the prefix: a name of at most 64
                    let name = core::str::from_utf8(&after[..pos]).unwrap_or("");
                    if valid_name(name) {
                        if name.starts_with(RESERVED_PREFIX) {
                            // the system's key in an app's request: never, as a name it does not have
                            return Err(ErrCode::NotFound);
                        }
                        let s = secrets.map.get(name).ok_or(ErrCode::NotFound)?;
                        if !host_allowed(&s.hosts, &self.host) {
                            return Err(ErrCode::Denied);
                        }
                        if lit < i {
                            out(Seg::Text(&data[lit..i]));
                        }
                        out(Seg::Secret(name, s));
                        i += p.len() + pos + self.tail.len();
                        lit = i;
                        continue;
                    }
                    i += 1;
                }
                // not within a name's length: no placeholder starts here
                None if w == 64 + self.tail.len() || last => i += 1,
                None => break,
            }
        }
        if lit < i {
            out(Seg::Text(&data[lit..i]));
        }
        let keep = data[i..].to_vec();
        buf.zeroize();
        self.carry = keep;
        Ok(())
    }
}

impl Drop for BodyScan {
    fn drop(&mut self) {
        self.carry.zeroize();
    }
}

/// The gateway refuses a placeholder in the host part of any request (`host_str` is lowercase;
/// placeholders are uppercase).
pub fn host_has_placeholder(host: &str) -> bool {
    host.to_ascii_lowercase().contains("__uno_secret_")
}

/// Text again after substitution; what is not is zeroed (it may hold a value).
fn utf8(v: Vec<u8>) -> Result<String, ErrCode> {
    String::from_utf8(v).map_err(|e| {
        let mut b = e.into_bytes();
        b.zeroize();
        ErrCode::BadArg
    })
}

// ---------------------------------------------------------------- the PD's store

/// Why a deploy's set was refused (the PD's counters; `K_FETCH_SECRETS_TAKEN` `b` 1 for all).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// did not open with the node key for this deploy (another boot's key, another deploy,
    /// changed on the way), or not a bundle
    Seal,
    /// a name the gateway would not take, or a name twice
    Name,
    /// over [`DEPLOYS_MAX`], [`BYTES_MAX`] or [`TAKEN_MAX`]
    Bounds,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StoreStats {
    /// deploys with secrets now
    pub deploys: u64,
    /// sets taken (forgetting is not counted)
    pub taken: u64,
    pub refused: u64,
    /// requests that carried a secret out
    pub substituted: u64,
    /// requests refused by the secrets rule (`Denied`: host, placeholder in the host)
    pub denied: u64,
    pub ops: u64,
}

/// The node's secrets key and the deploys' secrets: the fetch PD's, nothing of it leaves.
pub struct Store {
    key: NodeKey,
    deploys: BTreeMap<u64, Secrets>,
    bytes: usize,
    pub stats: StoreStats,
    empty: Secrets,
}

impl Store {
    /// From 32 bytes of the CPU's randomness (RDRAND), at boot.
    pub fn new(ikm: &[u8; 32]) -> Store {
        Store { key: NodeKey::from_ikm(ikm), deploys: BTreeMap::new(), bytes: 0, stats: StoreStats::default(), empty: Secrets::default() }
    }

    /// The public half for the gateway (`K_FETCH_KEY`).
    pub fn public(&self) -> [u8; 32] {
        self.key.public()
    }

    /// `K_FETCH_SECRETS`: deploy `deploy`'s set, replacing what it had; empty — forget it. The
    /// answer's list (postcard `Vec<(String, Option<Vec<u8>>)>`), or why it was refused. A refused
    /// set leaves the deploy with none (the gateway meant to replace the old one); other deploys
    /// are never touched.
    pub fn take(&mut self, deploy: u64, sealed: &[u8]) -> Result<Vec<u8>, Refused> {
        if let Some(old) = self.deploys.remove(&deploy) {
            self.bytes -= old.cost();
        }
        let r = self.open(deploy, sealed);
        match &r {
            Ok(_) if !sealed.is_empty() => self.stats.taken += 1,
            Ok(_) => {}
            Err(_) => self.stats.refused += 1,
        }
        self.stats.deploys = self.deploys.len() as u64;
        r
    }

    fn open(&mut self, deploy: u64, sealed: &[u8]) -> Result<Vec<u8>, Refused> {
        if sealed.is_empty() {
            return postcard::to_allocvec(&Vec::<(String, Option<Vec<u8>>)>::new()).map_err(|_| Refused::Bounds);
        }
        let b = self.key.open(deploy, sealed).ok_or(Refused::Seal)?;
        let mut set = Secrets::default();
        let mut bad = false;
        for it in b.items {
            let spark_seal::Item { name, value, hosts, readable } = it;
            // into a Secret first: dropped, its value is zeroed
            let s = Secret { value, hosts, readable };
            bad |= set.map.contains_key(&name) || set.insert(&name, s).is_err();
        }
        if bad {
            return Err(Refused::Name);
        }
        let cost = set.cost();
        if self.deploys.len() >= DEPLOYS_MAX || self.bytes + cost > BYTES_MAX {
            return Err(Refused::Bounds);
        }
        let mut list = set.listing();
        let out = postcard::to_allocvec(&list).map_err(|_| Refused::Bounds);
        for (_, v) in &mut list {
            if let Some(v) = v {
                v.zeroize();
            }
        }
        let mut out = out?;
        if out.len() > TAKEN_MAX {
            out.zeroize();
            return Err(Refused::Bounds);
        }
        if !set.is_empty() {
            self.bytes += cost;
            self.deploys.insert(deploy, set);
        }
        Ok(out)
    }

    /// `K_FETCH_SECRETS` with `SECRETS_ALL`: every deploy's secrets forgotten (a new session of
    /// the gateway, which numbers its deploys anew). No answer.
    pub fn forget_all(&mut self) {
        self.deploys.clear();
        self.bytes = 0;
        self.stats.deploys = 0;
    }

    /// The deploy's secrets (none: an empty set, as the gateway's for a deploy without secrets).
    pub fn of(&self, deploy: u64) -> &Secrets {
        self.deploys.get(&deploy).unwrap_or(&self.empty)
    }

    /// The bytes the deploys' secrets cost now ([`BYTES_MAX`]).
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// A request of deploy `deploy`'s call with nonce `nonce` (raw bytes), its secrets in place.
    pub fn prepare(&mut self, deploy: u64, nonce: &[u8; NONCE_LEN], h: &ReqHead, body: &[u8], max_body: usize) -> Result<Prepared, ErrCode> {
        let n = nonce_hex(nonce);
        let r = prepare(self.of(deploy), &n, h, body, max_body);
        match &r {
            Ok(p) if p.used > 0 => self.stats.substituted += 1,
            Err(ErrCode::Denied) => self.stats.denied += 1,
            _ => {}
        }
        r
    }

    /// [`prepare_head`] for deploy `deploy`'s call `nonce`: a request whose body comes in parts.
    pub fn prepare_head(&mut self, deploy: u64, nonce: &[u8; NONCE_LEN], h: &ReqHead, body_len: usize, max_body: usize) -> Result<Prepared, ErrCode> {
        let n = nonce_hex(nonce);
        let r = prepare_head(self.of(deploy), &n, h, body_len, max_body);
        if let Err(ErrCode::Denied) = &r {
            self.stats.denied += 1;
        }
        r
    }

    /// A request of the manager's own ([`prepare_system`]) for deploy `deploy`'s call `nonce`.
    pub fn prepare_system(&mut self, deploy: u64, nonce: &[u8; NONCE_LEN], h: &ReqHead, body: &[u8], max_body: usize) -> Result<Prepared, ErrCode> {
        let n = nonce_hex(nonce);
        let r = prepare_system(self.of(deploy), &n, h, body, max_body);
        match &r {
            Ok(p) if p.used > 0 => self.stats.substituted += 1,
            Err(ErrCode::Denied) => self.stats.denied += 1,
            _ => {}
        }
        r
    }

    /// `K_FETCH_SECRET_OP` Eq: one byte, 1 equal, 0 not.
    pub fn eq(&mut self, deploy: u64, name: &str, data: &[u8]) -> Result<Vec<u8>, ErrCode> {
        self.stats.ops += 1;
        self.of(deploy).eq(name, data).map(|e| alloc::vec![e as u8])
    }

    /// `K_FETCH_SECRET_OP` Hmac: the MAC.
    pub fn hmac(&mut self, deploy: u64, name: &str, alg: &str, data: &[u8]) -> Result<Vec<u8>, ErrCode> {
        self.stats.ops += 1;
        self.of(deploy).hmac(name, alg, data)
    }
}
