// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Apps' secrets as placeholders — the public build of this module.
//!
//! A cell sees `env.NAME` as `__UNO_SECRET_NAME_<nonce>__` (the nonce is the call's). The gateway
//! puts the value in only in an outgoing `fetch` request to a host the secret allows; a request
//! that would carry it anywhere else is refused. The value never enters the cell. Placeholders use
//! URL-unreserved characters only, so they survive URL encoding.
//!
//! This file has the same API and the same rule as the module the hosted service builds; the rule
//! is also the one of the node's fetch PD (`fetch/core/src/secrets.rs`: `host_allowed`,
//! `Secrets::substitute`, `eq`, `hmac`), which tests the two side by side.

use sha2::{Digest, Sha256};
use spark_proto::ErrCode;
use std::collections::HashMap;

#[derive(Clone, Debug)]
pub struct Secret {
    pub value: Vec<u8>,
    /// Exact host names, or `*.example.com` for subdomains.
    pub hosts: Vec<String>,
    /// Opt-in: the guest gets the raw value from `env_get`.
    pub readable: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Secrets {
    map: HashMap<String, Secret>,
}

const PREFIX: &str = "__UNO_SECRET_";
const SUFFIX: &str = "__";

pub fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// `host` matches one of `patterns`: an exact name or `*.suffix` (a proper subdomain). One trailing
/// dot is the same host written in full, on either side; any other empty label matches nothing.
fn host_allowed(patterns: &[String], host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host);
    if host.is_empty() || host.split('.').any(str::is_empty) {
        return false;
    }
    patterns.iter().any(|p| {
        let p = p.to_ascii_lowercase();
        let p = p.strip_suffix('.').unwrap_or(&p);
        match p.strip_prefix("*.") {
            Some(suffix) => host.len() > suffix.len() && host.ends_with(&format!(".{suffix}")),
            None => host == p,
        }
    })
}

impl Secrets {
    pub fn insert(&mut self, name: &str, s: Secret) -> Result<(), String> {
        if !valid_name(name) {
            return Err(format!("bad secret name {name}: use A-Z, 0-9, _"));
        }
        self.map.insert(name.to_string(), s);
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Drops the secrets whose names start with `prefix` (the system's names on a node).
    pub fn drop_prefixed(&mut self, prefix: &str) {
        self.map.retain(|n, _| !n.starts_with(prefix));
    }

    pub fn get(&self, name: &str) -> Option<&Secret> {
        self.map.get(name)
    }

    pub fn placeholder(name: &str, nonce: &str) -> String {
        format!("{PREFIX}{name}_{nonce}{SUFFIX}")
    }

    /// This call's placeholders in `data` replaced for a request to `host`; returns the data and
    /// how many were replaced. Placeholders with another nonce stay as they are. A placeholder of a
    /// secret this set does not have is `NotFound`; of one not allowed for `host`, `Denied` (the
    /// request is not sent).
    pub fn substitute(&self, data: &[u8], host: &str, nonce: &str) -> Result<(Vec<u8>, usize), ErrCode> {
        let tail = format!("_{nonce}{SUFFIX}");
        let mut out = Vec::with_capacity(data.len());
        let mut i = 0;
        let mut n = 0;
        while i < data.len() {
            if data[i..].starts_with(PREFIX.as_bytes()) {
                let rest = &data[i + PREFIX.len()..];
                if let Some(pos) = find(rest, tail.as_bytes()) {
                    let name = std::str::from_utf8(&rest[..pos]).unwrap_or("");
                    if valid_name(name) {
                        let s = self.map.get(name).ok_or(ErrCode::NotFound)?;
                        if !host_allowed(&s.hosts, host) {
                            return Err(ErrCode::Denied);
                        }
                        out.extend_from_slice(&s.value);
                        i += PREFIX.len() + pos + tail.len();
                        n += 1;
                        continue;
                    }
                }
            }
            out.push(data[i]);
            i += 1;
        }
        Ok((out, n))
    }

    /// Whether `data` equals the secret, in time that depends on the secret's length only.
    pub fn eq(&self, name: &str, data: &[u8]) -> Result<bool, ErrCode> {
        let s = self.map.get(name).ok_or(ErrCode::NotFound)?;
        let a = &s.value;
        let mut diff = (a.len() ^ data.len()) as u8 | ((a.len() != data.len()) as u8);
        for (i, x) in a.iter().enumerate() {
            diff |= x ^ data.get(i).copied().unwrap_or(0);
        }
        Ok(std::hint::black_box(diff) == 0)
    }

    /// HMAC of `data` keyed with the secret; `sha256` only.
    pub fn hmac(&self, name: &str, alg: &str, data: &[u8]) -> Result<Vec<u8>, ErrCode> {
        if alg != "sha256" {
            return Err(ErrCode::BadArg);
        }
        let s = self.map.get(name).ok_or(ErrCode::NotFound)?;
        Ok(hmac_sha256(&s.value, data).to_vec())
    }

    /// The set sealed to a seL4 node's secrets key (`spark_seal`), which opens it only in its fetch
    /// PD. Sorted by name, so equal sets give equal bundles (each seal differs: a fresh ephemeral
    /// key). `None`: a low-order node key, or a bundle over `spark_seal::SEALED_MAX`.
    pub fn sealed_for(&self, node_pk: &[u8; 32], deploy: u64) -> Option<Vec<u8>> {
        let mut items: Vec<spark_seal::Item> = self
            .map
            .iter()
            .map(|(n, s)| spark_seal::Item { name: n.clone(), value: s.value.clone(), hosts: s.hosts.clone(), readable: s.readable })
            .collect();
        items.sort_by(|a, b| a.name.cmp(&b.name));
        let b = spark_seal::Bundle { items };
        let mut ikm = crate::urandom::<32>();
        let out = spark_seal::seal(node_pk, deploy, &b, &ikm);
        ikm.fill(0);
        out
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// HMAC-SHA256 (RFC 2104).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    k.fill(0);
    let inner = Sha256::new().chain_update(ipad).chain_update(msg).finalize();
    Sha256::new().chain_update(opad).chain_update(inner).finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set() -> Secrets {
        let mut s = Secrets::default();
        s.insert("TOKEN", Secret { value: b"t0k".to_vec(), hosts: vec!["api.example.com".into()], readable: false }).unwrap();
        s.insert("WILD", Secret { value: b"w".to_vec(), hosts: vec!["*.example.org".into()], readable: false }).unwrap();
        s
    }

    #[test]
    fn only_to_its_host_and_only_this_nonce() {
        let s = set();
        let p = Secrets::placeholder("TOKEN", "n1");
        let body = format!("a={p}&b={}", Secrets::placeholder("TOKEN", "old"));
        let (out, n) = s.substitute(body.as_bytes(), "api.example.com", "n1").unwrap();
        assert_eq!(n, 1);
        assert_eq!(out, format!("a=t0k&b={}", Secrets::placeholder("TOKEN", "old")).into_bytes());
        assert_eq!(s.substitute(p.as_bytes(), "evil.example.net", "n1"), Err(ErrCode::Denied));
        assert_eq!(s.substitute(Secrets::placeholder("NOPE", "n1").as_bytes(), "api.example.com", "n1"), Err(ErrCode::NotFound));
    }

    #[test]
    fn hosts() {
        let w = |h: &str| host_allowed(&["*.example.org".into()], h);
        assert!(w("a.example.org") && w("A.B.Example.Org.") && !w("example.org") && !w(".example.org") && !w("a..example.org"));
        let e = |h: &str| host_allowed(&["api.example.com.".into()], h);
        assert!(e("api.example.com") && e("api.example.com.") && !e("api.example.com..") && !e("x.api.example.com"));
    }

    #[test]
    fn names() {
        let mut s = Secrets::default();
        assert!(s.insert("lower", Secret { value: vec![], hosts: vec![], readable: false }).is_err());
        assert!(!valid_name("") && !valid_name(&"A".repeat(65)) && valid_name("A_1"));
    }

    #[test]
    fn eq_and_hmac() {
        let s = set();
        assert_eq!(s.eq("TOKEN", b"t0k"), Ok(true));
        assert_eq!(s.eq("TOKEN", b"t0"), Ok(false));
        assert_eq!(s.eq("TOKEN", b"t0kk"), Ok(false));
        assert_eq!(s.hmac("TOKEN", "sha1", b"x"), Err(ErrCode::BadArg));
        // RFC 4231 test case 2
        let mut k = Secrets::default();
        k.insert("K", Secret { value: b"Jefe".to_vec(), hosts: vec![], readable: false }).unwrap();
        let h = k.hmac("K", "sha256", b"what do ya want for nothing?").unwrap();
        let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    #[test]
    fn sealed_for_opens_on_the_node_only() {
        let node = spark_seal::NodeKey::from_ikm(&[7u8; 32]);
        let other = spark_seal::NodeKey::from_ikm(&[8u8; 32]);
        let sealed = set().sealed_for(&node.public(), 42).unwrap();
        let b = node.open(42, &sealed).unwrap();
        assert_eq!(b.items.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(), ["TOKEN", "WILD"]);
        assert!(node.open(43, &sealed).is_none() && other.open(42, &sealed).is_none());
    }
}
