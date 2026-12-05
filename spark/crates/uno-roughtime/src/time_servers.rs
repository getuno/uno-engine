// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The servers the node asks, pinned at build time: `name:ip:port:version:key` entries separated
//! by commas (`SPARK_TIME_SERVERS`, cell-system/Makefile; the same string goes to netlog's rule,
//! netlog/netcfg.py `fetch_time`). The address is literal — netlog lets UDP through only to these
//! addresses, so no name is resolved. `version` is `1`, `0x8000000c` or `0x8000000b`; `key` the
//! server's long-term Ed25519 public key in standard base64.

use alloc::{string::String, vec::Vec};

/// Servers at most (netlog's NL_FETCH_TIME).
pub const MAX_SERVERS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// RFC 10049.
    Rfc,
    /// draft-ietf-ntp-roughtime-12 (`0x8000000c`): the RFC's wire under a draft's number.
    Draft12,
    /// draft 11 (`0x8000000b`): the Merkle leaf is the nonce, the version is outside the signature.
    Draft11,
}

impl Version {
    pub fn number(self) -> u32 {
        match self {
            Version::Rfc => 1,
            Version::Draft12 => 0x8000_000c,
            Version::Draft11 => 0x8000_000b,
        }
    }

    pub fn from_number(n: u32) -> Option<Version> {
        [Version::Rfc, Version::Draft12, Version::Draft11].into_iter().find(|v| v.number() == n)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    pub name: String,
    pub ip: [u8; 4],
    pub port: u16,
    pub version: Version,
    pub key: [u8; 32],
}

/// The list as the build gives it; an empty string is no servers (the node keeps the RTC and the
/// gateway, as before Roughtime). Any entry that does not parse fails the whole list.
pub fn parse_servers(s: &str) -> Result<Vec<Server>, &'static str> {
    let mut out: Vec<Server> = Vec::new();
    for e in s.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let f: Vec<&str> = e.split(':').collect();
        let [name, ip, port, ver, key] = f.as_slice() else { return Err("an entry is not name:ip:port:version:key") };
        if name.is_empty() || name.len() > 32 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_') {
            return Err("a server's name is not 1..32 of [A-Za-z0-9._-]");
        }
        let ip = ipv4(ip).ok_or("an address is not a literal IPv4 address")?;
        let port: u16 = port.parse().ok().filter(|p| *p != 0).ok_or("a port is not 1..65535")?;
        let n = match ver.strip_prefix("0x") {
            Some(h) => u32::from_str_radix(h, 16).ok(),
            None => ver.parse().ok(),
        };
        let version = n.and_then(Version::from_number).ok_or("a version is not 1, 0x8000000c or 0x8000000b")?;
        let key = base64_32(key).ok_or("a key is not 32 bytes of base64")?;
        if out.iter().any(|o| o.name == *name || (o.ip == ip && o.port == port) || o.key == key) {
            return Err("two entries share a name, an address or a key (one server must not count twice)");
        }
        out.push(Server { name: String::from(*name), ip, port, version, key });
    }
    if out.len() > MAX_SERVERS {
        return Err("more than 8 servers");
    }
    Ok(out)
}

fn ipv4(s: &str) -> Option<[u8; 4]> {
    let mut o = [0u8; 4];
    let mut it = s.split('.');
    for b in o.iter_mut() {
        let p = it.next()?;
        if p.is_empty() || p.len() > 3 || (p.len() > 1 && p.starts_with('0')) {
            return None;
        }
        *b = p.parse().ok()?;
    }
    it.next().is_none().then_some(o)
}

/// Standard base64 of exactly 32 bytes (44 characters, one `=`).
fn base64_32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 44 || b[43] != b'=' {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let mut out = [0u8; 33];
    for (i, q) in b[..44].chunks(4).enumerate() {
        let d = if i == 10 { [val(q[0])?, val(q[1])?, val(q[2])?, 0] } else { [val(q[0])?, val(q[1])?, val(q[2])?, val(q[3])?] };
        let n = d[0] << 18 | d[1] << 12 | d[2] << 6 | d[3];
        out[i * 3..i * 3 + 3].copy_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
    }
    // the last group carries 2 bytes: its spare bits must be zero (one spelling per key)
    if out[32] != 0 {
        return None;
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&out[..32]);
    Some(k)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CF: &str = "cloudflare:162.159.200.1:2003:0x8000000b:0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg=";

    #[test]
    fn a_list_parses_and_every_bad_entry_fails_it() {
        let l = parse_servers(&alloc::format!("{CF}, int08h:51.81.57.55:2002:0x8000000c:AW5uAoTSTDfG5NfY1bTh08GUnOqlRb+HVhbJ3ODJvsE=,txryan:149.56.214.17:2002:1:iBVjxg/1j7y1+kQUTBYdTabxCppesU/07D4PMDJk2WA=")).unwrap();
        assert_eq!(l.len(), 3);
        assert_eq!((l[0].ip, l[0].port, l[0].version), ([162, 159, 200, 1], 2003, Version::Draft11));
        assert_eq!(l[0].key[..4], [0xd0, 0x60, 0xfb, 0x73]);
        assert_eq!(l[2].version, Version::Rfc);
        assert_eq!(parse_servers("").unwrap(), alloc::vec![]);
        for bad in [
            "cloudflare:162.159.200.1:2003:0x8000000b",
            "cloud flare:162.159.200.1:2003:0x8000000b:0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg=",
            "cloudflare:roughtime.cloudflare.com:2003:0x8000000b:0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg=",
            "cloudflare:162.159.200.01:2003:0x8000000b:0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg=",
            "cloudflare:162.159.200.1:0:0x8000000b:0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg=",
            "cloudflare:162.159.200.1:2003:0x80000008:0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg=",
            "cloudflare:162.159.200.1:2003:1:0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zh=",
            "cloudflare:162.159.200.1:2003:1:0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7z==",
            "cloudflare:162.159.200.1:2003:1:0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg",
        ] {
            assert!(parse_servers(bad).is_err(), "{bad}");
        }
        // one server twice (another name, the same key or address) would count as two that agree
        assert!(parse_servers(&alloc::format!("{CF},cf2:162.159.200.123:2003:0x8000000b:0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg=")).is_err());
        assert!(parse_servers(&alloc::format!("{CF},{CF}")).is_err());
        let many: Vec<String> = (0..9).map(|i| alloc::format!("s{i}:1.2.3.{i}:2002:1:{}", key_of(i))).collect();
        assert!(parse_servers(&many[..8].join(",")).is_ok());
        assert!(parse_servers(&many.join(",")).is_err());
    }

    fn key_of(i: u8) -> String {
        // 32 bytes of i in base64: 42 characters, then "A=" ... built by the decoder's inverse
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let k = [i; 32];
        let mut s = String::new();
        for c in k.chunks(3) {
            let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
            for j in 0..c.len() + 1 {
                s.push(T[(n >> (18 - 6 * j) & 63) as usize] as char);
            }
        }
        s.push('=');
        s
    }
}
