// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Which addresses an app's `fetch` may reach: the address rules of the SSRF guard.
//!
//! This file exists twice, byte for byte: `fetch/core/src/ip_rules.rs` (the fetch PD, `no_std`)
//! and `crates/spark-gw/src/ip_rules.rs` (the gateway, `std`). It uses `core` only, so it builds
//! in both. `formal/REGISTRY.toml` lists the pair under `copies` and `formal/registry_check.py`
//! fails if they differ: the Kani proofs on the fetch PD's copy (`fetch/core/src/guard_kani.rs`)
//! hold for the gateway's. Change both, or neither.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// An address or a network apps may never fetch: `1.2.3.4`, `1.2.3.0/24`, `2001:db8::/32`.
/// Kept in canonical form ([`canonical_ip`]): `::ffff:1.2.3.4` is the IPv4 entry `1.2.3.4`,
/// `::ffff:1.2.3.0/120` the network `1.2.3.0/24`, and the same in the SIIT form
/// `::ffff:0:1.2.3.0/120`. A *network* in the NAT64, 6to4 or IPv4-compatible form
/// (`64:ff9b::/96`, `2002::/16`) is refused when parsed: it would stand for the whole IPv4
/// internet, while a target in those forms is already judged by the IPv4 address it embeds.
/// `prefix` is at most 32 for an IPv4 `addr`, at most 128 for an IPv6 one (the parser's check).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DenyNet {
    pub(crate) addr: IpAddr,
    pub(crate) prefix: u8,
}

impl DenyNet {
    /// One address.
    pub fn host(ip: IpAddr) -> DenyNet {
        let addr = canonical_ip(ip);
        DenyNet { addr, prefix: if addr.is_ipv4() { 32 } else { 128 } }
    }

    /// Whether `ip`, in any spelling, is in this network.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, canonical_ip(ip)) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = if self.prefix == 0 { 0 } else { u32::MAX << (32 - self.prefix) };
                (u32::from(n) & mask) == (u32::from(a) & mask)
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = if self.prefix == 0 { 0 } else { u128::MAX << (128 - self.prefix) };
                (u128::from(n) & mask) == (u128::from(a) & mask)
            }
            _ => false,
        }
    }
}

/// The IPv4 address an IPv6 one stands for — IPv4-mapped `::ffff:a.b.c.d`, SIIT
/// `::ffff:0:a.b.c.d`, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, IPv4-compatible `::a.b.c.d` — or
/// the address itself. Deny entries and fetch targets are compared in this form.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    let IpAddr::V6(v6) = ip else { return ip };
    if let Some(v4) = carried_v4(v6) {
        return IpAddr::V4(v4);
    }
    let s = v6.segments();
    if s[0..6] == [0, 0, 0, 0, 0, 0] && !(s[6] == 0 && s[7] <= 1) {
        return IpAddr::V4(v4_of(s[6], s[7]));
    }
    ip
}

fn v4_of(hi: u16, lo: u16) -> Ipv4Addr {
    Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
}

/// SIIT's IPv4-translated address `::ffff:0:a.b.c.d` (RFC 6145, RFC 7915): a translator on the
/// way turns it into the IPv4 address `a.b.c.d`.
pub(crate) fn siit_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    match v6.segments() {
        [0, 0, 0, 0, 0xffff, 0, hi, lo] => Some(v4_of(hi, lo)),
        _ => None,
    }
}

/// The IPv4 address a connection to `v6` reaches through a mapping or a translator, judged as that
/// address: IPv4-mapped `::ffff:0:0/96`, SIIT `::ffff:0:0:0/96`, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`.
fn carried_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped().or_else(|| siit_v4(v6)) {
        return Some(v4);
    }
    let s = v6.segments();
    if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
        return Some(v4_of(s[6], s[7]));
    }
    if s[0] == 0x2002 {
        return Some(v4_of(s[1], s[2]));
    }
    None
}

/// Public unicast address that guest code may reach. IPv6: an address that carries IPv4 is judged
/// by it ([`carried_v4`]); anything else only inside global unicast `2000::/3` — never loopback,
/// link/site/unique local, multicast, IPv4-compatible, local-use or other NAT64 prefixes
/// (`64:ff9b:1::/48`, RFC 8215), discard-only, SRv6 or reserved blocks — and there not in the
/// special-purpose blocks that reach no web server: `2001::/23` (IETF protocol assignments: Teredo,
/// an obfuscated IPv4 inside, benchmarking, ORCHID, ORCHIDv2, DRIP, AMT, AS112, anycast),
/// documentation `2001:db8::/32` and `3fff::/20` (RFC 9637).
pub fn ip_is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4_public(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = carried_v4(v6) {
                return v4_public(v4);
            }
            let s = v6.segments();
            (s[0] & 0xe000) == 0x2000 // global unicast 2000::/3
                && !(s[0] == 0x2001 && s[1] < 0x0200) // IETF protocol assignments 2001::/23
                && !(s[0] == 0x2001 && s[1] == 0x0db8) // documentation 2001:db8::/32
                && !(s[0] == 0x3fff && s[1] < 0x1000) // documentation 3fff::/20
        }
    }
}

/// Public unicast IPv4: outside the RFC 6890 special-purpose blocks.
pub fn v4_public(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(o[0] == 0
        || o[0] == 10
        || o[0] == 127
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT 100.64/10
        || (o[0] == 169 && o[1] == 254) // link local, cloud metadata
        || (o[0] == 172 && (o[1] & 0xf0) == 16)
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF protocol assignments
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // documentation
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // benchmarking 198.18/15
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || o[0] >= 224) // multicast, reserved, broadcast
}
