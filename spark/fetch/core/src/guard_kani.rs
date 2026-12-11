// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Kani proofs of Border B4, the address rules of the SSRF guard (`ip_rules.rs`, the same file in
//! the gateway). Bounded model checking with nothing bounded: every one of the 2^32 IPv4 and
//! 2^128 IPv6 addresses is symbolic, so each check below holds for the whole address space.
//!
//! The spec is written here, apart from the code, as CIDR membership over `u32`/`u128` — the
//! RFC 6890 / IANA special-purpose tables as `pub/overlay/VERIFICATION.md` (row B4) and
//! `tests/b4_proptest.rs` state them — and never calls the product's helpers.
//!
//! ```text
//! cd fetch/core/kani && cargo kani --harness guard::kani_proofs::
//! ```

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{canonical_ip, ip_is_public, v4_public, DenyNet};

// ---- the spec ----------------------------------------------------------------------------------

/// IPv4 blocks no app may reach (RFC 6890 and the IANA IPv4 special-purpose registry): network,
/// prefix length.
const V4_BLOCKED: [(u32, u32); 14] = [
    (0x0000_0000, 8),  // 0.0.0.0/8 "this network"
    (0x0a00_0000, 8),  // 10.0.0.0/8 private
    (0x6440_0000, 10), // 100.64.0.0/10 shared address space (CGNAT)
    (0x7f00_0000, 8),  // 127.0.0.0/8 loopback
    (0xa9fe_0000, 16), // 169.254.0.0/16 link local, cloud metadata
    (0xac10_0000, 12), // 172.16.0.0/12 private
    (0xc000_0000, 24), // 192.0.0.0/24 IETF protocol assignments
    (0xc000_0200, 24), // 192.0.2.0/24 documentation TEST-NET-1
    (0xc0a8_0000, 16), // 192.168.0.0/16 private
    (0xc612_0000, 15), // 198.18.0.0/15 benchmarking
    (0xc633_6400, 24), // 198.51.100.0/24 documentation TEST-NET-2
    (0xcb00_7100, 24), // 203.0.113.0/24 documentation TEST-NET-3
    (0xe000_0000, 4),  // 224.0.0.0/4 multicast
    (0xf000_0000, 4),  // 240.0.0.0/4 reserved, limited broadcast
];

fn in4(a: u32, net: u32, p: u32) -> bool {
    p == 0 || (a ^ net) >> (32 - p) == 0
}

fn in6(a: u128, net: u128, p: u32) -> bool {
    p == 0 || (a ^ net) >> (128 - p) == 0
}

fn spec_v4_public(a: u32) -> bool {
    let mut i = 0;
    while i < V4_BLOCKED.len() {
        let (n, p) = V4_BLOCKED[i];
        if in4(a, n, p) {
            return false;
        }
        i += 1;
    }
    true
}

/// The IPv4 address an IPv6 address carries for the guard: IPv4-mapped `::ffff:0:0/96`, SIIT
/// `::ffff:0:0:0/96` (RFC 7915), NAT64 well-known `64:ff9b::/96` (RFC 6052): the low 32 bits;
/// 6to4 `2002::/16` (RFC 3056): bits 80..112.
fn spec_carried(x: u128) -> Option<u32> {
    if in6(x, 0xffff << 32, 96) || in6(x, 0xffff << 48, 96) || in6(x, 0x0064_ff9b << 96, 96) {
        return Some(x as u32);
    }
    if in6(x, 0x2002 << 112, 16) {
        return Some((x >> 80) as u32);
    }
    None
}

/// IANA IPv6: public only inside global unicast `2000::/3`, outside IETF protocol assignments
/// `2001::/23`, documentation `2001:db8::/32` and `3fff::/20` (RFC 9637); an address that carries
/// IPv4 is judged by that IPv4 address.
fn spec_v6_public(x: u128) -> bool {
    if let Some(v4) = spec_carried(x) {
        return spec_v4_public(v4);
    }
    in6(x, 0x2000 << 112, 3)
        && !in6(x, 0x2001 << 112, 23)
        && !in6(x, 0x2001_0db8 << 96, 32)
        && !in6(x, 0x3fff << 112, 20)
}

/// IPv4-compatible `::a.b.c.d` (RFC 4291 §2.5.5.1, deprecated): `::/96` without `::` and `::1`.
fn spec_compat(x: u128) -> bool {
    x >> 32 == 0 && x >= 2
}

// ---- the proofs --------------------------------------------------------------------------------

/// `v4_public` (and `ip_is_public` on IPv4) is exactly "outside the RFC 6890 blocks", for all
/// 2^32 addresses; `canonical_ip` leaves IPv4 alone.
#[kani::proof]
#[kani::unwind(20)]
fn v4_public_is_rfc6890() {
    let a: u32 = kani::any();
    let ip = Ipv4Addr::from(a);
    let want = spec_v4_public(a);
    assert_eq!(v4_public(ip), want);
    assert_eq!(ip_is_public(IpAddr::V4(ip)), want);
    assert_eq!(canonical_ip(IpAddr::V4(ip)), IpAddr::V4(ip));
}

/// `ip_is_public` on IPv6 is exactly the IANA spec, for all 2^128 addresses.
#[kani::proof]
#[kani::unwind(20)]
fn v6_public_is_iana() {
    let x: u128 = kani::any();
    assert_eq!(ip_is_public(IpAddr::V6(Ipv6Addr::from(x))), spec_v6_public(x));
}

/// `canonical_ip` of any IPv6 address that carries IPv4 (mapped, SIIT, NAT64, 6to4, and the
/// IPv4-compatible form) is that IPv4 address; every other IPv6 address stays as it is. So it is
/// idempotent, and `::`/`::1` stay IPv6.
#[kani::proof]
#[kani::unwind(20)]
fn canonical_ip_extracts_the_carried_ipv4() {
    let x: u128 = kani::any();
    let want = match spec_carried(x) {
        Some(v4) => IpAddr::V4(Ipv4Addr::from(v4)),
        None if spec_compat(x) => IpAddr::V4(Ipv4Addr::from(x as u32)),
        None => IpAddr::V6(Ipv6Addr::from(x)),
    };
    let c = canonical_ip(IpAddr::V6(Ipv6Addr::from(x)));
    assert_eq!(c, want);
    assert_eq!(canonical_ip(c), c);
}

/// Judging an address in its canonical form gives the same decision, for all 2^128 IPv6
/// addresses — except the IPv4-compatible `::a.b.c.d`, which is always refused as IPv6 (the safe
/// side: such an address only passes when written as IPv4). In particular a refused address is
/// never made public by canonicalisation unless it is IPv4-compatible, and a public one stays public.
#[kani::proof]
#[kani::unwind(20)]
fn canonical_form_keeps_the_decision() {
    let x: u128 = kani::any();
    let ip = IpAddr::V6(Ipv6Addr::from(x));
    let c = canonical_ip(ip);
    if spec_compat(x) {
        assert!(!ip_is_public(ip));
    } else {
        assert_eq!(ip_is_public(c), ip_is_public(ip));
    }
    if ip_is_public(ip) {
        assert!(ip_is_public(c));
    }
}

/// `DenyNet::contains` is CIDR membership of the canonical form, for any network the parser can
/// make (canonical address, prefix ≤ 32 / ≤ 128) and any probe; an IPv4 entry matches its address
/// in every IPv6 spelling (mapped, SIIT, NAT64, 6to4 with any subnet and interface id,
/// IPv4-compatible). No overflow on any prefix, `/0` included.
#[kani::proof]
#[kani::unwind(20)]
fn deny_net_contains_is_cidr() {
    let v4_net: bool = kani::any();
    let net = if v4_net {
        let n: u32 = kani::any();
        let p: u8 = kani::any();
        kani::assume(p <= 32);
        DenyNet { addr: IpAddr::V4(Ipv4Addr::from(n)), prefix: p }
    } else {
        let n: u128 = kani::any();
        kani::assume(spec_carried(n).is_none() && !spec_compat(n));
        let p: u8 = kani::any();
        kani::assume(p <= 128);
        DenyNet { addr: IpAddr::V6(Ipv6Addr::from(n)), prefix: p }
    };
    // any probe, as IPv4 or IPv6
    let probe = if kani::any() { IpAddr::V4(Ipv4Addr::from(kani::any::<u32>())) } else { IpAddr::V6(Ipv6Addr::from(kani::any::<u128>())) };
    let want = match (net.addr, probe) {
        (IpAddr::V4(n), IpAddr::V4(a)) => in4(u32::from(a), u32::from(n), net.prefix as u32),
        (IpAddr::V4(n), IpAddr::V6(x)) => {
            let x = u128::from(x);
            let carried = match spec_carried(x) {
                Some(v4) => Some(v4),
                None if spec_compat(x) => Some(x as u32),
                None => None,
            };
            carried.is_some_and(|a| in4(a, u32::from(n), net.prefix as u32))
        }
        (IpAddr::V6(n), IpAddr::V6(x)) => {
            let x = u128::from(x);
            spec_carried(x).is_none() && !spec_compat(x) && in6(x, u128::from(n), net.prefix as u32)
        }
        (IpAddr::V6(_), IpAddr::V4(_)) => false,
    };
    assert_eq!(net.contains(probe), want);
}

/// A host entry made from any spelling denies every spelling of the same IPv4 address.
#[kani::proof]
#[kani::unwind(20)]
fn deny_host_holds_for_every_spelling() {
    let a: u32 = kani::any();
    let low: u128 = kani::any();
    let a6 = a as u128;
    let spellings = [
        a6 | 0xffff << 32,                                   // mapped
        a6 | 0xffff << 48,                                   // SIIT
        a6 | 0x0064_ff9b << 96,                              // NAT64
        0x2002 << 112 | a6 << 80 | (low & ((1 << 80) - 1)), // 6to4, any subnet and interface id
    ];
    let k: usize = kani::any();
    kani::assume(k < 5);
    let entry = if k < 4 { IpAddr::V6(Ipv6Addr::from(spellings[k])) } else { IpAddr::V4(Ipv4Addr::from(a)) };
    let n = DenyNet::host(entry);
    assert!(n.contains(IpAddr::V4(Ipv4Addr::from(a))));
    let j: usize = kani::any();
    kani::assume(j < 4);
    assert!(n.contains(IpAddr::V6(Ipv6Addr::from(spellings[j]))));
    if a >= 2 {
        assert!(n.contains(IpAddr::V6(Ipv6Addr::from(a6))));
    }
}
