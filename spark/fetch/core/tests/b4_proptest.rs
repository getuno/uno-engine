// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Property-based tests for Border B4, the SSRF guard (`fetch/core/src/guard.rs`, kept in step with
//! the gateway's `crates/spark-gw/src/fetch.rs`): `v4_public`, `ip_is_public`, `canonical_ip`,
//! `DenyNet` and `Guard`, plus the URL spellings `Fetcher::precheck` sees.
//!
//! Each address rule is checked against an oracle written independently of the code (CIDR tables
//! over `u32`/`u128`): IPv4 is public outside the RFC 6890 blocks; IPv6 is public only inside
//! global unicast `2000::/3`, outside `2001::/23`, `2001:db8::/32` and `3fff::/20`, and an IPv6
//! address that carries IPv4 (mapped `::ffff:0:0/96`, SIIT `::ffff:0:0:0/96`, NAT64 `64:ff9b::/96`,
//! 6to4 `2002::/16`) is judged by that IPv4 address. 13 properties (27 648 cases) and three tables.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::cell::RefCell;

use proptest::prelude::*;
use spark_fetch_core::guard::{canonical_ip, ip_is_public, v4_public, DenyNet, Guard};
use spark_fetch_core::{Config, Fetcher, Opts};
use spark_proto::{ErrCode, ReqHead};
use url::{Host, Url};

fn cfg(cases: u32) -> ProptestConfig {
    ProptestConfig { cases, failure_persistence: None, ..ProptestConfig::default() }
}

// ---- oracles -------------------------------------------------------------------------------

/// The IPv4 blocks no app may reach (RFC 6890 and friends): network, prefix.
const V4_BLOCKED: [(u32, u32); 14] = [
    (0x0000_0000, 8),  // 0.0.0.0/8 "this network"
    (0x0a00_0000, 8),  // 10/8
    (0x6440_0000, 10), // 100.64/10 CGNAT
    (0x7f00_0000, 8),  // 127/8
    (0xa9fe_0000, 16), // 169.254/16 link local, cloud metadata
    (0xac10_0000, 12), // 172.16/12
    (0xc000_0000, 24), // 192.0.0/24 IETF protocol assignments
    (0xc000_0200, 24), // 192.0.2/24 TEST-NET-1
    (0xc0a8_0000, 16), // 192.168/16
    (0xc612_0000, 15), // 198.18/15 benchmarking
    (0xc633_6400, 24), // 198.51.100/24 TEST-NET-2
    (0xcb00_7100, 24), // 203.0.113/24 TEST-NET-3
    (0xe000_0000, 4),  // 224/4 multicast
    (0xf000_0000, 4),  // 240/4 reserved, broadcast
];

fn in4(a: u32, net: u32, p: u32) -> bool {
    p == 0 || (a ^ net) >> (32 - p) == 0
}

fn in6(a: u128, net: u128, p: u32) -> bool {
    p == 0 || (a ^ net) >> (128 - p) == 0
}

fn v4_blocked_oracle(a: Ipv4Addr) -> bool {
    V4_BLOCKED.iter().any(|&(n, p)| in4(u32::from(a), n, p))
}

/// The IPv4 address an IPv6 one carries for the guard: mapped, SIIT, NAT64 well-known, 6to4.
fn carried_v4(a: Ipv6Addr) -> Option<Ipv4Addr> {
    let x = u128::from(a);
    if in6(x, 0xffff << 32, 96) || in6(x, 0xffff << 48, 96) || in6(x, 0x0064_ff9b << 96, 96) {
        return Some(Ipv4Addr::from(x as u32));
    }
    if in6(x, 0x2002 << 112, 16) {
        return Some(Ipv4Addr::from((x >> 80) as u32));
    }
    None
}

/// IANA: global unicast `2000::/3` without its non-global special-purpose blocks.
fn v6_public_oracle(a: Ipv6Addr) -> bool {
    if let Some(v4) = carried_v4(a) {
        return !v4_blocked_oracle(v4);
    }
    let x = u128::from(a);
    in6(x, 0x2 << 124, 3)
        && !in6(x, 0x2001 << 112, 23) // IETF protocol assignments (Teredo, benchmarking, ORCHID, ORCHIDv2, DRIP, AMT, AS112)
        && !in6(x, 0x2001_0db8 << 96, 32) // documentation
        && !in6(x, 0x3fff << 112, 20) // documentation (RFC 9637)
}

// ---- IPv6 spellings of an IPv4 address ----------------------------------------------------

fn v6(x: u128) -> Ipv6Addr {
    Ipv6Addr::from(x)
}
fn mapped(a: Ipv4Addr) -> Ipv6Addr {
    v6(0xffff << 32 | u32::from(a) as u128)
}
fn siit(a: Ipv4Addr) -> Ipv6Addr {
    v6(0xffff << 48 | u32::from(a) as u128)
}
fn nat64(a: Ipv4Addr) -> Ipv6Addr {
    v6(0x0064_ff9b << 96 | u32::from(a) as u128)
}
/// 6to4 `2002:a.b.c.d::/48` with any subnet and interface id.
fn six_to_four(a: Ipv4Addr, low: u128) -> Ipv6Addr {
    v6(0x2002 << 112 | (u32::from(a) as u128) << 80 | (low & ((1 << 80) - 1)))
}
fn compat(a: Ipv4Addr) -> Ipv6Addr {
    v6(u32::from(a) as u128)
}
/// Local-use NAT64 `64:ff9b:1::/48` (RFC 8215) with the IPv4 address in the low 32 bits.
fn local_nat64(a: Ipv4Addr, mid: u64) -> Ipv6Addr {
    v6(0x0064_ff9b_0001 << 80 | ((mid as u128) & 0xffff_ffff_ffff) << 32 | u32::from(a) as u128)
}
/// A NAT64-like prefix that is not `64:ff9b::/96`: `64:ff9b:x:y:z:w::/96`, not all of x..w zero.
fn nat64_non96(a: Ipv4Addr, mid: u64) -> Ipv6Addr {
    let mid = if mid == 0 { 1 } else { mid };
    v6(0x0064_ff9b << 96 | (mid as u128) << 32 | u32::from(a) as u128)
}
/// Teredo `2001:0:server:flags:port:client`, the client obfuscated (RFC 4380).
fn teredo(a: Ipv4Addr, server: u32, flags_port: u32) -> Ipv6Addr {
    v6(0x2001_0000 << 96 | (server as u128) << 64 | (flags_port as u128) << 32 | (!u32::from(a)) as u128)
}

// ---- strategies ---------------------------------------------------------------------------

fn arb_v4() -> impl Strategy<Value = Ipv4Addr> {
    prop_oneof![
        any::<u32>().prop_map(Ipv4Addr::from),
        // inside or at the edge of a blocked block
        (prop::sample::select(V4_BLOCKED.to_vec()), any::<u32>(), -2i64..=2).prop_map(|((n, p), r, d)| {
            let host = if p == 0 { r } else { r & (u32::MAX >> p) };
            let a = n | host;
            Ipv4Addr::from((a as i64 + d).clamp(0, u32::MAX as i64) as u32)
        }),
    ]
}

fn arb_private_v4() -> impl Strategy<Value = Ipv4Addr> {
    (prop::sample::select(V4_BLOCKED.to_vec()), any::<u32>())
        .prop_map(|((n, p), r)| Ipv4Addr::from(n | (r & (u32::MAX >> p))))
}

/// IPv6 prefixes worth hitting: every special block, its neighbours, and plain global unicast.
const V6_PREFIXES: &[(u128, u32)] = &[
    (0, 0),
    (0, 96),                                   // ::/96 IPv4-compatible, ::, ::1
    (0, 112),
    (0xffff << 32, 96),                        // mapped
    (0xffff << 48, 96),                        // SIIT
    (0xffff << 48, 80),                        // SIIT neighbours
    (0x0064_ff9b << 96, 96),                   // NAT64 well-known
    (0x0064_ff9b << 96, 32),                   // NAT64 neighbours, not /96
    (0x0064_ff9b_0001 << 80, 48),              // local-use NAT64
    (0x0100 << 112, 64),                       // discard-only
    (0x0100_0000_0000_0001 << 64, 64),         // dummy prefix (RFC 9780)
    (0x2 << 124, 3),                           // global unicast (twice: drawn more often)
    (0x2 << 124, 3),
    (0x2001 << 112, 23),                       // IETF protocol assignments
    (0x2001 << 112, 32),                       // Teredo
    (0x2001_0002 << 96, 48),                   // benchmarking
    (0x2001_0010 << 96, 28),                   // ORCHID
    (0x2001_0020 << 96, 28),                   // ORCHIDv2
    (0x2001_0030 << 96, 28),                   // DRIP
    (0x2001_0003 << 96, 32),                   // AMT
    (0x2001_0200 << 96, 23),                   // the next /23 (APNIC): global
    (0x2001_0db8 << 96, 32),                   // documentation
    (0x2001_0db8 << 96, 28),                   // documentation neighbours
    (0x2002 << 112, 16),                       // 6to4
    (0x2620_004f_8000 << 80, 48),              // AS112 direct delegation: global
    (0x3fff << 112, 20),                       // documentation (RFC 9637)
    (0x3fff << 112, 16),                       // its neighbour 3fff:1000::/20.. global
    (0x4 << 124, 3),                           // unassigned 4000::/3
    (0x5f00 << 112, 16),                       // SRv6 SIDs
    (0xfc00 << 112, 7),                        // unique local
    (0xfe80 << 112, 10),                       // link local
    (0xfec0 << 112, 10),                       // site local
    (0xfe00 << 112, 9),                        // IETF reserved
    (0xff00 << 112, 8),                        // multicast
    (0x1 << 127, 1),                           // the upper half
    (0x1 << 124, 4),                           // 1000::/4, just below 2000::/3
];

fn arb_v6() -> impl Strategy<Value = Ipv6Addr> {
    prop_oneof![
        any::<u128>().prop_map(Ipv6Addr::from),
        (prop::sample::select(V6_PREFIXES.to_vec()), any::<u128>()).prop_map(|((n, p), r)| {
            let host = if p == 0 { r } else { r & (u128::MAX >> p) };
            Ipv6Addr::from(n | host)
        }),
        (arb_v4(), any::<u64>(), any::<u128>(), 0..8u8).prop_map(|(a, mid, low, k)| match k {
            0 => mapped(a),
            1 => siit(a),
            2 => nat64(a),
            3 => six_to_four(a, low),
            4 => compat(a),
            5 => local_nat64(a, mid),
            6 => nat64_non96(a, mid),
            _ => teredo(a, mid as u32, (mid >> 32) as u32),
        }),
    ]
}

fn arb_ip() -> impl Strategy<Value = IpAddr> {
    prop_oneof![arb_v4().prop_map(IpAddr::V4), arb_v6().prop_map(IpAddr::V6)]
}

// ---- the fetcher (precheck: every check before a request starts) ---------------------------

/// Public networks the operator denies in the fetcher below.
const DENY: [&str; 4] = ["203.0.114.0/24", "45.10.0.0/16", "8.8.8.8", "::ffff:0:91.198.174.0/120"];
const DENY_V4: [(u32, u32); 4] = [(0xcb00_7200, 24), (0x2d0a_0000, 16), (0x0808_0808, 32), (0x5bc6_ae00, 24)];

thread_local! {
    static FETCHER: RefCell<Fetcher> = RefCell::new({
        let mut c = Config::new([10, 0, 2, 15], 24, [10, 0, 2, 2], vec![[10, 0, 2, 3]], 7);
        c.guard.deny = DENY.iter().map(|s| s.parse().unwrap()).collect();
        Fetcher::new(c, 0).expect("fetcher")
    });
}

fn precheck(url: &str) -> Result<(), ErrCode> {
    let h = ReqHead { method: "GET".into(), url: url.into(), headers: vec![] };
    FETCHER.with(|f| f.borrow().precheck(&h, 0, 5_000, &Opts::default()))
}

fn guard() -> Guard {
    Guard { deny: DENY.iter().map(|s| s.parse().unwrap()).collect(), ..Guard::default() }
}

/// Every URL host spelling the WHATWG parser reads as this IPv4 address.
fn spellings(a: Ipv4Addr, pick: u32) -> Vec<String> {
    let o = a.octets();
    let n = u32::from(a);
    let part = |v: u32, base: u32| match base {
        0 => format!("{v}"),
        1 => format!("0{v:o}"),
        2 => format!("00{v:o}"),
        3 => format!("0x{v:x}"),
        _ => format!("0X{v:X}"),
    };
    let b = |i: u32| (pick >> (3 * i)) % 5;
    let lo24 = n & 0xff_ffff;
    let lo16 = n & 0xffff;
    let mut out = vec![
        format!("{}.{}.{}.{}", o[0], o[1], o[2], o[3]),
        format!("{}.{}.{}.{}", part(o[0] as u32, b(0)), part(o[1] as u32, b(1)), part(o[2] as u32, b(2)), part(o[3] as u32, b(3))),
        format!("{}.{}", part(o[0] as u32, b(4)), part(lo24, b(5))),
        format!("{}.{}.{}", part(o[0] as u32, b(6)), part(o[1] as u32, b(7)), part(lo16, b(8))),
        part(n, b(9)),
        format!("{n}"),
        format!("0x{n:08x}"),
        format!("0{n:o}"),
    ];
    let dotted: Vec<String> = out.iter().map(|s| format!("{s}.")).collect();
    out.extend(dotted);
    out
}

fn assert_denied_everywhere(a: Ipv4Addr, pick: u32) -> Result<(), TestCaseError> {
    for s in spellings(a, pick) {
        let u = Url::parse(&format!("http://{s}/")).map_err(|e| TestCaseError::fail(format!("{s}: {e}")))?;
        prop_assert_eq!(u.host(), Some(Host::Ipv4(a)), "{} is {}", s, a);
        prop_assert_eq!(precheck(u.as_str()), Err(ErrCode::Denied), "http://{}/", s);
        // a scheme-relative redirect lands on the same host
        let j = Url::parse("https://example.com/a").unwrap().join(&format!("//{s}/x")).unwrap();
        prop_assert_eq!(j.host(), Some(Host::Ipv4(a)));
        prop_assert_eq!(precheck(j.as_str()), Err(ErrCode::Denied), "//{}/x", s);
    }
    Ok(())
}

// ---- properties ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(cfg(4096))]

    /// 1. `v4_public` (and `ip_is_public` on IPv4) is exactly "outside the RFC 6890 blocks".
    #[test]
    fn prop_v4_public_matches_rfc6890_oracle(a in arb_v4()) {
        prop_assert_eq!(v4_public(a), !v4_blocked_oracle(a), "{}", a);
        prop_assert_eq!(ip_is_public(IpAddr::V4(a)), v4_public(a), "{}", a);
    }

    /// 7. `ip_is_public` on IPv6 is the IANA oracle; and an address public as IPv6 stays public
    /// in its canonical form.
    #[test]
    fn prop_ip_is_public_v6_matches_iana_oracle(a in arb_v6()) {
        prop_assert_eq!(ip_is_public(IpAddr::V6(a)), v6_public_oracle(a), "{}", a);
        if ip_is_public(IpAddr::V6(a)) {
            prop_assert!(ip_is_public(canonical_ip(IpAddr::V6(a))), "{} -> {}", a, canonical_ip(IpAddr::V6(a)));
        }
    }
}

proptest! {
    #![proptest_config(cfg(2048))]

    /// 2. A private IPv4 address is refused in every spelling a URL may give it.
    #[test]
    fn prop_private_ipv4_url_spellings_all_denied(a in arb_private_v4(), pick in any::<u32>()) {
        assert_denied_everywhere(a, pick)?;
    }

    /// 4. `canonical_ip` is idempotent.
    #[test]
    fn prop_canonical_ip_idempotent(ip in arb_ip()) {
        let c = canonical_ip(ip);
        prop_assert_eq!(canonical_ip(c), c, "{}", ip);
        if let IpAddr::V4(_) = ip { prop_assert_eq!(c, ip); }
    }

    /// 5. `canonical_ip` gives the IPv4 address of every IPv6 spelling that carries one; `::` and
    /// `::1` stay IPv6.
    #[test]
    fn prop_canonical_ip_extracts_all_v4_embeddings(a in arb_v4(), low in any::<u128>()) {
        let want = IpAddr::V4(a);
        for x in [mapped(a), siit(a), nat64(a), six_to_four(a, low)] {
            prop_assert_eq!(canonical_ip(IpAddr::V6(x)), want, "{}", x);
        }
        if u32::from(a) >= 2 {
            prop_assert_eq!(canonical_ip(IpAddr::V6(compat(a))), want);
        }
        for x in [Ipv6Addr::UNSPECIFIED, Ipv6Addr::LOCALHOST] {
            prop_assert_eq!(canonical_ip(IpAddr::V6(x)), IpAddr::V6(x));
        }
    }

    /// 6. The B4 invariant: a private IPv4 address is never reachable in any IPv6 spelling —
    /// not public, not allowed, no address to dial, refused before a request starts.
    #[test]
    fn prop_private_ipv4_embedded_in_any_ipv6_never_public(a in arb_private_v4(), mid in any::<u64>(), low in any::<u128>()) {
        let g = Guard::default();
        let forms = [
            ("mapped", mapped(a)), ("siit", siit(a)), ("nat64", nat64(a)), ("local-nat64", local_nat64(a, mid)),
            ("nat64-non96", nat64_non96(a, mid)), ("6to4", six_to_four(a, low)), ("compat", compat(a)),
            ("teredo", teredo(a, mid as u32, (mid >> 32) as u32)),
        ];
        for (name, x) in forms {
            let ip = IpAddr::V6(x);
            prop_assert!(!ip_is_public(ip), "private {} passed ip_is_public as {} ({})", a, name, x);
            prop_assert!(!g.allows(ip, 443), "{} {}", name, x);
            prop_assert_eq!(g.check(ip, 443), None, "{} {}", name, x);
            prop_assert_eq!(precheck(&format!("http://[{x}]/")), Err(ErrCode::Denied), "{} {}", name, x);
        }
    }

    /// 8. `DenyNet::from_str` is total on any string.
    #[test]
    fn prop_denynet_from_str_never_panics(s in prop::collection::vec(any::<char>(), 0..48)) {
        let s: String = s.into_iter().collect();
        if let Ok(n) = s.parse::<DenyNet>() {
            prop_assert_eq!(n.to_string().parse::<DenyNet>(), Ok(n));
        }
    }

    /// 9. ... and on CIDR-shaped strings: any address, any prefix (overflowing too), junk after it.
    #[test]
    fn prop_denynet_cidr_shapes_never_panic(ip in arb_ip(), p in 0u32..400, junk in prop::sample::select(vec!["", "x", "/", "/0", " ", ".", ":", "%eth0", "\u{0}", "0"])) {
        for s in [format!("{ip}/{p}{junk}"), format!("{ip}{junk}"), format!("{ip}/{junk}"), format!("/{p}")] {
            if let Ok(n) = s.parse::<DenyNet>() {
                prop_assert_eq!(n.to_string().parse::<DenyNet>(), Ok(n), "{}", s);
                let max = if n.to_string().contains(':') { 128 } else { 32 };
                let np: u32 = n.to_string().rsplit_once('/').unwrap().1.parse().unwrap();
                prop_assert!(np <= max, "{}", s);
            }
        }
    }

    /// 10. An IPv4 deny network matches exactly its CIDR (host bits in the entry ignored), for
    /// the probe in every IPv6 spelling; written as mapped or SIIT `/96+p` it is the same entry.
    #[test]
    fn prop_denynet_v4_cidr_oracle_and_embeddings(net in any::<u32>(), p in 0u32..=32, probe in arb_v4(), low in any::<u128>()) {
        let netv4 = Ipv4Addr::from(net);
        let n: DenyNet = format!("{netv4}/{p}").parse().unwrap();
        let want = in4(u32::from(probe), net, p);
        prop_assert_eq!(n.contains(IpAddr::V4(probe)), want, "{}/{} vs {}", netv4, p, probe);
        let mut forms = vec![("mapped", mapped(probe)), ("siit", siit(probe)), ("nat64", nat64(probe)), ("6to4", six_to_four(probe, low))];
        if u32::from(probe) >= 2 {
            forms.push(("compat", compat(probe)));
        }
        for (name, x) in forms {
            prop_assert_eq!(n.contains(IpAddr::V6(x)), want, "{} mismatch for {}/{} vs {}", name, netv4, p, probe);
        }
        prop_assert_eq!(format!("::ffff:{netv4}/{}", 96 + p).parse::<DenyNet>(), Ok(n));
        prop_assert_eq!(format!("{}/{}", siit(netv4), 96 + p).parse::<DenyNet>(), Ok(n));
        prop_assert_eq!(n.to_string().parse::<DenyNet>(), Ok(n));
    }

    /// 13. `Guard`: ports and deny entries always win, `check` gives an address only when `allows`
    /// (or a dev pair) says so and only a public one, `proxy_ok` and `wire_port` as documented.
    #[test]
    fn prop_guard_policy_soundness(
        ports in prop::collection::vec(prop::sample::select(vec![80u16, 443, 8080, 8443, 22, 25, 0, 65535]), 0..5),
        deny in prop::collection::vec((arb_ip(), any::<u8>()), 0..4),
        dev in prop::collection::vec((arb_v4(), prop::sample::select(vec![80u16, 443, 18080])), 0..3),
        shift in prop::sample::select(vec![0u16, 1, 40000, u16::MAX]),
        ip in arb_ip(),
        port in prop::sample::select(vec![80u16, 443, 8080, 8443, 22, 18080, 0, 65535]),
    ) {
        let deny: Vec<DenyNet> = deny.into_iter().filter_map(|(a, p)| {
            let c = canonical_ip(a);
            let max = if c.is_ipv4() { 33 } else { 129 };
            format!("{c}/{}", p as u32 % max).parse().ok()
        }).collect();
        let g = Guard { allowed_ports: ports.clone(), deny: deny.clone(), dev_allow: dev.clone(), dev_shift: shift };
        let denied = deny.iter().any(|n| n.contains(ip));
        prop_assert_eq!(g.allows(ip, port), ports.contains(&port) && ip_is_public(ip) && !denied);
        let as_v4 = match ip { IpAddr::V4(a) => Some(a), IpAddr::V6(x) => x.to_ipv4_mapped() };
        let dev_pair = as_v4.is_some_and(|a| dev.contains(&(a, port)));
        match g.check(ip, port) {
            Some(a) => {
                prop_assert_eq!(Some(a), as_v4);
                prop_assert!(dev_pair || (g.allows(ip, port) && v4_public(a)), "{} {}", ip, port);
            }
            None => prop_assert!(!dev_pair && !(g.allows(ip, port) && as_v4.is_some())),
        }
        if let Some(a) = as_v4 {
            let w = g.wire_port(a, port);
            prop_assert_eq!(w, if shift != 0 && dev.contains(&(a, port)) { port.saturating_add(shift) } else { port });
            let pd = deny.iter().any(|n| n.contains(IpAddr::V4(a)));
            prop_assert_eq!(g.proxy_ok(a, port), dev.contains(&(a, port)) || (v4_public(a) && !pd));
        }
    }
}

proptest! {
    #![proptest_config(cfg(1024))]

    /// 3. A public address on the deny list is refused in every URL spelling and every IPv6
    /// spelling (mapped, SIIT, NAT64, 6to4, IPv4-compatible).
    #[test]
    fn prop_denied_public_ipv4_all_spellings_denied(k in 0..DENY_V4.len(), r in any::<u32>(), pick in any::<u32>(), low in any::<u128>()) {
        let (n, p) = DENY_V4[k];
        let a = Ipv4Addr::from(n | (r & u32::MAX.checked_shr(p).unwrap_or(0)));
        prop_assert!(v4_public(a));
        assert_denied_everywhere(a, pick)?;
        let g = guard();
        let mut forms = vec![mapped(a), siit(a), nat64(a), six_to_four(a, low)];
        if u32::from(a) >= 2 { forms.push(compat(a)); }
        for x in forms {
            prop_assert!(!g.allows(IpAddr::V6(x), 443), "denied {} bypassed allows via {}", a, x);
            prop_assert_eq!(precheck(&format!("http://[{x}]/")), Err(ErrCode::Denied), "{}", x);
        }
        // and without the entry the same address is fine
        prop_assert!(Guard::default().allows(IpAddr::V4(a), 443));
    }

    /// 11. An IPv6 deny network matches exactly its CIDR over `u128` and never an IPv4 address.
    #[test]
    fn prop_denynet_v6_cidr_oracle_and_roundtrip(net in arb_v6(), p in 0u32..=128, probe in arb_ip(), v4 in arb_v4()) {
        prop_assume!(canonical_ip(IpAddr::V6(net)).is_ipv6());
        let n: DenyNet = format!("{net}/{p}").parse().unwrap();
        let want = match canonical_ip(probe) {
            IpAddr::V6(x) => in6(u128::from(x), u128::from(net), p),
            IpAddr::V4(_) => false,
        };
        prop_assert_eq!(n.contains(probe), want, "{}/{} vs {}", net, p, probe);
        prop_assert!(!n.contains(IpAddr::V4(v4)));
        prop_assert_eq!(n.to_string().parse::<DenyNet>(), Ok(n));
    }

    /// 12. A network written in a form that carries IPv4 is refused unless it is mapped or SIIT
    /// with a prefix of 96 or more (which is that IPv4 network).
    #[test]
    fn prop_denynet_refuses_embedded_v4_cidrs(a in arb_v4(), p in 0u32..=255, low in any::<u128>()) {
        let refused = |s: String| -> Result<(), TestCaseError> {
            let r = s.parse::<DenyNet>();
            prop_assert!(r.is_err(), "{} must not parse: {:?}", s, r);
            Ok(())
        };
        refused(format!("{}/{p}", nat64(a)))?;
        refused(format!("{}/{p}", six_to_four(a, low)))?;
        if u32::from(a) >= 2 {
            refused(format!("{}/{p}", compat(a)))?;
        }
        for x in [mapped(a), siit(a)] {
            let s = format!("{x}/{p}");
            if (96..=128).contains(&p) {
                prop_assert_eq!(s.parse::<DenyNet>(), format!("{a}/{}", p - 96).parse::<DenyNet>(), "{}", s);
            } else {
                refused(s)?;
            }
        }
    }
}

// ---- tables ---------------------------------------------------------------------------------

/// Every blocked IPv4 block at its exact edges: first-1 and last+1 public (unless in a
/// neighbouring block), first and last blocked.
#[test]
fn v4_public_exact_boundaries() {
    for (n, p) in V4_BLOCKED {
        let last = n | (u32::MAX >> p);
        for a in [n, last] {
            assert!(!v4_public(Ipv4Addr::from(a)), "{}", Ipv4Addr::from(a));
        }
        for a in [n.checked_sub(1), last.checked_add(1)].into_iter().flatten() {
            let a = Ipv4Addr::from(a);
            assert_eq!(v4_public(a), !v4_blocked_oracle(a), "{a}");
        }
    }
    for (a, public) in [
        ("0.255.255.255", false), ("1.0.0.0", true), ("9.255.255.255", true), ("11.0.0.0", true), ("100.63.255.255", true),
        ("100.64.0.0", false), ("100.127.255.255", false), ("100.128.0.0", true), ("126.255.255.255", true), ("128.0.0.0", true),
        ("169.253.255.255", true), ("169.255.0.0", true), ("172.15.255.255", true), ("172.32.0.0", true), ("191.255.255.255", true),
        ("192.0.1.0", true), ("192.0.3.0", true), ("192.167.255.255", true), ("192.169.0.0", true), ("198.17.255.255", true),
        ("198.20.0.0", true), ("198.51.99.255", true), ("198.51.101.0", true), ("203.0.112.255", true), ("203.0.114.0", true),
        ("223.255.255.255", true), ("224.0.0.0", false), ("255.255.255.255", false), ("192.88.99.1", true),
    ] {
        assert_eq!(v4_public(a.parse().unwrap()), public, "{a}");
    }
}

/// URL spellings: none reaches a private or denied address; malformed hosts are bad arguments.
#[test]
fn tricky_url_spellings_cannot_bypass_guard() {
    let denied = [
        "http://127.0.0.1/", "http://0177.0.0.1/", "http://0000177.00.00.01/", "http://017700000001/", "http://012.0.0.1/",
        "http://0144.0100.0.1/", "http://0251.0376.0251.0376/", "http://00.0.0.0/", "http://0x7f.0.0.1/", "http://0X7F000001/",
        "http://0x7f.1/", "http://0x0a000001/", "http://0x64400001/", "http://0xa9fea9fe/", "http://0x0/", "http://127.1/",
        "http://127.0.1/", "http://2130706433/", "http://0/", "http://10.1/", "http://167772161/", "http://100.4194305/",
        "http://1681915905/", "http://169.254.43518/", "http://2852039166/", "http://0x7f.01.1/", "http://127.0.0.1./",
        "http://0177.0.0.1./", "http://0x7f000001./", "http://127.1./", "http://0./", "http://１２７.０.０.１/",
        "http://127。0。0。1/", "http://０ｘ７ｆ.１/", "http://1.1.1.1@127.0.0.1/", "http://127.0.0.%31/",
        "http://%30%78%37%66%2e%31/", "http://[::1]/", "http://[::]/", "http://[::ffff:127.0.0.1]/", "http://[::ffff:7f00:1]/",
        "http://[::ffff:0:127.0.0.1]/", "http://[::ffff:0:7f00:1]/", "http://[::ffff:0:169.254.169.254]/",
        "http://[::ffff:0:a9fe:a9fe]/latest/meta-data/", "http://[::ffff:0:10.0.0.1]/", "http://[::ffff:0:100.64.0.1]/",
        "http://[::ffff:0:0.0.0.0]/", "http://[64:ff9b::127.0.0.1]/", "http://[64:ff9b::a9fe:a9fe]/", "http://[64:ff9b:1::1.1.1.1]/",
        "http://[64:ff9b:0:1::127.0.0.1]/", "http://[2002:7f00:1::]/", "http://[2002:a9fe:a9fe::1]/", "http://[::127.0.0.1]/",
        "http://[2001:0:4136:e378:8000:63bf:80ff:fffe]/", "http://[fe80::1]/", "http://[fd00::1]/", "http://[fec0::1]/",
        "http://[ff02::1]/", "http://[fe00::1]/", "http://[::1:0:0:1]/", "http://[4000::]/", "http://[5f00::1]/",
        "http://[3fff::1]/", "http://[2001:db8::1]/", "http://[2001:10::1]/", "http://[2001:20::1]/", "http://[2001:30::1]/",
        "http://[2001:2::1]/", "http://[100::1]/", "http://8.8.8.8/", "http://[::ffff:8.8.8.8]/", "http://[::ffff:0:8.8.8.8]/",
        "http://[64:ff9b::808:808]/", "http://[2002:808:808::]/", "http://203.0.114.9/", "http://[::ffff:0:cb00:7209]/",
        "http://91.198.174.192/", "http://[::ffff:91.198.174.192]/", "http://127.0.0.1:443/", "https://[::ffff:0:127.0.0.1]:8443/",
        "http://1.1.1.1:22/",
    ];
    for u in denied {
        assert_eq!(precheck(u), Err(ErrCode::Denied), "{u}");
    }
    for u in ["http://08.0.0.1/", "http://127.0.0.256/", "http://4294967296/", "http://[::ffff:0177.0.0.1]/", "http://[fe80::1%25eth0]/", "http://[::ffff:0:1.2.3]/"] {
        assert_eq!(precheck(u), Err(ErrCode::BadArg), "{u}");
    }
    // public IPv6 that is not mapped has no route from the IPv4-only node: unavailable, not denied
    for u in ["http://[2606:4700::1111]/", "http://[::ffff:0:1.1.1.1]/", "http://[64:ff9b::101:101]/", "http://[3fff:1000::1]/"] {
        assert_eq!(precheck(u), Err(ErrCode::Unavailable), "{u}");
    }
    assert_eq!(precheck("http://1.1.1.1/"), Ok(()));
    assert_eq!(precheck("http://[::ffff:1.1.1.1]/"), Ok(()));
}

/// The B4 regression: the forms that passed the guard before the fix.
#[test]
fn siit_and_non_global_ipv6_are_blocked() {
    let g = guard();
    for a in [
        "::ffff:0:127.0.0.1", "::ffff:0:169.254.169.254", "::ffff:0:10.0.0.1", "::ffff:0:100.64.0.1", "::ffff:0:0.0.0.0",
        "64:ff9b:0:1::127.0.0.1", "64:ff9b:0:1::1.1.1.1", "::1:0:0:1", "4000::", "5f00::1", "fe00::1", "3fff::1",
        "3fff:fff::1", "2001:10::1", "2001:20::1", "2001:30::1", "2001:3::1", "2001:4:112::1", "100:0:0:1::1",
    ] {
        let ip: IpAddr = a.parse().unwrap();
        assert!(!ip_is_public(ip), "{a} must not be public");
        assert!(!g.allows(ip, 443), "{a}");
        assert_eq!(precheck(&format!("http://[{a}]/")), Err(ErrCode::Denied), "{a}");
    }
    let d: DenyNet = "203.0.114.7".parse().unwrap();
    assert!(d.contains("::ffff:0:203.0.114.7".parse().unwrap()));
    assert_eq!("::ffff:0:0:0/96".parse::<DenyNet>().unwrap().to_string(), "0.0.0.0/0");
    assert_eq!("::ffff:0:203.0.114.0/120".parse::<DenyNet>().unwrap().to_string(), "203.0.114.0/24");
    assert!("::ffff:0:0:0/64".parse::<DenyNet>().is_err());
    assert_eq!(canonical_ip("::ffff:0:0:0".parse().unwrap()), IpAddr::V4(Ipv4Addr::UNSPECIFIED));
}
