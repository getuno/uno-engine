// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The SSRF guard: which addresses an app's `fetch` may connect to. The same rules as the gateway
//! (`crates/spark-gw/src/fetch.rs`: `ip_is_public`, `canonical_ip`, `DenyNet`, `UNO_INFRA_DENY`),
//! copied, not shared — the gateway is `std`, this crate is not. Keep the two in step.
//!
//! Applied to every address a name resolves to and to every redirect hop, before connecting; the
//! connection then goes to the address that was checked (no second resolution), so DNS rebinding
//! cannot point a request at a private network, cloud metadata or our own infrastructure.

use alloc::{format, string::String, vec::Vec};
use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::str::FromStr;

/// Public addresses of the operator's own infrastructure that no app may fetch, fixed when the PD is
/// built: `SPARK_INFRA_DENY="203.0.113.7/32,198.51.100.0/24"` (networks, comma-separated; the same list
/// as the gateway's `SPARK_FETCH_DENY`). Unset: none. The node's own config adds its addresses and the
/// gateway's (`Config::deny`).
pub const UNO_INFRA_DENY: &str = match option_env!("SPARK_INFRA_DENY") { Some(s) => s, None => "" };

/// [`UNO_INFRA_DENY`] parsed.
pub fn uno_infra_deny() -> Vec<DenyNet> {
    UNO_INFRA_DENY.split(',').map(str::trim).filter(|s| !s.is_empty())
        .map(|s| s.parse().expect("SPARK_INFRA_DENY entries are valid networks")).collect()
}

/// An address or a network apps may never fetch: `1.2.3.4`, `1.2.3.0/24`, `2001:db8::/32`.
/// Kept in canonical form ([`canonical_ip`]); a mapped or SIIT network `/96+n` is the IPv4 network
/// `/n`; a NAT64/6to4/IPv4-compatible *network* is refused (`64:ff9b::/96` would stand for all of
/// IPv4), as in the gateway.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DenyNet {
    addr: IpAddr,
    prefix: u8,
}

impl DenyNet {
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

impl FromStr for DenyNet {
    type Err = String;
    fn from_str(s: &str) -> Result<DenyNet, String> {
        let bad = || format!("{s:?} is not an IP address or a network (1.2.3.4, 1.2.3.0/24, 2001:db8::/32)");
        let (ip, prefix) = match s.split_once('/') {
            None => (s, None),
            Some((ip, p)) => (ip, Some(p.parse::<u8>().map_err(|_| bad())?)),
        };
        let ip: IpAddr = ip.parse().map_err(|_| bad())?;
        let host = DenyNet::host(ip);
        let Some(p) = prefix else { return Ok(host) };
        let p = match ip {
            IpAddr::V6(v6) if host.addr.is_ipv4() => {
                if v6.to_ipv4_mapped().is_none() && siit_v4(v6).is_none() {
                    return Err(format!("{s:?}: a NAT64, 6to4 or IPv4-compatible network stands for IPv4 addresses; name the IPv4 network itself (a.b.c.d/n)"));
                }
                p.checked_sub(96).ok_or_else(bad)?
            }
            _ => p,
        };
        if p > host.prefix {
            return Err(bad());
        }
        Ok(DenyNet { addr: host.addr, prefix: p })
    }
}

impl fmt::Display for DenyNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// The IPv4 address an IPv6 one stands for (IPv4-mapped `::ffff:a.b.c.d`, SIIT `::ffff:0:a.b.c.d`,
/// NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, IPv4-compatible `::a.b.c.d`) or the address itself.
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
fn siit_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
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
/// benchmarking, ORCHID, ORCHIDv2, DRIP, AMT, AS112, anycast), documentation `2001:db8::/32` and
/// `3fff::/20` (RFC 9637).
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

/// The guard's policy: allowed ports, the deny list, exceptions for tests.
#[derive(Clone, Debug)]
pub struct Guard {
    pub allowed_ports: Vec<u16>,
    pub deny: Vec<DenyNet>,
    /// DEV ONLY: exact addresses allowed despite the guard. Empty on a node.
    pub dev_allow: Vec<(Ipv4Addr, u16)>,
    /// TESTS ONLY (netcfg.py `fetch_dev_shift`; 0 on a node): a `dev_allow` pair `(ip, port)` is
    /// dialled at `port + dev_shift` — the emulator stand's servers on ports a user may open (a host
    /// without root, where 53/80/443 are not). The checks above stay on the pair as the URL names it.
    pub dev_shift: u16,
}

impl Default for Guard {
    fn default() -> Self {
        // the gateway's default ports (`FetchPolicy::default`)
        Guard { allowed_ports: alloc::vec![80, 443, 8080, 8443], deny: uno_infra_deny(), dev_allow: Vec::new(), dev_shift: 0 }
    }
}

impl Guard {
    /// An address apps may connect to: an allowed port, a public address, in no deny entry.
    pub fn allows(&self, ip: IpAddr, port: u16) -> bool {
        self.allowed_ports.contains(&port) && ip_is_public(ip) && !self.deny.iter().any(|n| n.contains(ip))
    }

    /// The IPv4 address a request may go to, or `None` (refused). IPv6 that stands for IPv4
    /// (`::ffff:a.b.c.d`) is dialled as that IPv4 address, as the gateway does.
    pub fn check(&self, ip: IpAddr, port: u16) -> Option<Ipv4Addr> {
        let v4 = match ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(v6) => v6.to_ipv4_mapped(),
        };
        if let Some(v4) = v4 {
            if self.dev_allow.contains(&(v4, port)) {
                return Some(v4);
            }
        }
        if !self.allows(ip, port) {
            return None;
        }
        v4
    }

    /// The port a checked `(ip, port)` is dialled at: `port`, but for a `dev_allow` pair with
    /// `dev_shift` (TESTS ONLY) `port + dev_shift`.
    pub fn wire_port(&self, ip: Ipv4Addr, port: u16) -> u16 {
        if self.dev_shift != 0 && self.dev_allow.contains(&(ip, port)) { port.saturating_add(self.dev_shift) } else { port }
    }

    /// An exit address's proxy may be dialled: a public address in no deny entry, any port (the
    /// provider's), or a DEV address of `dev_allow`.
    pub fn proxy_ok(&self, ip: Ipv4Addr, port: u16) -> bool {
        self.dev_allow.contains(&(ip, port)) || (v4_public(ip) && !self.deny.iter().any(|n| n.contains(IpAddr::V4(ip))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// The gateway's `private_and_special_addresses_are_blocked`.
    #[test]
    fn private_and_special_addresses_are_blocked() {
        for a in [
            "127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
            "255.255.255.255", "198.18.0.1", "::1", "::", "fe80::1", "fd00::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a9fe:a9fe",
            "2002:a9fe:a9fe::1", "::7f00:1",
        ] {
            assert!(!ip_is_public(ip(a)), "{a} must be blocked");
        }
        for a in ["1.1.1.1", "149.154.167.220", "172.32.0.1", "100.128.0.1", "2606:4700::1111", "::ffff:1.1.1.1"] {
            assert!(ip_is_public(ip(a)), "{a} must be allowed");
        }
    }

    /// The gateway's `resolver_refuses_private_targets_and_bad_ports`.
    #[test]
    fn private_targets_and_bad_ports_are_refused() {
        let g = Guard::default();
        assert!(g.check(ip("127.0.0.1"), 80).is_none());
        assert!(g.check(ip("169.254.169.254"), 80).is_none());
        assert!(g.check(ip("::1"), 443).is_none());
        assert!(g.check(ip("1.1.1.1"), 22).is_none());
        assert_eq!(g.check(ip("1.1.1.1"), 443), Some(Ipv4Addr::new(1, 1, 1, 1)));
        let dev = Guard { dev_allow: alloc::vec![(Ipv4Addr::new(127, 0, 0, 1), 18080)], ..Default::default() };
        assert!(dev.check(ip("127.0.0.1"), 18080).is_some());
        assert!(dev.check(ip("127.0.0.1"), 18081).is_none());
    }

    /// The gateway's `a_deny_entry_holds_for_every_spelling_of_the_address`.
    #[test]
    fn a_deny_entry_holds_for_every_spelling_of_the_address() {
        let g = Guard { deny: alloc::vec!["203.0.114.7".parse().unwrap()], ..Default::default() };
        for a in ["203.0.114.7", "::ffff:203.0.114.7", "::ffff:cb00:7207", "64:ff9b::cb00:7207", "2002:cb00:7207::1", "::cb00:7207"] {
            assert!(g.check(ip(a), 443).is_none(), "{a} must be refused");
        }
        assert!(g.check(ip("203.0.114.8"), 443).is_some());
    }

    /// The gateway's `a_mapped_address_is_dialled_as_ipv4`; other IPv6 has no route from an IPv4
    /// node (`None` even when public).
    #[test]
    fn a_mapped_address_is_dialled_as_ipv4() {
        let g = Guard::default();
        assert_eq!(g.check(ip("::ffff:1.1.1.1"), 443), Some(Ipv4Addr::new(1, 1, 1, 1)));
        for a in ["::ffff:10.0.0.1", "64:ff9b::a00:1", "64:ff9b:1::a00:1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "::ffff:169.254.169.254"] {
            assert!(g.check(ip(a), 443).is_none(), "{a} must be refused");
        }
        assert!(g.allows(ip("2606:4700::1111"), 443));
        assert_eq!(g.check(ip("2606:4700::1111"), 443), None);
    }

    /// The gateway's `deny_networks_parse_and_match` (without the live list: the node's list is
    /// its config, replaced as a whole).
    #[test]
    fn deny_networks_parse_and_match() {
        let n: DenyNet = "10.77.0.0/16".parse().unwrap();
        assert!(n.contains(ip("10.77.3.4")));
        assert!(n.contains(ip("::ffff:10.77.3.4")));
        assert!(!n.contains(ip("10.78.0.1")));
        let n: DenyNet = "::ffff:198.51.100.0/120".parse().unwrap();
        assert_eq!(n.to_string(), "198.51.100.0/24");
        assert!(n.contains(ip("198.51.100.141")));
        let n: DenyNet = "2a01:4f8::/32".parse().unwrap();
        assert!(n.contains(ip("2a01:4f8:1:2::3")));
        assert!(!n.contains(ip("2a01:4f9::1")));
        assert!(!n.contains(ip("1.2.3.4")));
        let all: DenyNet = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains(ip("8.8.8.8")));
        assert_eq!("1.2.3.4".parse::<DenyNet>().unwrap().to_string(), "1.2.3.4/32");
        assert_eq!("64:ff9b::1.2.3.4".parse::<DenyNet>().unwrap().to_string(), "1.2.3.4/32");
        assert_eq!("2002:102:304::".parse::<DenyNet>().unwrap().to_string(), "1.2.3.4/32");
        for bad in ["", "1.2.3", "1.2.3.4/33", "::1/129", "1.2.3.4/x", "host.example", "::ffff:1.2.3.4/95", "64:ff9b::/96", "64:ff9b::/120", "2002::/16", "::1.2.3.0/120"] {
            let r = bad.parse::<DenyNet>();
            assert!(r.is_err(), "{bad:?} must not parse: {r:?}");
        }
        assert_eq!(uno_infra_deny().len(), UNO_INFRA_DENY.split(',').filter(|s| !s.trim().is_empty()).count());
    }

    /// B4: IPv6 spellings that once passed the guard. SIIT `::ffff:0:a.b.c.d` is judged by the IPv4
    /// address it carries; IPv6 outside global unicast `2000::/3` is refused, and so are the
    /// special-purpose blocks inside it (`2001::/23`, `2001:db8::/32`, `3fff::/20`).
    #[test]
    fn siit_and_non_global_ipv6_are_refused() {
        let g = Guard::default();
        for a in [
            // SIIT (RFC 6145/7915) around private IPv4
            "::ffff:0:127.0.0.1", "::ffff:0:169.254.169.254", "::ffff:0:10.0.0.1", "::ffff:0:100.64.0.1", "::ffff:0:0.0.0.0",
            "::ffff:0:192.168.1.1", "::ffff:0:203.0.113.5",
            // outside 2000::/3: NAT64 neighbours that are not 64:ff9b::/96, reserved and unassigned blocks
            "64:ff9b:0:1::127.0.0.1", "64:ff9b:0:1::1.1.1.1", "64:ff9b:1::1.1.1.1", "64:ff9b:1:ffff::1", "::1:0:0:1", "::1:1.1.1.1",
            "100::1", "100:0:0:1::1", "4000::", "4000::1", "5f00::1", "8000::1", "e000::1", "fe00::1", "fec0::1", "ff02::1",
            // inside 2000::/3 but not global: documentation 3fff::/20 (RFC 9637), the IETF block 2001::/23
            // (ORCHID 2001:10::/28, ORCHIDv2 2001:20::/28, DRIP 2001:30::/28, AMT, AS112, anycast)
            "3fff::1", "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", "2001:10::1", "2001:1f:ffff::1", "2001:20::1", "2001:2f:ffff::1",
            "2001:30::1", "2001:3f:ffff::1", "2001:1::1", "2001:3::1", "2001:4:112::1", "2001:1ff:ffff::1",
        ] {
            assert!(!ip_is_public(ip(a)), "{a} must not be public");
            assert!(!g.allows(ip(a), 443), "{a} must be refused");
            assert!(g.check(ip(a), 443).is_none(), "{a} must be refused");
        }
        for a in [
            "::ffff:0:1.1.1.1", "64:ff9b::101:101", "2002:101:101::1", "2001:200::1", "2001:4860:4860::8888", "2620:4f:8000::1",
            "2a00:1450:4001::1", "3fff:1000::1", "3ffe::1", "2606:4700::1111",
        ] {
            assert!(ip_is_public(ip(a)), "{a} must be public");
        }
        assert_eq!(canonical_ip(ip("::ffff:0:1.2.3.4")), ip("1.2.3.4"));
        assert_eq!(canonical_ip(ip("::ffff:0:0.0.0.0")), ip("0.0.0.0"));
        // an infra deny entry holds for the SIIT spelling, and a SIIT network is an IPv4 one, as mapped
        let d = Guard { deny: alloc::vec!["203.0.114.7".parse().unwrap()], ..Default::default() };
        for a in ["::ffff:0:203.0.114.7", "::ffff:0:cb00:7207"] {
            assert!(!d.allows(ip(a), 443), "{a} must be refused");
        }
        assert!(g.allows(ip("::ffff:0:203.0.114.7"), 443));
        let n: DenyNet = "::ffff:0:198.51.100.0/120".parse().unwrap();
        assert_eq!(n.to_string(), "198.51.100.0/24");
        assert!(n.contains(ip("198.51.100.9")) && n.contains(ip("::ffff:0:198.51.100.9")) && n.contains(ip("::ffff:198.51.100.9")));
        assert_eq!("::ffff:0:1.2.3.4".parse::<DenyNet>().unwrap().to_string(), "1.2.3.4/32");
        assert!("::ffff:0:0:0/95".parse::<DenyNet>().is_err());
        assert!(DenyNet::host(ip("1.2.3.4")).contains(ip("::ffff:0:1.2.3.4")));
    }

    /// TESTS ONLY `dev_shift`: only the dev pairs move, and only when it is set; the default dials
    /// every port as named (a node's image has no shift).
    #[test]
    fn dev_shift_moves_only_dev_pairs() {
        let stand = Ipv4Addr::new(10, 0, 2, 2);
        let mut g = Guard { dev_allow: alloc::vec![(stand, 443), (stand, 80)], ..Default::default() };
        assert_eq!(g.wire_port(stand, 443), 443, "no shift: as named");
        g.dev_shift = 40000;
        assert_eq!(g.wire_port(stand, 443), 40443);
        assert_eq!(g.wire_port(stand, 80), 40080);
        assert_eq!(g.wire_port(stand, 8443), 8443, "not a dev pair");
        assert_eq!(g.wire_port(Ipv4Addr::new(93, 184, 216, 34), 443), 443, "a public address");
        assert_eq!(g.check(IpAddr::V4(stand), 443), Some(stand), "the check is on the pair as named");
        assert_eq!(Guard::default().dev_shift, 0);
    }
}
