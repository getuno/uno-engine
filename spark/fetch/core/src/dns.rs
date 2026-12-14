// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A small stub resolver: A records over UDP to the configured resolvers, a timeout, a cache by
//! TTL bounded in size. The node has no OS resolver; smoltcp's DNS socket does not give TTLs and
//! does not tell NXDOMAIN from a timeout, so this is our own (~300 lines).
//!
//! Every query goes from its own UDP socket on a random port with a random id (RFC 5452): an
//! answer counts only if it comes from a configured resolver's port 53, to that port, with that
//! id and the same question. A truncated answer is a failure (A records fit 512 bytes; no TCP
//! fallback). CNAME chains are followed inside one answer, up to 8 links.

use alloc::{collections::BTreeMap, string::String, vec, vec::Vec};
use core::net::Ipv4Addr;
use smoltcp::iface::{SocketHandle, SocketSet};
use smoltcp::socket::udp;
use smoltcp::wire::{IpAddress, IpEndpoint};

/// Addresses kept per name.
pub const MAX_ADDRS: usize = 8;
/// Records read from one answer.
const MAX_RECORDS: usize = 64;
const MAX_CNAME: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Addrs(Vec<Ipv4Addr>),
    /// The name does not exist (RCODE 3).
    NxDomain,
    /// The name exists but has no A record.
    NoData,
    Fail(DnsFail),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsFail {
    /// No answer from any resolver in the time allowed.
    Timeout,
    /// SERVFAIL, REFUSED and the other error codes, from every resolver tried.
    Server,
    /// The answer was truncated (TC).
    Truncated,
    /// Not a name we can ask for (a label over 63 bytes, the whole over 253).
    BadName,
    /// No resolver configured, or no UDP port free.
    NoResolver,
}

#[derive(Debug, Clone)]
pub struct DnsConfig {
    pub servers: Vec<Ipv4Addr>,
    /// Whole lookup, all resolvers and retries.
    pub timeout_ms: u64,
    /// Ask the next resolver (or the same again) after this long without an answer.
    pub retry_ms: u64,
    pub cache_max: usize,
    /// A record's TTL is cut to this.
    pub ttl_max_s: u32,
    /// How long NXDOMAIN and "no A record" are remembered.
    pub neg_ttl_s: u32,
    /// Queries in flight at once (each has a UDP socket).
    pub inflight_max: usize,
    /// The resolvers' UDP port: 53 (TESTS ONLY builds with netcfg.py `fetch_dev_shift`: 53 + it).
    pub port: u16,
}

impl DnsConfig {
    pub fn new(servers: Vec<Ipv4Addr>) -> Self {
        DnsConfig { servers, timeout_ms: 5_000, retry_ms: 1_000, cache_max: 512, ttl_max_s: 300, neg_ttl_s: 30, inflight_max: 32, port: 53 }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct DnsStats {
    pub queries: u64,
    pub sent: u64,
    pub answers: u64,
    pub cache_hits: u64,
    /// Packets on a query's port that were not its answer (wrong source, id, question, garbage).
    pub ignored: u64,
    pub nxdomain: u64,
    pub timeouts: u64,
    pub evicted: u64,
}

struct Entry {
    answer: Answer,
    expires_ms: u64,
}

struct Query {
    name: String,
    packet: Vec<u8>,
    id: u16,
    h: SocketHandle,
    port: u16,
    started_ms: u64,
    next_send_ms: u64,
    tries: usize,
    server_fail: bool,
    done: Option<Answer>,
}

pub struct Resolver {
    pub cfg: DnsConfig,
    cache: BTreeMap<String, Entry>,
    queries: Vec<Query>,
    pub stats: DnsStats,
}

/// A name as asked: lowercase, without its one trailing dot.
pub fn norm(name: &str) -> String {
    let n = name.strip_suffix('.').unwrap_or(name);
    n.to_ascii_lowercase()
}

/// The query for `name`'s A records, or `None` if it is not a name we can ask for.
pub fn query_packet(id: u16, name: &str) -> Option<Vec<u8>> {
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let mut p = Vec::with_capacity(18 + name.len());
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // RD; one question
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        p.push(label.len() as u8);
        p.extend_from_slice(label.as_bytes());
    }
    p.push(0);
    p.extend_from_slice(&[0, 1, 0, 1]); // A, IN
    Some(p)
}

/// Reads a (possibly compressed) name at `at`; the name lowercased and where the bytes after it
/// start. Pointer loops and names over 255 bytes are refused.
fn read_name(p: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = *p.get(at)? as usize;
        if len == 0 {
            return Some((out, end.unwrap_or(at + 1)));
        }
        match len & 0xc0 {
            0xc0 => {
                let lo = *p.get(at + 1)? as usize;
                if end.is_none() {
                    end = Some(at + 2);
                }
                jumps += 1;
                if jumps > 32 {
                    return None;
                }
                at = ((len & 0x3f) << 8) | lo;
            }
            0 => {
                let label = p.get(at + 1..at + 1 + len)?;
                if !out.is_empty() {
                    out.push('.');
                }
                for &b in label {
                    out.push(b.to_ascii_lowercase() as char);
                }
                if out.len() > 255 {
                    return None;
                }
                at += 1 + len;
            }
            _ => return None,
        }
    }
}

fn be16(p: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*p.get(at)?, *p.get(at + 1)?]))
}
fn be32(p: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes([*p.get(at)?, *p.get(at + 1)?, *p.get(at + 2)?, *p.get(at + 3)?]))
}

/// What a packet says about our question.
#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    /// Not the answer to this query: ignore it, keep waiting.
    NotOurs,
    /// `Answer` and the TTL (seconds) it may be kept.
    Answer(Answer, u32),
    /// The resolver failed (SERVFAIL, REFUSED…): ask another.
    ServerFail,
}

/// Judges `p` as the answer to query `id` for `name` (normalised).
pub fn parse_answer(p: &[u8], id: u16, name: &str) -> Parsed {
    parse_inner(p, id, name).unwrap_or(Parsed::NotOurs)
}

fn parse_inner(p: &[u8], id: u16, name: &str) -> Option<Parsed> {
    if p.len() < 12 || be16(p, 0)? != id {
        return None;
    }
    let (f1, f2) = (p[2], p[3]);
    if f1 & 0x80 == 0 || (f1 >> 3) & 0x0f != 0 {
        return None; // not a response, or not a standard query
    }
    let (qd, an) = (be16(p, 4)?, be16(p, 6)? as usize);
    if qd != 1 {
        return None;
    }
    let (qname, mut at) = read_name(p, 12)?;
    if qname != name || be16(p, at)? != 1 || be16(p, at + 2)? != 1 {
        return None;
    }
    at += 4;
    if f1 & 0x02 != 0 {
        return Some(Parsed::Answer(Answer::Fail(DnsFail::Truncated), 0));
    }
    match f2 & 0x0f {
        0 => {}
        3 => return Some(Parsed::Answer(Answer::NxDomain, u32::MAX)),
        _ => return Some(Parsed::ServerFail),
    }
    // the records, then the chain from our name through CNAMEs to its A records
    let mut recs: Vec<Rec> = Vec::new();
    for _ in 0..an.min(MAX_RECORDS) {
        let (rec, next) = record(p, at)?;
        at = next;
        if let Some(r) = rec {
            recs.push(r);
        }
    }
    Some(chain(&recs, name))
}

/// An answer record of class IN: owner, type, TTL, data, and the CNAME's target (type 5).
type Rec = (String, u16, u32, Vec<u8>, Option<String>);

/// The answer record at `at`: the record (`None`: not of class IN, skipped) and where the next one
/// starts; `None` if it cannot be read.
fn record(p: &[u8], at: usize) -> Option<(Option<Rec>, usize)> {
    let (owner, a) = read_name(p, at)?;
    let (typ, class, ttl, len) = (be16(p, a)?, be16(p, a + 2)?, be32(p, a + 4)?, be16(p, a + 8)? as usize);
    let data = p.get(a + 10..a + 10 + len)?;
    let next = a + 10 + len;
    if class != 1 {
        return Some((None, next));
    }
    let target = if typ == 5 { Some(read_name(p, a + 10)?.0) } else { None };
    Some((Some((owner, typ, ttl, data.to_vec(), target)), next))
}

/// The chain from our `name` through CNAMEs (at most [`MAX_CNAME`]) to its A records in `recs`.
fn chain(recs: &[Rec], name: &str) -> Parsed {
    let mut cur: &str = name;
    let mut ttl = u32::MAX;
    for _ in 0..=MAX_CNAME {
        let (addrs, a_ttl) = addrs_of(recs, cur);
        if !addrs.is_empty() {
            return Parsed::Answer(Answer::Addrs(addrs), ttl.min(a_ttl));
        }
        match cname_of(recs, cur) {
            Some((target, t)) => {
                ttl = ttl.min(t);
                cur = target;
            }
            None => break,
        }
    }
    Parsed::Answer(Answer::NoData, u32::MAX)
}

/// The A records of `cur` in `recs`: up to [`MAX_ADDRS`] different addresses, and the least TTL
/// among all of them.
fn addrs_of(recs: &[Rec], cur: &str) -> (Vec<Ipv4Addr>, u32) {
    let mut addrs = Vec::new();
    let mut a_ttl = u32::MAX;
    for (owner, typ, t, data, _) in recs {
        if owner == cur && *typ == 1 && data.len() == 4 {
            add_addr(&mut addrs, Ipv4Addr::new(data[0], data[1], data[2], data[3]));
            a_ttl = a_ttl.min(*t);
        }
    }
    (addrs, a_ttl)
}

/// `ip` added to `addrs` unless it is there already or there are [`MAX_ADDRS`].
fn add_addr(addrs: &mut Vec<Ipv4Addr>, ip: Ipv4Addr) {
    if addrs.len() < MAX_ADDRS && !addrs.contains(&ip) {
        addrs.push(ip);
    }
}

/// The first CNAME record of `cur` in `recs`, if it names a target: the target and its TTL.
fn cname_of<'a>(recs: &'a [Rec], cur: &str) -> Option<(&'a str, u32)> {
    match recs.iter().find(|r| r.0 == cur && r.1 == 5) {
        Some((_, _, t, _, Some(target))) => Some((target.as_str(), *t)),
        _ => None,
    }
}

#[cfg(kani)]
#[path = "dns_kani.rs"]
mod kani_proofs;

impl Resolver {
    pub fn new(cfg: DnsConfig) -> Self {
        Resolver { cfg, cache: BTreeMap::new(), queries: Vec::new(), stats: DnsStats::default() }
    }

    /// What is known about `name` now: from the cache or a query that just finished. `None`: not
    /// yet — a query is started (`port` gives a free UDP port, `id` a random query id) unless one
    /// for this name is in flight or too many are.
    pub fn lookup(&mut self, name: &str, now_ms: u64, sockets: &mut SocketSet<'static>, port: &mut dyn FnMut() -> Option<u16>, id: u16) -> Option<Answer> {
        if let Some(e) = self.cache.get(name) {
            if e.expires_ms > now_ms {
                self.stats.cache_hits += 1;
                return Some(e.answer.clone());
            }
            self.cache.remove(name);
        }
        if let Some(q) = self.queries.iter().find(|q| q.name == name) {
            return q.done.clone();
        }
        if self.cfg.servers.is_empty() {
            return Some(Answer::Fail(DnsFail::NoResolver));
        }
        let Some(packet) = query_packet(id, name) else { return Some(Answer::Fail(DnsFail::BadName)) };
        if self.queries.len() >= self.cfg.inflight_max {
            return None;
        }
        let Some(port) = port() else { return Some(Answer::Fail(DnsFail::NoResolver)) };
        let mut s = udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 4 * 1024]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 2], vec![0; 1024]),
        );
        if s.bind(port).is_err() {
            return Some(Answer::Fail(DnsFail::NoResolver));
        }
        let h = sockets.add(s);
        self.stats.queries += 1;
        self.queries.push(Query { name: String::from(name), packet, id, h, port, started_ms: now_ms, next_send_ms: now_ms, tries: 0, server_fail: false, done: None });
        None
    }

    /// Answers in, retries and timeouts. Call after the interface's poll (answers are in the
    /// sockets) and before the jobs look their names up.
    pub fn poll(&mut self, now_ms: u64, sockets: &mut SocketSet<'static>) {
        let servers = self.cfg.servers.clone();
        let port = self.cfg.port;
        for q in self.queries.iter_mut().filter(|q| q.done.is_none()) {
            let s = sockets.get_mut::<udp::Socket>(q.h);
            let mut buf = [0u8; 1500];
            while let Ok((n, meta)) = s.recv_slice(&mut buf) {
                let IpAddress::Ipv4(src) = meta.endpoint.addr;
                if meta.endpoint.port != port || !servers.contains(&src) {
                    self.stats.ignored += 1;
                    continue;
                }
                match parse_answer(&buf[..n], q.id, &q.name) {
                    Parsed::NotOurs => self.stats.ignored += 1,
                    Parsed::ServerFail => {
                        q.server_fail = true;
                        // ask the next resolver at once, if any is left untried
                        if q.tries < servers.len() {
                            q.next_send_ms = now_ms;
                        }
                    }
                    Parsed::Answer(a, ttl) => {
                        self.stats.answers += 1;
                        let ttl = match a {
                            Answer::Addrs(_) => ttl.min(self.cfg.ttl_max_s),
                            Answer::NxDomain | Answer::NoData => self.cfg.neg_ttl_s,
                            Answer::Fail(_) => 0,
                        };
                        if a == Answer::NxDomain {
                            self.stats.nxdomain += 1;
                        }
                        if ttl > 0 {
                            put(&mut self.cache, self.cfg.cache_max, &mut self.stats, &q.name, a.clone(), now_ms + ttl as u64 * 1000, now_ms);
                        }
                        q.done = Some(a);
                        break;
                    }
                }
            }
            if q.done.is_some() {
                continue;
            }
            if now_ms.saturating_sub(q.started_ms) >= self.cfg.timeout_ms || (q.server_fail && q.tries >= servers.len() && now_ms >= q.next_send_ms) {
                if q.server_fail {
                    q.done = Some(Answer::Fail(DnsFail::Server));
                } else {
                    self.stats.timeouts += 1;
                    q.done = Some(Answer::Fail(DnsFail::Timeout));
                }
                continue;
            }
            if servers.is_empty() {
                q.done = Some(Answer::Fail(DnsFail::NoResolver));
                continue;
            }
            if now_ms >= q.next_send_ms {
                let server = servers[q.tries % servers.len()];
                if s.send_slice(&q.packet, IpEndpoint::new(IpAddress::Ipv4(server), port)).is_ok() {
                    self.stats.sent += 1;
                    q.tries += 1;
                    q.next_send_ms = now_ms + self.cfg.retry_ms;
                }
            }
        }
    }

    /// Forgets the queries that finished (their answers were seen by everyone who waited this
    /// round) and gives their UDP ports back through `free`.
    pub fn reap(&mut self, sockets: &mut SocketSet<'static>, free: &mut dyn FnMut(u16)) {
        self.queries.retain(|q| {
            if q.done.is_some() {
                sockets.remove(q.h);
                free(q.port);
                false
            } else {
                true
            }
        });
    }

    /// When the resolver next needs a poll (a retry or a timeout), if any query is in flight.
    pub fn next_ms(&self) -> Option<u64> {
        self.queries.iter().filter(|q| q.done.is_none()).map(|q| q.next_send_ms.min(q.started_ms + self.cfg.timeout_ms)).min()
    }

    pub fn inflight(&self) -> usize {
        self.queries.len()
    }

    pub fn cached(&self) -> usize {
        self.cache.len()
    }
}

/// Puts an answer in the cache; a full cache drops the expired entries, then the one that
/// expires first.
fn put(cache: &mut BTreeMap<String, Entry>, max: usize, stats: &mut DnsStats, name: &str, answer: Answer, expires_ms: u64, now_ms: u64) {
    if max == 0 {
        return;
    }
    if cache.len() >= max && !cache.contains_key(name) {
        cache.retain(|_, e| e.expires_ms > now_ms);
        while cache.len() >= max {
            let first = cache.iter().min_by_key(|(_, e)| e.expires_ms).map(|(k, _)| k.clone());
            match first {
                Some(k) => {
                    cache.remove(&k);
                    stats.evicted += 1;
                }
                None => break,
            }
        }
    }
    cache.insert(String::from(name), Entry { answer, expires_ms });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An answer as a resolver would build it: our question, then `recs` (owner, type, ttl, data).
    fn answer(id: u16, name: &str, rcode: u8, recs: &[(&str, u16, u32, Vec<u8>)]) -> Vec<u8> {
        let mut p = query_packet(id, name).unwrap();
        p[2] = 0x81;
        p[3] = 0x80 | rcode;
        p[7] = recs.len() as u8;
        for (owner, typ, ttl, data) in recs {
            p.extend_from_slice(&query_packet(0, owner).unwrap()[12..12 + owner.len() + 2]);
            p.extend_from_slice(&typ.to_be_bytes());
            p.extend_from_slice(&[0, 1]);
            p.extend_from_slice(&ttl.to_be_bytes());
            p.extend_from_slice(&(data.len() as u16).to_be_bytes());
            p.extend_from_slice(data);
        }
        p
    }

    fn name_bytes(n: &str) -> Vec<u8> {
        let q = query_packet(0, n).unwrap();
        q[12..q.len() - 4].to_vec()
    }

    #[test]
    fn a_records_and_cname_chains() {
        let p = answer(7, "a.test", 0, &[("a.test", 1, 60, vec![1, 2, 3, 4]), ("a.test", 1, 30, vec![1, 2, 3, 5])]);
        assert_eq!(parse_answer(&p, 7, "a.test"), Parsed::Answer(Answer::Addrs(vec![Ipv4Addr::new(1, 2, 3, 4), Ipv4Addr::new(1, 2, 3, 5)]), 30));
        assert_eq!(parse_answer(&p, 8, "a.test"), Parsed::NotOurs, "another id");
        assert_eq!(parse_answer(&p, 7, "b.test"), Parsed::NotOurs, "another question");
        let p = answer(7, "www.a.test", 0, &[("www.a.test", 5, 100, name_bytes("cdn.b.test")), ("cdn.b.test", 1, 200, vec![8, 8, 4, 4])]);
        assert_eq!(parse_answer(&p, 7, "www.a.test"), Parsed::Answer(Answer::Addrs(vec![Ipv4Addr::new(8, 8, 4, 4)]), 100));
        // an A record for another name than the chain's is not taken
        let p = answer(7, "a.test", 0, &[("evil.test", 1, 60, vec![10, 0, 0, 1])]);
        assert_eq!(parse_answer(&p, 7, "a.test"), Parsed::Answer(Answer::NoData, u32::MAX));
        let p = answer(7, "a.test", 3, &[]);
        assert_eq!(parse_answer(&p, 7, "a.test"), Parsed::Answer(Answer::NxDomain, u32::MAX));
        let p = answer(7, "a.test", 2, &[]);
        assert_eq!(parse_answer(&p, 7, "a.test"), Parsed::ServerFail);
        let mut p = answer(7, "a.test", 0, &[]);
        p[2] |= 0x02;
        assert_eq!(parse_answer(&p, 7, "a.test"), Parsed::Answer(Answer::Fail(DnsFail::Truncated), 0));
    }

    #[test]
    fn a_cname_loop_and_a_pointer_loop_end() {
        let p = answer(1, "a.test", 0, &[("a.test", 5, 1, name_bytes("b.test")), ("b.test", 5, 1, name_bytes("a.test"))]);
        assert_eq!(parse_answer(&p, 1, "a.test"), Parsed::Answer(Answer::NoData, u32::MAX));
        // a name that points at itself
        let mut p = answer(1, "a.test", 0, &[]);
        p[7] = 1;
        p.extend_from_slice(&[0xc0, (p.len()) as u8]);
        assert_eq!(parse_answer(&p, 1, "a.test"), Parsed::NotOurs);
    }

    #[test]
    fn names_we_cannot_ask_for() {
        assert!(query_packet(1, "").is_none());
        assert!(query_packet(1, "a..b").is_none());
        assert!(query_packet(1, &"x".repeat(64)).is_none());
        assert!(query_packet(1, &alloc::format!("{}.com", "a.".repeat(130))).is_none());
        assert_eq!(norm("Example.COM."), "example.com");
    }

    #[test]
    fn random_bytes_never_panic() {
        let mut x = 0x1234_5678_9abc_def0u64;
        for n in 0..20_000 {
            let len = (n % 300) as usize;
            let mut p = answer(9, "a.test", 0, &[("a.test", 1, 60, vec![1, 2, 3, 4])]);
            p.truncate(len.min(p.len()));
            for i in 0..len {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                if i >= p.len() {
                    p.push(x as u8);
                } else if x % 7 == 0 {
                    p[i] = (x >> 8) as u8;
                }
            }
            let _ = parse_answer(&p, 9, "a.test");
        }
    }

    #[test]
    fn the_cache_is_bounded() {
        let mut c = BTreeMap::new();
        let mut st = DnsStats::default();
        for i in 0..10u64 {
            put(&mut c, 4, &mut st, &alloc::format!("n{i}"), Answer::NoData, 1000 + i, 0);
        }
        assert_eq!(c.len(), 4);
        assert_eq!(st.evicted, 6);
        assert!(c.contains_key("n9") && !c.contains_key("n0"));
    }
}
