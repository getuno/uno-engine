// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A fake internet for the fetcher, in memory: hosts with their own smoltcp stacks (a DNS
//! resolver on UDP 53, HTTP and HTTPS servers), a router that moves raw IPv4 packets between them
//! and the fetcher by destination address, and a test PKI (CAs and certificates made here).
#![allow(dead_code)]

use der::Encode;
use p256::pkcs8::EncodePrivateKey;
use pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rand_core::OsRng;
use rustls::server::{ClientHello, ResolvesServerCert, UnbufferedServerConnection};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{ServerConfig, SignatureAlgorithm, SignatureScheme};
use smoltcp::iface::{Config as IfConfig, Interface, SocketHandle, SocketSet};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use spark_fetch_core::dev::Queues;
use spark_fetch_core::tls::Session;
use spark_fetch_core::{Config, Done, Fetcher, Roots};
use spark_proto::ReqHead;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use x509_cert::builder::{Builder, CertificateBuilder, Profile};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfoOwned;
use x509_cert::time::{Time, Validity};

/// The test's wall clock (2027-01-15): certificates are made around it.
pub const NOW_S: u64 = 1_800_000_000;
pub const DAY: u64 = 86_400;
pub const NODE: [u8; 4] = [10, 0, 2, 15];
pub const RESOLVER: [u8; 4] = [10, 0, 2, 3];

// --- PKI

pub enum CaKey {
    P256(p256::ecdsa::SigningKey),
    Rsa(rsa::pkcs1v15::SigningKey<sha2::Sha256>),
}

pub struct Ca {
    pub key: CaKey,
    pub cert: x509_cert::Certificate,
    pub der: Vec<u8>,
}

fn validity(from_s: u64, to_s: u64) -> Validity {
    let t = |s: u64| Time::GeneralTime(der::asn1::GeneralizedTime::from_unix_duration(Duration::from_secs(s)).unwrap());
    Validity { not_before: t(from_s), not_after: t(to_s) }
}

impl Ca {
    pub fn p256(cn: &str) -> Ca {
        let key = p256::ecdsa::SigningKey::random(&mut OsRng);
        let spki = SubjectPublicKeyInfoOwned::from_key(*key.verifying_key()).unwrap();
        let b = CertificateBuilder::new(Profile::Root, SerialNumber::from(1u32), validity(NOW_S - 365 * DAY, NOW_S + 3650 * DAY), Name::from_str(&format!("CN={cn}")).unwrap(), spki, &key).unwrap();
        let cert = b.build::<p256::ecdsa::DerSignature>().unwrap();
        let der = cert.to_der().unwrap();
        Ca { key: CaKey::P256(key), cert, der }
    }

    pub fn rsa(cn: &str) -> Ca {
        let pk = rsa::RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let spki = SubjectPublicKeyInfoOwned::from_key(pk.to_public_key()).unwrap();
        let key = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(pk);
        let b = CertificateBuilder::new(Profile::Root, SerialNumber::from(1u32), validity(NOW_S - 365 * DAY, NOW_S + 3650 * DAY), Name::from_str(&format!("CN={cn}")).unwrap(), spki, &key).unwrap();
        let cert = b.build::<rsa::pkcs1v15::Signature>().unwrap();
        let der = cert.to_der().unwrap();
        Ca { key: CaKey::Rsa(key), cert, der }
    }

    /// A leaf for `names` (DNS names, or IPv4 addresses written as such) over `spki`.
    pub fn issue(&self, spki: SubjectPublicKeyInfoOwned, names: &[&str], from_s: u64, to_s: u64) -> Vec<u8> {
        let gn: Vec<GeneralName> = names
            .iter()
            .map(|n| match n.parse::<std::net::Ipv4Addr>() {
                Ok(ip) => GeneralName::IpAddress(der::asn1::OctetString::new(ip.octets().to_vec()).unwrap()),
                Err(_) => GeneralName::DnsName(der::asn1::Ia5String::new(n).unwrap()),
            })
            .collect();
        let san = SubjectAltName(gn);
        let profile = Profile::Leaf { issuer: self.cert.tbs_certificate.subject.clone(), enable_key_agreement: false, enable_key_encipherment: false };
        let serial = SerialNumber::from(rand_core::RngCore::next_u32(&mut OsRng) | 1);
        match &self.key {
            CaKey::P256(k) => {
                let mut b = CertificateBuilder::new(profile, serial, validity(from_s, to_s), Name::default(), spki, k).unwrap();
                b.add_extension(&san).unwrap();
                b.build::<p256::ecdsa::DerSignature>().unwrap().to_der().unwrap()
            }
            CaKey::Rsa(k) => {
                let mut b = CertificateBuilder::new(profile, serial, validity(from_s, to_s), Name::default(), spki, k).unwrap();
                b.add_extension(&san).unwrap();
                b.build::<rsa::pkcs1v15::Signature>().unwrap().to_der().unwrap()
            }
        }
    }

    /// A P-256 server key and its certificate from this CA.
    pub fn server(&self, names: &[&str], from_s: u64, to_s: u64) -> Arc<CertifiedKey> {
        let k = p256::ecdsa::SigningKey::random(&mut OsRng);
        let spki = SubjectPublicKeyInfoOwned::from_key(*k.verifying_key()).unwrap();
        let leaf = self.issue(spki, names, from_s, to_s);
        let pk8 = k.to_pkcs8_der().unwrap().as_bytes().to_vec();
        let key = spark_tls_spike::provider().key_provider.load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pk8))).unwrap();
        Arc::new(CertifiedKey::new(vec![CertificateDer::from(leaf), CertificateDer::from(self.der.clone())], key))
    }

    /// An RSA-2048 server key (TLS 1.3 signs with RSA-PSS) and its certificate from this CA.
    pub fn rsa_server(&self, names: &[&str]) -> Arc<CertifiedKey> {
        let pk = rsa::RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let spki = SubjectPublicKeyInfoOwned::from_key(pk.to_public_key()).unwrap();
        let leaf = self.issue(spki, names, NOW_S - DAY, NOW_S + 30 * DAY);
        Arc::new(CertifiedKey::new(vec![CertificateDer::from(leaf), CertificateDer::from(self.der.clone())], Arc::new(RsaPss(Arc::new(pk)))))
    }
}

/// TEST ONLY: an RSA server key that signs with RSA-PSS-SHA256.
#[derive(Debug, Clone)]
struct RsaPss(Arc<rsa::RsaPrivateKey>);

impl SigningKey for RsaPss {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&SignatureScheme::RSA_PSS_SHA256).then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::RSA
    }
}

impl Signer for RsaPss {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        use rsa::signature::{RandomizedSigner, SignatureEncoding};
        let k = rsa::pss::BlindedSigningKey::<sha2::Sha256>::new((*self.0).clone());
        Ok(k.sign_with_rng(&mut OsRng, message).to_vec())
    }
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::RSA_PSS_SHA256
    }
}

/// Gives every client the same certificate and remembers the names they asked for (SNI).
#[derive(Debug)]
pub struct Sni {
    pub key: Arc<CertifiedKey>,
    pub seen: Arc<Mutex<Vec<Option<String>>>>,
}

impl ResolvesServerCert for Sni {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.seen.lock().unwrap().push(hello.server_name().map(String::from));
        Some(self.key.clone())
    }
}

/// A TLS 1.3 server configuration with `key`; `provider` — whose suites and groups it offers
/// (default: the fetcher's own provider, so every suite is possible).
pub fn server_config(key: Arc<CertifiedKey>, provider: Option<rustls::crypto::CryptoProvider>) -> (Arc<ServerConfig>, Arc<Mutex<Vec<Option<String>>>>) {
    server_config_versions(key, provider, &[&rustls::version::TLS13])
}

/// As [`server_config`], speaking these TLS versions (`&[&TLS12]`: a server that knows no TLS 1.3).
pub fn server_config_versions(
    key: Arc<CertifiedKey>,
    provider: Option<rustls::crypto::CryptoProvider>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> (Arc<ServerConfig>, Arc<Mutex<Vec<Option<String>>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let p = provider.unwrap_or_else(spark_fetch_core::crypto::provider);
    let clock = spark_fetch_core::crypto::Clock::default();
    clock.set(Some(NOW_S * 1000));
    let cfg = ServerConfig::builder_with_details(Arc::new(p), Arc::new(clock))
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Sni { key, seen: seen.clone() }));
    (Arc::new(cfg), seen)
}

// --- servers

/// A request as a test server saw it.
#[derive(Debug, Clone)]
pub struct SrvReq {
    pub head: String,
    pub body: Vec<u8>,
    pub port: u16,
}

impl SrvReq {
    /// The value of a header (first one), lowercase name.
    pub fn header(&self, name: &str) -> Option<String> {
        self.head.lines().skip(1).find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_string())
        })
    }
    pub fn line(&self) -> &str {
        self.head.lines().next().unwrap_or("")
    }
}

pub enum Reply {
    /// These bytes, then close (FIN; with TLS close_notify first).
    Close(Vec<u8>),
    /// These bytes, then TCP FIN without TLS close_notify (a sloppy or truncating server).
    CloseNoNotify(Vec<u8>),
    /// These bytes, the connection stays open.
    Open(Vec<u8>),
    /// Nothing, ever.
    Silent,
    /// A reset.
    Reset,
    /// Each piece this many ms after the request came, then — `true` — close (with TLS
    /// close_notify), `false` — a reset (a server that dies in the middle).
    Paced(Vec<(u64, Vec<u8>)>, bool),
}

pub type Handler = Rc<dyn Fn(&SrvReq) -> Reply>;

struct SrvConn {
    h: SocketHandle,
    tls: Option<Session<UnbufferedServerConnection>>,
    got: Vec<u8>,
    replied: bool,
    pending: Vec<u8>,
    close: bool,
    notify: bool,
    closed: bool,
    /// A proxy's connection after its `CONNECT` was answered: the rest is the site's.
    tunneled: bool,
    /// [`Reply::Paced`]: pieces due at these times, then close or reset
    paced: std::collections::VecDeque<(u64, Vec<u8>)>,
    paced_end: Option<bool>,
}

/// An exit address's proxy (`World::proxy`): `CONNECT` with these credentials opens a tunnel to
/// a TLS server of `site` (the site's own answers come from the handler); anything else is a
/// plain-http request in absolute form, answered by the handler.
pub struct ProxyMode {
    pub basic: Option<String>,
    pub site: Arc<ServerConfig>,
    /// What the proxy saw: `CONNECT` lines with their `Proxy-Authorization`.
    pub connects: Rc<RefCell<Vec<SrvReq>>>,
}

pub struct Server {
    pub port: u16,
    tls: Option<Arc<ServerConfig>>,
    handler: Handler,
    conns: Vec<SrvConn>,
    pub log: Rc<RefCell<Vec<SrvReq>>>,
    /// Answer as soon as any bytes come (not waiting for a whole HTTP request).
    pub eager: bool,
    pub proxy: Option<ProxyMode>,
}

fn request_len(b: &[u8]) -> Option<usize> {
    let end = b.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = String::from_utf8_lossy(&b[..end]).to_ascii_lowercase();
    let cl: usize = head.lines().find_map(|l| l.strip_prefix("content-length:")).map(|v| v.trim().parse().unwrap()).unwrap_or(0);
    (b.len() >= end + cl).then_some(end + cl)
}

// --- DNS

#[derive(Clone)]
pub enum Zone {
    A(Vec<[u8; 4]>, u32),
    /// A CNAME to the name, with the target's A records in the same answer.
    Cname(String, Vec<[u8; 4]>, u32),
    NxDomain,
    ServFail,
    Silent,
    /// These bytes as the answer, with the query's id put in front.
    Raw(Vec<u8>),
}

pub struct Dns {
    pub zone: HashMap<String, Zone>,
    pub queries: Rc<RefCell<Vec<String>>>,
    h: SocketHandle,
}

fn qname(p: &[u8]) -> Option<(String, usize)> {
    let mut at = 12;
    let mut out = String::new();
    loop {
        let l = *p.get(at)? as usize;
        if l == 0 {
            return Some((out, at + 1));
        }
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&String::from_utf8_lossy(p.get(at + 1..at + 1 + l)?));
        at += 1 + l;
    }
}

fn enc_name(n: &str) -> Vec<u8> {
    let mut v = Vec::new();
    for l in n.split('.') {
        v.push(l.len() as u8);
        v.extend_from_slice(l.as_bytes());
    }
    v.push(0);
    v
}

fn dns_answer(q: &[u8], z: &Zone) -> Option<Vec<u8>> {
    let (name, end) = qname(q)?;
    let question = &q[12..end + 4];
    let mut p = Vec::new();
    p.extend_from_slice(&q[0..2]);
    let (rcode, recs): (u8, Vec<(Vec<u8>, u16, u32, Vec<u8>)>) = match z {
        Zone::A(ips, ttl) => (0, ips.iter().map(|ip| (vec![0xc0, 12], 1, *ttl, ip.to_vec())).collect()),
        Zone::Cname(target, ips, ttl) => {
            let mut r = vec![(vec![0xc0, 12], 5u16, *ttl, enc_name(target))];
            r.extend(ips.iter().map(|ip| (enc_name(target), 1u16, *ttl, ip.to_vec())));
            (0, r)
        }
        Zone::NxDomain => (3, vec![]),
        Zone::ServFail => (2, vec![]),
        Zone::Silent => return None,
        Zone::Raw(b) => {
            let mut v = q[0..2].to_vec();
            v.extend_from_slice(b);
            return Some(v);
        }
    };
    let _ = name;
    p.extend_from_slice(&[0x81, 0x80 | rcode, 0, 1, 0, recs.len() as u8, 0, 0, 0, 0]);
    p.extend_from_slice(question);
    for (owner, typ, ttl, data) in recs {
        p.extend_from_slice(&owner);
        p.extend_from_slice(&typ.to_be_bytes());
        p.extend_from_slice(&[0, 1]);
        p.extend_from_slice(&ttl.to_be_bytes());
        p.extend_from_slice(&(data.len() as u16).to_be_bytes());
        p.extend_from_slice(&data);
    }
    Some(p)
}

// --- hosts

pub struct Host {
    pub ip: [u8; 4],
    iface: Interface,
    dev: Queues,
    sockets: SocketSet<'static>,
    pub servers: Vec<Server>,
    pub dns: Option<Dns>,
    /// UDP servers (the time servers' stand-ins): each datagram in is logged (its source port and
    /// bytes) and answered with what the handler gives, from the same port.
    pub udp: Vec<UdpServer>,
}

pub type UdpHandler = Rc<dyn Fn(&[u8]) -> Vec<Vec<u8>>>;

pub struct UdpServer {
    h: SocketHandle,
    handler: UdpHandler,
    pub log: Rc<RefCell<Vec<(u16, Vec<u8>)>>>,
}

impl Host {
    fn new(ip: [u8; 4], t_ms: u64) -> Host {
        let mut dev = Queues::new(4096);
        let mut ic = IfConfig::new(HardwareAddress::Ip);
        ic.random_seed = u32::from_be_bytes(ip) as u64;
        let mut iface = Interface::new(ic, &mut dev, Instant::from_millis(t_ms as i64));
        iface.update_ip_addrs(|a| {
            a.push(IpCidr::new(IpAddress::v4(ip[0], ip[1], ip[2], ip[3]), 24)).unwrap();
        });
        let gw = if ip[3] == 1 { 2 } else { 1 };
        iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(ip[0], ip[1], ip[2], gw)).unwrap();
        Host { ip, iface, dev, sockets: SocketSet::new(vec![]), servers: vec![], dns: None, udp: vec![] }
    }

    fn poll(&mut self, t_ms: u64) {
        let now = Instant::from_millis(t_ms as i64);
        self.iface.poll(now, &mut self.dev, &mut self.sockets);
        if let Some(d) = &mut self.dns {
            let s = self.sockets.get_mut::<udp::Socket>(d.h);
            let mut buf = [0u8; 1500];
            while let Ok((n, meta)) = s.recv_slice(&mut buf) {
                let q = buf[..n].to_vec();
                let Some((name, _)) = qname(&q) else { continue };
                d.queries.borrow_mut().push(name.clone());
                let z = d.zone.get(&name.to_ascii_lowercase()).cloned().unwrap_or(Zone::NxDomain);
                if let Some(a) = dns_answer(&q, &z) {
                    let _ = s.send_slice(&a, meta.endpoint);
                }
            }
        }
        for u in &self.udp {
            let s = self.sockets.get_mut::<udp::Socket>(u.h);
            let mut buf = [0u8; 2048];
            while let Ok((n, meta)) = s.recv_slice(&mut buf) {
                u.log.borrow_mut().push((meta.endpoint.port, buf[..n].to_vec()));
                for a in (u.handler)(&buf[..n]) {
                    let _ = s.send_slice(&a, meta.endpoint);
                }
            }
        }
        for sv in &mut self.servers {
            // keep 32 sockets listening (a backlog)
            let listening = sv.conns.iter().filter(|c| matches!(self.sockets.get::<tcp::Socket>(c.h).state(), tcp::State::Listen | tcp::State::SynReceived)).count();
            for _ in listening..32 {
                let mut s = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; 64 << 10]), tcp::SocketBuffer::new(vec![0; 64 << 10]));
                s.listen(sv.port).unwrap();
                let h = self.sockets.add(s);
                sv.conns.push(SrvConn { h, tls: None, got: vec![], replied: false, pending: vec![], close: false, notify: true, closed: false, tunneled: false, paced: Default::default(), paced_end: None });
            }
            for c in &mut sv.conns {
                let s = self.sockets.get_mut::<tcp::Socket>(c.h);
                if !s.is_active() || matches!(s.state(), tcp::State::Listen | tcp::State::SynReceived) {
                    continue;
                }
                if c.tls.is_none() && sv.tls.is_some() && !c.closed {
                    c.tls = Some(Session::new(UnbufferedServerConnection::new(sv.tls.clone().unwrap()).unwrap()));
                }
                let mut bad = false;
                match c.tls.as_mut() {
                    Some(t) => {
                        while s.can_recv() {
                            let room = t.room();
                            if room.is_empty() {
                                break;
                            }
                            let n = s.recv_slice(room).unwrap();
                            if n == 0 {
                                break;
                            }
                            t.filled(n);
                            if t.pump().is_err() {
                                bad = true;
                                break;
                            }
                        }
                        c.got.extend_from_slice(&std::mem::take(&mut t.plain_in));
                    }
                    None => {
                        let mut b = [0u8; 4096];
                        while s.can_recv() {
                            let n = s.recv_slice(&mut b).unwrap();
                            if n == 0 {
                                break;
                            }
                            c.got.extend_from_slice(&b[..n]);
                        }
                    }
                }
                if bad {
                    s.abort();
                    c.closed = true;
                    continue;
                }
                if let (Some(px), false, false) = (&sv.proxy, c.tunneled, c.replied) {
                    if let Some(n) = request_len(&c.got).filter(|_| c.got.starts_with(b"CONNECT ")) {
                        let req = SrvReq { head: String::from_utf8_lossy(&c.got[..n]).into_owned(), body: vec![], port: sv.port };
                        px.connects.borrow_mut().push(req.clone());
                        c.got.drain(..n);
                        if px.basic.is_some() && req.header("proxy-authorization") != px.basic {
                            c.replied = true;
                            c.pending = b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n".to_vec();
                            c.close = true;
                        } else {
                            let _ = s.send_slice(b"HTTP/1.1 200 Connection established\r\n\r\n");
                            c.tunneled = true;
                            c.tls = Some(Session::new(UnbufferedServerConnection::new(px.site.clone()).unwrap()));
                            continue;
                        }
                    }
                }
                if !c.replied {
                    let whole = if sv.eager && !c.got.is_empty() { Some(c.got.len()) } else { request_len(&c.got) };
                    if let Some(n) = whole {
                        let end = c.got.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4).unwrap_or(n).min(n);
                        let req = SrvReq { head: String::from_utf8_lossy(&c.got[..end]).into_owned(), body: c.got[end..n].to_vec(), port: sv.port };
                        sv.log.borrow_mut().push(req.clone());
                        c.replied = true;
                        match (sv.handler)(&req) {
                            Reply::Close(b) => {
                                c.pending = b;
                                c.close = true;
                            }
                            Reply::CloseNoNotify(b) => {
                                c.pending = b;
                                c.close = true;
                                c.notify = false;
                            }
                            Reply::Open(b) => c.pending = b,
                            Reply::Silent => {}
                            Reply::Reset => {
                                s.abort();
                                c.closed = true;
                                continue;
                            }
                            Reply::Paced(parts, close) => {
                                c.paced = parts.into_iter().map(|(at, b)| (t_ms + at, b)).collect();
                                c.paced_end = Some(close);
                            }
                        }
                    }
                }
                while c.paced.front().is_some_and(|(at, _)| *at <= t_ms) {
                    let (_, b) = c.paced.pop_front().unwrap();
                    c.pending.extend_from_slice(&b);
                }
                if c.paced.is_empty() && c.pending.is_empty() {
                    match c.paced_end.take() {
                        Some(true) => c.close = true,
                        Some(false) => {
                            s.abort();
                            c.closed = true;
                            continue;
                        }
                        None => {}
                    }
                }
                match c.tls.as_mut() {
                    Some(t) => {
                        if t.plain_out.len() < 64 << 10 && !c.pending.is_empty() {
                            let n = c.pending.len().min(64 << 10);
                            t.plain_out.extend(c.pending.drain(..n));
                        }
                        if c.close && c.notify && c.pending.is_empty() {
                            t.close_after = true;
                        }
                        if t.pump().is_err() {
                            s.abort();
                            c.closed = true;
                            continue;
                        }
                        while !t.out.is_empty() && s.can_send() {
                            let n = s.send_slice(&t.out).unwrap();
                            if n == 0 {
                                break;
                            }
                            t.out.drain(..n);
                        }
                        if c.close && c.pending.is_empty() && t.plain_out.is_empty() && t.out.is_empty() && (t.close_sent || !c.notify) && !c.closed {
                            s.close();
                            c.closed = true;
                        }
                    }
                    None => {
                        while !c.pending.is_empty() && s.can_send() {
                            let n = s.send_slice(&c.pending).unwrap();
                            if n == 0 {
                                break;
                            }
                            c.pending.drain(..n);
                        }
                        if c.close && c.pending.is_empty() && !c.closed {
                            s.close();
                            c.closed = true;
                        }
                    }
                }
            }
            // sockets that are done go
            let sockets = &mut self.sockets;
            sv.conns.retain(|c| {
                let st = sockets.get::<tcp::Socket>(c.h).state();
                let gone = matches!(st, tcp::State::Closed | tcp::State::TimeWait);
                if gone {
                    sockets.remove(c.h);
                }
                !gone
            });
        }
        self.iface.poll(now, &mut self.dev, &mut self.sockets);
    }
}

// --- the world

pub struct World {
    pub t_ms: u64,
    /// The wall clock given to the fetcher (`None`: unknown).
    pub unix_ms: Option<u64>,
    pub f: Fetcher,
    pub hosts: Vec<Host>,
    pub done: Vec<Done>,
    /// Packets the fetcher sent to an address no host has.
    pub dropped: usize,
}

pub fn cfg(roots: Vec<Vec<u8>>) -> Config {
    let mut c = Config::new(NODE, 24, [10, 0, 2, 2], vec![RESOLVER], 0x5eed);
    c.roots = Roots { mozilla: false, der: roots };
    c
}

impl World {
    pub fn new(c: Config) -> World {
        let f = Fetcher::new(c, 1).unwrap();
        let mut w = World { t_ms: 1, unix_ms: Some(NOW_S * 1000), f, hosts: vec![], done: vec![], dropped: 0 };
        w.resolver(RESOLVER);
        w
    }

    pub fn host(&mut self, ip: [u8; 4]) -> &mut Host {
        if let Some(i) = self.hosts.iter().position(|h| h.ip == ip) {
            return &mut self.hosts[i];
        }
        self.hosts.push(Host::new(ip, self.t_ms));
        self.hosts.last_mut().unwrap()
    }

    /// A DNS resolver host at `ip` with an empty zone.
    pub fn resolver(&mut self, ip: [u8; 4]) {
        self.resolver_on(ip, 53)
    }

    /// The same on another UDP port (TESTS ONLY `Guard::dev_shift`: a stand's resolver).
    pub fn resolver_on(&mut self, ip: [u8; 4], port: u16) {
        let h = self.host(ip);
        let mut s = udp::Socket::new(udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0; 64 << 10]), udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0; 64 << 10]));
        s.bind(port).unwrap();
        let sh = h.sockets.add(s);
        h.dns = Some(Dns { zone: HashMap::new(), queries: Rc::new(RefCell::new(vec![])), h: sh });
    }

    pub fn zone(&mut self, resolver: [u8; 4], name: &str, z: Zone) {
        self.host(resolver).dns.as_mut().unwrap().zone.insert(name.to_string(), z);
    }

    /// `name` → `ip` in the default resolver.
    pub fn name(&mut self, name: &str, ip: [u8; 4]) {
        self.zone(RESOLVER, name, Zone::A(vec![ip], 300));
    }

    pub fn dns_queries(&self, resolver: [u8; 4]) -> Vec<String> {
        self.hosts.iter().find(|h| h.ip == resolver).unwrap().dns.as_ref().unwrap().queries.borrow().clone()
    }

    /// An HTTP server (`tls`: HTTPS) on `ip:port`; its log of requests.
    pub fn serve(&mut self, ip: [u8; 4], port: u16, tls: Option<Arc<ServerConfig>>, handler: Handler) -> Rc<RefCell<Vec<SrvReq>>> {
        let log = Rc::new(RefCell::new(vec![]));
        self.host(ip).servers.push(Server { port, tls, handler, conns: vec![], log: log.clone(), eager: false, proxy: None });
        log
    }

    /// An exit address's proxy on `ip:port` (credentials `basic`, `Basic …`; `None` — any): https
    /// sites through it are TLS servers of `site` answered by `handler`, plain http too. The logs:
    /// the requests the sites got, and the `CONNECT`s.
    pub fn proxy(&mut self, ip: [u8; 4], port: u16, basic: Option<&str>, site: Arc<ServerConfig>, handler: Handler) -> (Rc<RefCell<Vec<SrvReq>>>, Rc<RefCell<Vec<SrvReq>>>) {
        let log = Rc::new(RefCell::new(vec![]));
        let connects = Rc::new(RefCell::new(vec![]));
        let proxy = Some(ProxyMode { basic: basic.map(String::from), site, connects: connects.clone() });
        self.host(ip).servers.push(Server { port, tls: None, handler, conns: vec![], log: log.clone(), eager: false, proxy });
        (log, connects)
    }

    /// A server that answers whatever comes first with `handler` (TLS or not, whole or not).
    pub fn serve_eager(&mut self, ip: [u8; 4], port: u16, handler: Handler) -> Rc<RefCell<Vec<SrvReq>>> {
        let log = Rc::new(RefCell::new(vec![]));
        self.host(ip).servers.push(Server { port, tls: None, handler, conns: vec![], log: log.clone(), eager: true, proxy: None });
        log
    }

    /// A UDP server on `ip:port` answering each datagram with `handler`'s datagrams; its log.
    pub fn udp_serve(&mut self, ip: [u8; 4], port: u16, handler: UdpHandler) -> Rc<RefCell<Vec<(u16, Vec<u8>)>>> {
        let h = self.host(ip);
        let mut s = udp::Socket::new(udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0; 64 << 10]), udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0; 64 << 10]));
        s.bind(port).unwrap();
        let sh = h.sockets.add(s);
        let log = Rc::new(RefCell::new(vec![]));
        h.udp.push(UdpServer { h: sh, handler, log: log.clone() });
        log
    }

    /// One datagram from `ip:port` (a host of the world) to the node's `to_port`.
    pub fn udp_send(&mut self, ip: [u8; 4], port: u16, to_port: u16, payload: &[u8]) {
        let t = self.t_ms;
        let h = self.host(ip);
        let mut s = udp::Socket::new(udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 4096]), udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 4096]));
        s.bind(port).unwrap();
        s.send_slice(payload, (IpAddress::v4(NODE[0], NODE[1], NODE[2], NODE[3]), to_port)).unwrap();
        h.sockets.add(s);
        h.poll(t);
    }

    /// One millisecond: packets across, every host, the fetcher.
    pub fn step(&mut self) {
        self.t_ms += 1;
        while let Some(p) = self.f.dev.tx.pop_front() {
            let dst = [p[16], p[17], p[18], p[19]];
            match self.hosts.iter_mut().find(|h| h.ip == dst) {
                Some(h) => h.dev.rx.push_back(p),
                None => self.dropped += 1,
            }
        }
        for h in &mut self.hosts {
            h.poll(self.t_ms);
            while let Some(p) = h.dev.tx.pop_front() {
                if p[16..20] == NODE {
                    self.f.dev.rx.push_back(p);
                }
            }
        }
        self.f.poll(self.t_ms, self.unix_ms.map(|u| u + self.t_ms));
        while let Some(d) = self.f.take_done() {
            self.done.push(d);
        }
    }

    pub fn start(&mut self, id: u64, method: &str, url: &str, headers: &[(&str, &str)], body: &[u8], timeout_ms: u64) -> Result<(), spark_proto::ErrCode> {
        let h = ReqHead { method: method.into(), url: url.into(), headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect() };
        self.f.start(id, &h, body, timeout_ms)
    }

    pub fn start_with(&mut self, id: u64, method: &str, url: &str, headers: &[(&str, &str)], body: &[u8], timeout_ms: u64, opts: &spark_fetch_core::Opts) -> Result<(), spark_proto::ErrCode> {
        let h = ReqHead { method: method.into(), url: url.into(), headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect() };
        self.f.start_with(id, &h, body, timeout_ms, opts)
    }

    /// Runs until request `id` ends (at most `ms`), and gives its end.
    pub fn wait(&mut self, id: u64, ms: u64) -> Done {
        for _ in 0..ms {
            if let Some(i) = self.done.iter().position(|d| d.id == id) {
                return self.done.remove(i);
            }
            self.step();
        }
        if let Some(i) = self.done.iter().position(|d| d.id == id) {
            return self.done.remove(i);
        }
        panic!("request {id} not done after {ms} ms; {:?}", self.f.stats);
    }

    /// A GET with a 10 s deadline, run to its end.
    pub fn get(&mut self, url: &str) -> Done {
        self.fetch("GET", url, &[], b"")
    }

    pub fn fetch(&mut self, method: &str, url: &str, headers: &[(&str, &str)], body: &[u8]) -> Done {
        let id = 1000 + self.t_ms;
        self.start(id, method, url, headers, body, 10_000).unwrap();
        self.wait(id, 12_000)
    }
}

/// A handler that always gives the same bytes and closes.
pub fn fixed(b: &[u8]) -> Handler {
    let b = b.to_vec();
    Rc::new(move |_| Reply::Close(b.clone()))
}

pub fn ok_body(body: &[u8]) -> Vec<u8> {
    let mut v = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\n\r\n", body.len()).into_bytes();
    v.extend_from_slice(body);
    v
}

pub fn body_text(d: &Done) -> String {
    String::from_utf8_lossy(&d.result.as_ref().unwrap().1).into_owned()
}

pub fn status(d: &Done) -> u16 {
    d.result.as_ref().map(|r| r.0.status).unwrap_or(0)
}
