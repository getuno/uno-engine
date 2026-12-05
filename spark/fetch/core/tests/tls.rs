// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The fetcher over HTTPS in the fake internet: certificate chains made here (P-256 and RSA CAs),
//! SNI, every suite and group of the client's provider, the clock the PD gives, and the ways a
//! certificate is refused.

mod common;
use common::*;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{CertificateError, CipherSuite, CipherSuiteCommon, SignatureScheme, SupportedCipherSuite, Tls12CipherSuite};
use std::sync::{Arc, Mutex};
use spark_fetch_core::http::BadResp;
use spark_fetch_core::{Fetcher, Roots, Why};
use spark_proto::ErrCode;
use std::rc::Rc;

const SECURE: [u8; 4] = [104, 16, 0, 1];

fn world(ca: &Ca) -> World {
    let mut w = World::new(cfg(vec![ca.der.clone()]));
    w.name("api.secure.test", SECURE);
    w.name("wrong.test", SECURE);
    w
}

fn echo() -> common::Handler {
    Rc::new(|r: &SrvReq| Reply::Close(ok_body(format!("{} body={}", r.line(), r.body.len()).as_bytes())))
}

#[test]
fn https_with_a_valid_chain_and_sni() {
    let ca = Ca::p256("Test Root P256");
    let mut w = world(&ca);
    let (srv, sni) = server_config(ca.server(&["api.secure.test"], NOW_S - DAY, NOW_S + 30 * DAY), None);
    let log = w.serve(SECURE, 443, Some(srv), echo());
    let d = w.get("https://api.secure.test/v1/x?y=2");
    assert_eq!(d.why, Why::Ok);
    assert_eq!(body_text(&d), "GET /v1/x?y=2 HTTP/1.1 body=0");
    assert_eq!(sni.lock().unwrap().as_slice(), &[Some("api.secure.test".to_string())]);
    assert_eq!(log.borrow()[0].header("host").as_deref(), Some("api.secure.test"));
    assert_eq!(w.f.stats.handshakes, 1);
}

#[test]
fn an_rsa_chain_and_an_rsa_server_key() {
    // most of the web: an RSA root, and servers whose TLS 1.3 signature is RSA-PSS
    let ca = Ca::rsa("Test Root RSA");
    let mut w = world(&ca);
    let (srv, _) = server_config(ca.rsa_server(&["api.secure.test"]), None);
    w.serve(SECURE, 443, Some(srv), echo());
    let d = w.get("https://api.secure.test/");
    assert_eq!(d.why, Why::Ok, "{:?}", d.result);
    // an ECDSA leaf under the RSA root (PKCS#1 v1.5 signature in the chain)
    let (srv, _) = server_config(ca.server(&["ec.secure.test"], NOW_S - DAY, NOW_S + 30 * DAY), None);
    w.name("ec.secure.test", [104, 16, 0, 2]);
    w.serve([104, 16, 0, 2], 443, Some(srv), echo());
    assert_eq!(w.get("https://ec.secure.test/").why, Why::Ok);
}

#[test]
fn every_suite_and_group_of_the_client() {
    let ca = Ca::p256("Test Root P256");
    let full = spark_fetch_core::crypto::provider();
    let mut ip = 10u8;
    for suite in full.cipher_suites.iter() {
        for group in full.kx_groups.iter() {
            let mut p = spark_fetch_core::crypto::provider();
            p.cipher_suites = vec![*suite];
            p.kx_groups = vec![*group];
            let mut w = world(&ca);
            ip += 1;
            let addr = [104, 16, 1, ip];
            w.name("api.secure.test", addr);
            // a TLS 1.2 suite: a server that speaks only 1.2, with the kind of key the suite signs with
            let (version, key) = match suite {
                SupportedCipherSuite::Tls13(_) => (&rustls::version::TLS13, ca.server(&["api.secure.test"], NOW_S - DAY, NOW_S + 30 * DAY)),
                SupportedCipherSuite::Tls12(s) if s.sign.contains(&SignatureScheme::RSA_PSS_SHA256) => (&rustls::version::TLS12, ca.rsa_server(&["api.secure.test"])),
                SupportedCipherSuite::Tls12(_) => (&rustls::version::TLS12, ca.server(&["api.secure.test"], NOW_S - DAY, NOW_S + 30 * DAY)),
            };
            let (srv, _) = server_config_versions(key, Some(p), &[version]);
            w.serve(addr, 443, Some(srv), echo());
            let d = w.get("https://api.secure.test/");
            assert_eq!(d.why, Why::Ok, "{:?} with {:?}", suite.suite(), group.name());
            assert_eq!(body_text(&d), "GET / HTTP/1.1 body=0");
        }
    }
}

#[test]
fn a_wrong_name_an_unknown_ca_or_a_wrong_time_is_refused() {
    let ca = Ca::p256("Test Root P256");
    let other = Ca::p256("Someone Else");
    let mut w = world(&ca);
    let (srv, _) = server_config(ca.server(&["api.secure.test"], NOW_S - DAY, NOW_S + 30 * DAY), None);
    let log = w.serve(SECURE, 443, Some(srv), echo());
    // the name in the URL is not the certificate's
    let d = w.get("https://wrong.test/");
    assert_eq!(d.result.as_ref().unwrap_err(), &ErrCode::Unavailable);
    assert!(matches!(d.why, Why::Cert(CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. })), "{:?}", d.why);
    // a chain from a CA we do not trust
    let mut w2 = world(&ca);
    let (srv, _) = server_config(other.server(&["api.secure.test"], NOW_S - DAY, NOW_S + 30 * DAY), None);
    w2.serve(SECURE, 443, Some(srv), echo());
    let d = w2.get("https://api.secure.test/");
    assert_eq!(d.why, Why::Cert(CertificateError::UnknownIssuer));
    // expired by the clock the PD gives
    w.unix_ms = Some((NOW_S + 60 * DAY) * 1000);
    let d = w.get("https://api.secure.test/");
    assert!(matches!(d.why, Why::Cert(CertificateError::Expired | CertificateError::ExpiredContext { .. })), "{:?}", d.why);
    // not valid yet
    w.unix_ms = Some((NOW_S - 2 * DAY) * 1000);
    let d = w.get("https://api.secure.test/");
    assert!(matches!(d.why, Why::Cert(CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. })), "{:?}", d.why);
    // no clock at all: nothing is trusted
    w.unix_ms = None;
    let d = w.get("https://api.secure.test/");
    assert_eq!((d.result.unwrap_err(), d.why), (ErrCode::Unavailable, Why::NoClock));
    assert!(log.borrow().is_empty(), "no request went to a server we did not trust");
    assert!(w.f.stats.cert_fail >= 4);
}

#[test]
fn an_address_in_the_url_is_checked_against_the_certificate() {
    let ca = Ca::p256("Test Root P256");
    let mut w = world(&ca);
    let (srv, sni) = server_config(ca.server(&["104.16.0.1"], NOW_S - DAY, NOW_S + 30 * DAY), None);
    w.serve(SECURE, 443, Some(srv), echo());
    assert_eq!(w.get("https://104.16.0.1/").why, Why::Ok);
    assert_eq!(sni.lock().unwrap().as_slice(), &[None], "no SNI for an address");
}

#[test]
fn large_bodies_both_ways() {
    let ca = Ca::p256("Test Root P256");
    let mut w = world(&ca);
    let big: Vec<u8> = (0..2_000_000u32).map(|i| (i * 7 % 256) as u8).collect();
    let b2 = big.clone();
    let (srv, _) = server_config(ca.server(&["api.secure.test"], NOW_S - DAY, NOW_S + 30 * DAY), None);
    w.serve(SECURE, 443, Some(srv), Rc::new(move |r: &SrvReq| Reply::Close(if r.line().starts_with("GET") { ok_body(&b2) } else { ok_body(&r.body) })));
    let d = w.get("https://api.secure.test/big");
    assert_eq!(d.result.unwrap().1, big);
    let up: Vec<u8> = (0..700_000u32).map(|i| (i % 253) as u8).collect();
    let d = w.fetch("PUT", "https://api.secure.test/up", &[], &up);
    assert_eq!(d.result.unwrap().1, up);
}

#[test]
fn a_body_to_the_close_needs_close_notify() {
    let ca = Ca::p256("Test Root P256");
    let mut w = world(&ca);
    let (srv, _) = server_config(ca.server(&["api.secure.test"], NOW_S - DAY, NOW_S + 30 * DAY), None);
    w.serve(SECURE, 443, Some(srv), Rc::new(|r: &SrvReq| {
        let b = b"HTTP/1.1 200 OK\r\n\r\nuntil the end".to_vec();
        if r.line().contains("/cut") { Reply::CloseNoNotify(b) } else { Reply::Close(b) }
    }));
    assert_eq!(body_text(&w.get("https://api.secure.test/ok")), "until the end");
    // TCP closed without TLS's close_notify: the body may have been cut by someone on the path
    let d = w.get("https://api.secure.test/cut");
    assert_eq!((d.result.unwrap_err(), d.why), (ErrCode::Unavailable, Why::Http(BadResp::Truncated)));
}

#[test]
fn not_tls_on_the_https_port() {
    let ca = Ca::p256("Test Root P256");
    let mut w = world(&ca);
    w.serve_eager(SECURE, 443, fixed(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"));
    let d = w.get("https://api.secure.test/");
    assert!(matches!(d.why, Why::Tls(_)), "{:?}", d.why);
    assert_eq!(d.result.unwrap_err(), ErrCode::Unavailable);
}

#[test]
fn an_https_redirect_to_another_host() {
    let ca = Ca::p256("Test Root P256");
    let mut w = world(&ca);
    let (srv, _) = server_config(ca.server(&["api.secure.test"], NOW_S - DAY, NOW_S + 30 * DAY), None);
    w.serve(SECURE, 443, Some(srv), fixed(b"HTTP/1.1 308 Permanent\r\nLocation: http://plain.test/landed\r\nContent-Length: 0\r\n\r\n"));
    w.name("plain.test", [93, 184, 216, 34]);
    w.serve([93, 184, 216, 34], 80, None, echo());
    assert_eq!(body_text(&w.get("https://api.secure.test/")), "GET /landed HTTP/1.1 body=0");
}

#[test]
fn mozillas_roots_load() {
    let mut c = cfg(vec![]);
    c.roots = Roots { mozilla: true, der: vec![] };
    assert!(Fetcher::new(c.clone(), 0).is_ok());
    assert!(webpki_roots::TLS_SERVER_ROOTS.len() > 100);
    c.roots.der = vec![b"not a certificate".to_vec()];
    assert!(Fetcher::new(c, 0).is_err());
}

// --- TLS 1.2: ECDHE + AEAD suites only

/// The ClientHello's suites, as a server saw them.
#[derive(Debug)]
struct Hello {
    key: Arc<CertifiedKey>,
    suites: Arc<Mutex<Vec<CipherSuite>>>,
}

impl ResolvesServerCert for Hello {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        *self.suites.lock().unwrap() = hello.cipher_suites().to_vec();
        Some(self.key.clone())
    }
}

fn tls12_server(ca: &Ca, rsa: bool, provider: rustls::crypto::CryptoProvider) -> Arc<rustls::ServerConfig> {
    let key = if rsa { ca.rsa_server(&["api.secure.test"]) } else { ca.server(&["api.secure.test"], NOW_S - DAY, NOW_S + 30 * DAY) };
    server_config_versions(key, Some(provider), &[&rustls::version::TLS12]).0
}

#[test]
fn a_tls12_only_server_with_an_ecdsa_or_an_rsa_key() {
    // the server's own choice among everything it has (rustls' default order), TLS 1.2 only
    for rsa in [false, true] {
        let ca = if rsa { Ca::rsa("Test Root RSA") } else { Ca::p256("Test Root P256") };
        let mut w = world(&ca);
        w.serve(SECURE, 443, Some(tls12_server(&ca, rsa, spark_fetch_core::crypto::provider())), echo());
        let d = w.fetch("POST", "https://api.secure.test/v1", &[("content-type", "text/plain")], &[7u8; 40_000]);
        assert_eq!(d.why, Why::Ok, "rsa {rsa}: {:?}", d.result);
        assert_eq!(body_text(&d), "POST /v1 HTTP/1.1 body=40000");
        // and the certificate is checked as with 1.3: another name is refused
        let d = w.get("https://wrong.test/");
        assert!(matches!(d.why, Why::Cert(CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. })), "{:?}", d.why);
    }
}

#[test]
fn the_client_offers_tls13_and_tls12_ecdhe_aead_suites_only() {
    let ca = Ca::p256("Test Root P256");
    let mut w = world(&ca);
    let suites = Arc::new(Mutex::new(Vec::new()));
    let hello = Hello { key: ca.server(&["api.secure.test"], NOW_S - DAY, NOW_S + 30 * DAY), suites: suites.clone() };
    let p = spark_fetch_core::crypto::provider();
    let clock = spark_fetch_core::crypto::Clock::default();
    clock.set(Some(NOW_S * 1000));
    let cfg = rustls::ServerConfig::builder_with_details(Arc::new(p), Arc::new(clock))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(hello));
    w.serve(SECURE, 443, Some(Arc::new(cfg)), echo());
    assert_eq!(w.get("https://api.secure.test/").why, Why::Ok);
    let offered: Vec<String> = suites.lock().unwrap().iter().map(|s| format!("{s:?}")).collect();
    let want = [
        "TLS13_AES_128_GCM_SHA256",
        "TLS13_CHACHA20_POLY1305_SHA256",
        "TLS13_AES_256_GCM_SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    ];
    // rustls may add the renegotiation signalling value (TLS_EMPTY_RENEGOTIATION_INFO_SCSV): not a suite
    let real: Vec<&String> = offered.iter().filter(|s| !s.contains("SCSV")).collect();
    assert_eq!(real, want.iter().collect::<Vec<_>>(), "{offered:?}");
    assert!(offered.iter().all(|s| !s.contains("CBC") && !s.starts_with("TLS_RSA_") && !s.contains("_DH_") && !s.contains("_DHE_")), "{offered:?}");
}

/// A server whose only TLS 1.2 suite is `id` (one of ours under another name: the handshake never
/// gets as far as using it).
fn only_suite(id: CipherSuite) -> rustls::crypto::CryptoProvider {
    let mut p = spark_fetch_core::crypto::provider();
    let SupportedCipherSuite::Tls12(ours) = p.cipher_suites.iter().copied().find(|s| matches!(s, SupportedCipherSuite::Tls12(_))).unwrap() else { unreachable!() };
    let fake: &'static Tls12CipherSuite = Box::leak(Box::new(Tls12CipherSuite {
        common: CipherSuiteCommon { suite: id, hash_provider: ours.common.hash_provider, confidentiality_limit: ours.common.confidentiality_limit },
        prf_provider: ours.prf_provider,
        kx: ours.kx,
        sign: ours.sign,
        aead_alg: ours.aead_alg,
    }));
    p.cipher_suites = vec![SupportedCipherSuite::Tls12(fake)];
    p
}

#[test]
fn a_cbc_only_or_rsa_key_exchange_only_server_is_refused() {
    let ca = Ca::p256("Test Root P256");
    for id in [
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
        CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
    ] {
        let mut w = world(&ca);
        let log = w.serve(SECURE, 443, Some(tls12_server(&ca, false, only_suite(id))), echo());
        let d = w.get("https://api.secure.test/");
        assert_eq!(d.result.as_ref().unwrap_err(), &ErrCode::Unavailable, "{id:?}");
        // the test server drops the connection when it finds no suite in common (rustls: no alert
        // from an unbuffered server that gives up): the handshake never completes either way
        assert!(matches!(d.why, Why::Tls(_) | Why::Http(BadResp::Truncated)), "{id:?}: {:?}", d.why);
        assert!(log.borrow().is_empty(), "{id:?}: no request over a suite we do not offer");
        assert_eq!(w.f.stats.handshakes, 0, "{id:?}");
    }
}
