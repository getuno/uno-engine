// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The node's own TLS identity, end to end on the host: the node makes a key and a request, a test CA
//! (playing Let's Encrypt) signs it, the node takes the chain, and a client that trusts only that CA
//! completes a TLS 1.3 handshake with it. A chain for another key is refused.

mod common;
use common::{answers, cfg, get, World};
use der::{Decode, Encode};
use p256::ecdsa::{signature::Verifier, DerSignature, Signature, SigningKey, VerifyingKey};
use rand_core::OsRng;
use rustls::client::UnbufferedClientConnection;
use rustls::server::UnbufferedServerConnection;
use rustls::{ClientConfig, RootCertStore};
use spark_edge_core::cert::{CertFail, NodeKey};
use spark_edge_core::tls::Session;
use spark_edge_core::cells::Link;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use x509_cert::builder::{Builder, CertificateBuilder, Profile};
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::name::Name;
use x509_cert::request::{CertReq, ExtensionReq};
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfoOwned;
use x509_cert::time::Validity;
use x509_cert::Certificate;

const NOW: u64 = 1_800_000_000;

#[derive(Debug)]
struct Now;
impl rustls::time_provider::TimeProvider for Now {
    fn current_time(&self) -> Option<pki_types::UnixTime> {
        Some(pki_types::UnixTime::since_unix_epoch(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap()))
    }
}

struct Ca {
    key: SigningKey,
    cert: Certificate,
}

fn ca() -> Ca {
    let key = SigningKey::random(&mut OsRng);
    let spki = SubjectPublicKeyInfoOwned::from_key(*key.verifying_key()).unwrap();
    let cert = CertificateBuilder::new(
        Profile::Root,
        SerialNumber::from(1u32),
        Validity::from_now(Duration::from_secs(30 * 86400)).unwrap(),
        Name::from_str("CN=Edge test CA").unwrap(),
        spki,
        &key,
    )
    .unwrap()
    .build::<DerSignature>()
    .unwrap();
    Ca { key, cert }
}

/// What the CA does with a request: check its signature, take its key and names, sign a leaf.
fn issue(ca: &Ca, csr: &[u8]) -> Vec<Vec<u8>> {
    let req = CertReq::from_der(csr).unwrap();
    let vk = VerifyingKey::from_sec1_bytes(req.info.public_key.subject_public_key.raw_bytes()).unwrap();
    let sig = Signature::from_der(req.signature.raw_bytes()).unwrap();
    vk.verify(&req.info.to_der().unwrap(), &sig).expect("the request is signed by the key it carries");
    let ext_req = req.info.attributes.iter().next().expect("an extensionRequest attribute");
    let exts = ExtensionReq::from_der(&ext_req.values.iter().next().unwrap().to_der().unwrap()).unwrap();
    let san = SubjectAltName::from_der(exts.0[0].extn_value.as_bytes()).unwrap();
    let mut b = CertificateBuilder::new(
        Profile::Leaf { issuer: ca.cert.tbs_certificate.subject.clone(), enable_key_agreement: false, enable_key_encipherment: false },
        SerialNumber::from(2u32),
        Validity::from_now(Duration::from_secs(7 * 86400)).unwrap(),
        Name::default(),
        req.info.public_key.clone(),
        &ca.key,
    )
    .unwrap();
    b.add_extension(&san).unwrap();
    let leaf = b.build::<DerSignature>().unwrap();
    vec![leaf.to_der().unwrap(), ca.cert.to_der().unwrap()]
}

fn client(ca: &Ca) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(ca.cert.to_der().unwrap().into()).unwrap();
    Arc::new(
        ClientConfig::builder_with_details(Arc::new(spark_tls_spike::provider()), Arc::new(Now))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// A handshake and one request in memory; what the server read.
fn handshake(server: Arc<rustls::ServerConfig>, client: Arc<ClientConfig>, name: &str) -> Result<Vec<u8>, String> {
    let mut s = Session::new(UnbufferedServerConnection::new(server).unwrap());
    let mut c = Session::new(UnbufferedClientConnection::new(client, name.to_string().try_into().unwrap()).unwrap());
    c.plain_out.extend_from_slice(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    for _ in 0..32 {
        c.pump().map_err(|e| format!("client {e:?}"))?;
        let out = std::mem::take(&mut c.out);
        s.room()[..out.len()].copy_from_slice(&out);
        s.filled(out.len());
        s.pump().map_err(|e| format!("server {e:?}"))?;
        let out = std::mem::take(&mut s.out);
        c.room()[..out.len()].copy_from_slice(&out);
        c.filled(out.len());
        if !s.plain_in.is_empty() {
            return Ok(s.plain_in.clone());
        }
    }
    Err("stuck".into())
}

#[test]
fn the_node_key_gets_a_certificate_and_serves_with_it() {
    let ca = ca();
    let node = NodeKey::generate(&mut OsRng);
    let csr = node.csr(&["*.spark.test", "spark.test"]).unwrap();
    let chain = issue(&ca, &csr);
    let cfg = node.server_config(chain, NOW).unwrap();
    assert_eq!(handshake(cfg.clone(), client(&ca), "app.spark.test").unwrap(), b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(handshake(cfg.clone(), client(&ca), "spark.test").unwrap().len(), 27);
    // a name the certificate does not cover
    assert!(handshake(cfg, client(&ca), "app.other.test").is_err());
}

#[test]
fn a_chain_for_another_key_is_refused() {
    let ca = ca();
    let node = NodeKey::generate(&mut OsRng);
    let other = NodeKey::generate(&mut OsRng);
    let chain = issue(&ca, &other.csr(&["*.spark.test"]).unwrap());
    assert_eq!(node.server_config(chain, NOW).err(), Some(CertFail::NotOurs));
    assert_eq!(node.server_config(vec![], NOW).err(), Some(CertFail::NotOurs));
    assert_eq!(node.server_config(vec![b"junk".to_vec()], NOW).err(), Some(CertFail::NotOurs));
}

#[test]
fn bad_names_are_not_requested() {
    let node = NodeKey::generate(&mut OsRng);
    assert_eq!(node.csr(&[]).err(), Some(CertFail::Name));
    assert_eq!(node.csr(&["a b"]).err(), Some(CertFail::Name));
    assert_eq!(node.csr(&[""]).err(), Some(CertFail::Name));
    assert!(node.csr(&["x.spark.test"]).unwrap().len() > 100);
}

/// A chain as the manager passes it on (`spark_bmsg::chain_encode`).
fn wire(chain: &[Vec<u8>]) -> Vec<u8> {
    chain.iter().flat_map(|c| (c.len() as u32).to_le_bytes().into_iter().chain(c.iter().copied())).collect()
}

#[test]
fn a_chain_from_the_manager_is_checked_against_the_key() {
    let ca = ca();
    let node = NodeKey::generate(&mut OsRng);
    let other = NodeKey::generate(&mut OsRng);
    let ours = issue(&ca, &node.csr(&["*.spark.test"]).unwrap());
    assert!(node.take_chain(&wire(&ours), NOW).is_ok());
    let theirs = issue(&ca, &other.csr(&["*.spark.test"]).unwrap());
    assert_eq!(node.take_chain(&wire(&theirs), NOW).err(), Some(spark_bmsg::CERT_NOT_OURS));
    assert_eq!(node.take_chain(&wire(&[b"junk".to_vec()]), NOW).err(), Some(spark_bmsg::CERT_NOT_OURS));
    assert_eq!(node.take_chain(b"", NOW).err(), Some(spark_bmsg::CERT_BAD));
    assert_eq!(node.take_chain(&[9, 0, 0, 0, 1], NOW).err(), Some(spark_bmsg::CERT_BAD));
}

/// The new certificate serves new connections; a connection open before keeps going.
#[test]
fn a_new_certificate_does_not_drop_open_connections() {
    let mut w = World::new(cfg());
    let a = w.tls_client("app.spark.test", vec![get("app.spark.test", "/before")]);
    w.run_until(20_000, |w| answers(&w.clients[a].tls.as_ref().unwrap().plain_in) == 1);
    let ca = ca();
    let node = NodeKey::generate(&mut OsRng);
    let chain = issue(&ca, &node.csr(&["*.spark.test"]).unwrap());
    w.edge.set_server(node.take_chain(&wire(&chain), NOW).unwrap());
    w.clients[a].to_send.push(get("app.spark.test", "/after"));
    let conn = UnbufferedClientConnection::new(client(&ca), "app.spark.test".to_string().try_into().unwrap()).unwrap();
    let b = w.add(Some(Session::new(conn)), "app.spark.test", vec![get("app.spark.test", "/new")], None);
    let n = |w: &World, i: usize| answers(&w.clients[i].tls.as_ref().unwrap().plain_in);
    w.run_until(20_000, |w| n(w, a) == 2 && n(w, b) == 1);
    assert!(w.text(a).contains("path=/after"), "{}", w.text(a));
    assert!(w.text(b).contains("path=/new"), "{}", w.text(b));
}

/// The request and the chain over the two rings, as the manager sees them.
#[test]
fn the_request_goes_out_and_chains_come_in_over_the_rings() {
    let cap = 0x10000;
    let reg = || Box::leak(vec![0u64; (spark_bmsg::RING_HDR + cap) / 8].into_boxed_slice()).as_mut_ptr() as *mut u8;
    let (eg_in, eg_out) = (reg(), reg());
    // SAFETY: leaked, 8-aligned, RING_HDR + cap bytes; the link writes eg_in and reads eg_out.
    let mut link = unsafe { Link::new(eg_in, eg_out, cap, "spark.test", 60_000) };
    let mut mrx = unsafe { spark_bmsg::Reader::new(eg_in, cap) };
    let mut mtx = unsafe { spark_bmsg::Writer::new(eg_out, cap) };
    let node = NodeKey::generate(&mut OsRng);
    let csr = node.csr(&["*.spark.test"]).unwrap();
    assert_eq!(link.send_csr(&csr), Some(true));
    assert_eq!(link.send_csr(&[]), None);
    assert_eq!(link.send_csr(&vec![1; spark_bmsg::EDGE_CSR_MAX + 1]), None);
    let h = mrx.peek().unwrap().unwrap();
    assert!(h.valid_from_edge() && h.kind == spark_bmsg::K_EDGE_CSR);
    let mut p = vec![0; h.len as usize];
    assert!(mrx.payload(&h, 0, &mut p));
    assert_eq!(p, csr);
    mrx.consume(&h);
    let chain = wire(&issue(&ca(), &csr));
    let mut h = spark_bmsg::MsgHdr::new(spark_bmsg::K_EDGE_CERT, chain.len());
    h.inv = 7;
    assert!(mtx.put(&h, &[&chain]).unwrap());
    let mut w = World::new(cfg());
    link.receive(&mut w.edge);
    let got = link.take_certs();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, 7);
    assert!(node.take_chain(&got[0].1, NOW).is_ok());
    assert_eq!((link.stats.certs, link.stats.bad_msgs), (1, 0));
    assert!(link.cert_done(7, spark_bmsg::CERT_OK));
    let h = mrx.peek().unwrap().unwrap();
    assert!(h.valid_from_edge() && (h.kind, h.inv, h.a) == (spark_bmsg::K_EDGE_CERT_DONE, 7, spark_bmsg::CERT_OK));
}
