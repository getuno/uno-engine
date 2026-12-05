// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! TEST ONLY: a certificate authority for `spark-gw edgecheck`, in place of Let's Encrypt. It
//! reads the node's certificate request (PKCS#10, DER) on stdin, checks its signature, makes a new
//! CA and signs a leaf for the request's key and names. Writes `OUT/ca.der` and `OUT/leaf.der`.
//!
//!   testca OUT          the leaf carries the request's key
//!   testca OUT other    the leaf carries some other key (a chain the node must refuse)

use der::{Decode, Encode};
use p256::ecdsa::{signature::Verifier, DerSignature, Signature, SigningKey, VerifyingKey};
use rand_core::OsRng;
use std::io::Read;
use std::str::FromStr;
use std::time::Duration;
use x509_cert::builder::{Builder, CertificateBuilder, Profile};
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::name::Name;
use x509_cert::request::{CertReq, ExtensionReq};
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfoOwned;
use x509_cert::time::Validity;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let out = std::path::PathBuf::from(args.get(1).expect("usage: testca OUT [other] < csr.der"));
    let other = args.get(2).is_some_and(|a| a == "other");
    let mut csr = Vec::new();
    std::io::stdin().read_to_end(&mut csr).unwrap();
    let req = CertReq::from_der(&csr).expect("a PKCS#10 request");
    let vk = VerifyingKey::from_sec1_bytes(req.info.public_key.subject_public_key.raw_bytes()).unwrap();
    let sig = Signature::from_der(req.signature.raw_bytes()).unwrap();
    vk.verify(&req.info.to_der().unwrap(), &sig).expect("the request is signed by the key it carries");
    let ext_req = req.info.attributes.iter().next().expect("an extensionRequest attribute");
    let exts = ExtensionReq::from_der(&ext_req.values.iter().next().unwrap().to_der().unwrap()).unwrap();
    let san = SubjectAltName::from_der(exts.0[0].extn_value.as_bytes()).unwrap();

    let ca_key = SigningKey::random(&mut OsRng);
    let ca = CertificateBuilder::new(
        Profile::Root,
        SerialNumber::from(1u32),
        Validity::from_now(Duration::from_secs(30 * 86400)).unwrap(),
        Name::from_str("CN=Edge test CA (edgecheck)").unwrap(),
        SubjectPublicKeyInfoOwned::from_key(*ca_key.verifying_key()).unwrap(),
        &ca_key,
    )
    .unwrap()
    .build::<DerSignature>()
    .unwrap();
    let spki = if other {
        SubjectPublicKeyInfoOwned::from_key(*SigningKey::random(&mut OsRng).verifying_key()).unwrap()
    } else {
        req.info.public_key.clone()
    };
    let mut b = CertificateBuilder::new(
        Profile::Leaf { issuer: ca.tbs_certificate.subject.clone(), enable_key_agreement: false, enable_key_encipherment: false },
        SerialNumber::from(2u32),
        Validity::from_now(Duration::from_secs(7 * 86400)).unwrap(),
        Name::default(),
        spki,
        &ca_key,
    )
    .unwrap();
    b.add_extension(&san).unwrap();
    let leaf = b.build::<DerSignature>().unwrap();
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("ca.der"), ca.to_der().unwrap()).unwrap();
    std::fs::write(out.join("leaf.der"), leaf.to_der().unwrap()).unwrap();
}
