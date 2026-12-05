// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The node's TLS identity (C2 of docs/GAPS_SEL4_1109.md): the private key is born on the node from
//! the CPU's random numbers and never leaves it. What leaves is a certificate request (PKCS#10, DER)
//! for the names the node serves; the Linux side next to it (which holds the DNS token) gets the
//! certificate for it by ACME DNS-01 and hands back the chain. The node checks that the chain's
//! leaf carries its own public key before it uses it.
//!
//! Keeping the key across reboots needs the node's secret store; until then a new key means a
//! new certificate (mind the CA's rate limits: reissue only on a real reboot).

use alloc::{sync::Arc, vec, vec::Vec};
use der::asn1::{BitString, Ia5String, OctetString, SetOfVec};
use der::{Decode, Encode};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
use pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rand_core::CryptoRngCore;
use rustls::ServerConfig;
use x509_cert::attr::Attribute;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::Extension;
use x509_cert::name::Name;
use x509_cert::request::{CertReq, CertReqInfo, ExtensionReq, Version};
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::Certificate;

const OID_SAN: der::oid::ObjectIdentifier = der::oid::ObjectIdentifier::new_unwrap("2.5.29.17");
const OID_ECDSA_SHA256: der::oid::ObjectIdentifier = der::oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");

#[derive(Debug, Clone, PartialEq)]
pub enum CertFail {
    Name,
    Encode,
    /// the chain is empty, does not parse, or its leaf is not for our key
    NotOurs,
    Rustls,
}

/// The server side checks no certificate times (no client certificates), but rustls asks the time
/// during the handshake (ticket ages). Until the node has a wall clock, it is the time the node was
/// given at start, frozen.
#[derive(Debug)]
struct Clock(u64);
impl rustls::time_provider::TimeProvider for Clock {
    fn current_time(&self) -> Option<pki_types::UnixTime> {
        Some(pki_types::UnixTime::since_unix_epoch(core::time::Duration::from_secs(self.0)))
    }
}

pub struct NodeKey {
    sk: SigningKey,
}

impl NodeKey {
    /// A chain from the manager (`spark_bmsg::K_EDGE_CERT`, `chain_encode`d) checked against this
    /// key: the configuration for new connections, or the `spark_bmsg::CERT_*` code to answer.
    pub fn take_chain(&self, payload: &[u8], now_s: u64) -> Result<Arc<ServerConfig>, u64> {
        let Some(chain) = spark_bmsg::chain_decode(payload) else { return Err(spark_bmsg::CERT_BAD) };
        self.server_config(chain.map(<[u8]>::to_vec).collect(), now_s).map_err(|e| match e {
            CertFail::Rustls => spark_bmsg::CERT_REFUSED,
            _ => spark_bmsg::CERT_NOT_OURS,
        })
    }

    pub fn generate(rng: &mut impl CryptoRngCore) -> NodeKey {
        NodeKey { sk: SigningKey::random(rng) }
    }

    /// A P-256 key given whole (PKCS#8 DER): the public demo's image (docs/DEMO_NODE.md §2.3), whose
    /// key and certificate are made on the build host and built in, as there is no gateway to ask.
    pub fn from_pkcs8_der(der: &[u8]) -> Option<NodeKey> {
        use p256::pkcs8::DecodePrivateKey;
        SigningKey::from_pkcs8_der(der).ok().map(|sk| NodeKey { sk })
    }

    fn spki(&self) -> Result<SubjectPublicKeyInfoOwned, CertFail> {
        let doc = self.sk.verifying_key().to_public_key_der().map_err(|_| CertFail::Encode)?;
        SubjectPublicKeyInfoOwned::from_der(doc.as_bytes()).map_err(|_| CertFail::Encode)
    }

    /// A PKCS#10 request for `names` (e.g. `*.example.com`, `example.com`), signed with the key.
    pub fn csr(&self, names: &[&str]) -> Result<Vec<u8>, CertFail> {
        if names.is_empty() {
            return Err(CertFail::Name);
        }
        let mut san = Vec::new();
        for n in names {
            if n.is_empty() || n.len() > 253 || !n.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-' || c == b'*') {
                return Err(CertFail::Name);
            }
            san.push(GeneralName::DnsName(Ia5String::new(n).map_err(|_| CertFail::Name)?));
        }
        let san = SubjectAltName(san).to_der().map_err(|_| CertFail::Encode)?;
        let ext = Extension { extn_id: OID_SAN, critical: false, extn_value: OctetString::new(san).map_err(|_| CertFail::Encode)? };
        let mut attributes = SetOfVec::new();
        attributes
            .insert(Attribute::try_from(ExtensionReq(vec![ext])).map_err(|_| CertFail::Encode)?)
            .map_err(|_| CertFail::Encode)?;
        let info = CertReqInfo { version: Version::V1, subject: Name::default(), public_key: self.spki()?, attributes };
        let tbs = info.to_der().map_err(|_| CertFail::Encode)?;
        let sig: Signature = self.sk.sign(&tbs);
        let req = CertReq {
            info,
            algorithm: AlgorithmIdentifierOwned { oid: OID_ECDSA_SHA256, parameters: None },
            signature: BitString::from_bytes(sig.to_der().as_bytes()).map_err(|_| CertFail::Encode)?,
        };
        req.to_der().map_err(|_| CertFail::Encode)
    }

    /// The TLS configuration for a chain the CA gave for our request (leaf first, DER). Refused if
    /// the leaf is not for this key — a chain meant for another node, or a mix-up on the Linux side.
    pub fn server_config(&self, chain: Vec<Vec<u8>>, now_s: u64) -> Result<Arc<ServerConfig>, CertFail> {
        let leaf = Certificate::from_der(chain.first().ok_or(CertFail::NotOurs)?).map_err(|_| CertFail::NotOurs)?;
        if leaf.tbs_certificate.subject_public_key_info != self.spki()? {
            return Err(CertFail::NotOurs);
        }
        let key = self.sk.to_pkcs8_der().map_err(|_| CertFail::Encode)?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.as_bytes().to_vec()));
        let chain = chain.into_iter().map(CertificateDer::from).collect();
        let cfg = ServerConfig::builder_with_details(Arc::new(spark_tls_spike::provider()), Arc::new(Clock(now_s)))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| CertFail::Rustls)?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|_| CertFail::Rustls)?;
        Ok(Arc::new(cfg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_given_whole_is_the_same_key() {
        let k = NodeKey::generate(&mut rand_core::OsRng);
        let der = k.sk.to_pkcs8_der().unwrap();
        let back = NodeKey::from_pkcs8_der(der.as_bytes()).unwrap();
        assert!(back.spki().unwrap() == k.spki().unwrap());
        assert!(NodeKey::from_pkcs8_der(b"not a key").is_none());
        // a chain whose leaf is for another key is refused, given key or born key alike
        assert_eq!(back.server_config(vec![b"junk".to_vec()], 0).err(), Some(CertFail::NotOurs));
    }
}
