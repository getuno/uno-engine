// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The crypto provider: TLS 1.3 only, one suite, one group, one signature — pure Rust (RustCrypto).
//! The same shape as rustls's own provider example; nothing here is new cryptography.

use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use hmac::Mac;
use pki_types::{AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm, alg_id};
use rustls::crypto::cipher::{
    AeadKey, BorrowedPayload, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter, Nonce, OutboundOpaqueMessage,
    OutboundPlainMessage, PrefixedPayload, Tls13AeadAlgorithm, UnsupportedOperationError, make_tls13_aad,
};
use rustls::crypto::{CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom, SupportedKxGroup, WebPkiSupportedAlgorithms, hash, hmac as rhmac, tls13};
use rustls::sign::{Signer, SigningKey};
use rustls::{CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, ContentType, Error, NamedGroup, ProtocolVersion, SignatureAlgorithm, SignatureScheme, SupportedCipherSuite, Tls13CipherSuite};

pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![SupportedCipherSuite::Tls13(&TLS13_CHACHA20_POLY1305_SHA256)],
        kx_groups: vec![&X25519],
        signature_verification_algorithms: WebPkiSupportedAlgorithms { all: &[&EcdsaP256Sha256], mapping: &[(SignatureScheme::ECDSA_NISTP256_SHA256, &[&EcdsaP256Sha256])] },
        secure_random: &Random,
        key_provider: &Keys,
    }
}

static TLS13_CHACHA20_POLY1305_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon { suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256, hash_provider: &Sha256, confidentiality_limit: u64::MAX },
    hkdf_provider: &tls13::HkdfUsingHmac(&Sha256Hmac),
    aead_alg: &Chacha20Poly1305,
    quic: None,
};

// --- randomness

#[derive(Debug)]
struct Random;

impl SecureRandom for Random {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        crate::rng::fill(buf).map_err(|_| GetRandomFailed)
    }
}

// --- SHA-256 and HMAC

struct Sha256;

impl hash::Hash for Sha256 {
    fn start(&self) -> Box<dyn hash::Context> {
        Box::new(Sha256Ctx(<sha2::Sha256 as sha2::Digest>::new()))
    }
    fn hash(&self, data: &[u8]) -> hash::Output {
        hash::Output::new(&<sha2::Sha256 as sha2::Digest>::digest(data)[..])
    }
    fn output_len(&self) -> usize {
        32
    }
    fn algorithm(&self) -> hash::HashAlgorithm {
        hash::HashAlgorithm::SHA256
    }
}

struct Sha256Ctx(sha2::Sha256);

impl hash::Context for Sha256Ctx {
    fn fork_finish(&self) -> hash::Output {
        hash::Output::new(&sha2::Digest::finalize(self.0.clone())[..])
    }
    fn fork(&self) -> Box<dyn hash::Context> {
        Box::new(Sha256Ctx(self.0.clone()))
    }
    fn finish(self: Box<Self>) -> hash::Output {
        hash::Output::new(&sha2::Digest::finalize(self.0)[..])
    }
    fn update(&mut self, data: &[u8]) {
        sha2::Digest::update(&mut self.0, data);
    }
}

struct Sha256Hmac;

impl rhmac::Hmac for Sha256Hmac {
    fn with_key(&self, key: &[u8]) -> Box<dyn rhmac::Key> {
        Box::new(Sha256HmacKey(<hmac::Hmac<sha2::Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length")))
    }
    fn hash_output_len(&self) -> usize {
        32
    }
}

struct Sha256HmacKey(hmac::Hmac<sha2::Sha256>);

impl rhmac::Key for Sha256HmacKey {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> rhmac::Tag {
        let mut m = self.0.clone();
        m.update(first);
        for x in middle {
            m.update(x);
        }
        m.update(last);
        rhmac::Tag::new(&m.finalize().into_bytes()[..])
    }
    fn tag_len(&self) -> usize {
        32
    }
}

// --- ChaCha20-Poly1305

struct Chacha20Poly1305;

impl Tls13AeadAlgorithm for Chacha20Poly1305 {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(Cipher(chacha20poly1305::ChaCha20Poly1305::new_from_slice(key.as_ref()).expect("32-byte key"), iv))
    }
    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(Cipher(chacha20poly1305::ChaCha20Poly1305::new_from_slice(key.as_ref()).expect("32-byte key"), iv))
    }
    fn key_len(&self) -> usize {
        32
    }
    fn extract_keys(&self, key: AeadKey, iv: Iv) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv })
    }
}

struct Cipher(chacha20poly1305::ChaCha20Poly1305, Iv);

const TAG_LEN: usize = 16;

impl MessageEncrypter for Cipher {
    fn encrypt(&mut self, m: OutboundPlainMessage<'_>, seq: u64) -> Result<OutboundOpaqueMessage, Error> {
        let total = self.encrypted_payload_len(m.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total);
        payload.extend_from_chunks(&m.payload);
        payload.extend_from_slice(&m.typ.to_array());
        let nonce = chacha20poly1305::Nonce::from(Nonce::new(&self.1, seq).0);
        let aad = make_tls13_aad(total);
        self.0.encrypt_in_place(&nonce, &aad, &mut EncBuf(&mut payload)).map_err(|_| Error::EncryptError)?;
        Ok(OutboundOpaqueMessage::new(ContentType::ApplicationData, ProtocolVersion::TLSv1_2, payload))
    }
    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }
}

impl MessageDecrypter for Cipher {
    fn decrypt<'a>(&mut self, mut m: InboundOpaqueMessage<'a>, seq: u64) -> Result<InboundPlainMessage<'a>, Error> {
        let nonce = chacha20poly1305::Nonce::from(Nonce::new(&self.1, seq).0);
        let aad = make_tls13_aad(m.payload.len());
        self.0.decrypt_in_place(&nonce, &aad, &mut DecBuf(&mut m.payload)).map_err(|_| Error::DecryptError)?;
        m.into_tls13_unpadded_message()
    }
}

struct EncBuf<'a>(&'a mut PrefixedPayload);

impl AsRef<[u8]> for EncBuf<'_> {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}
impl AsMut<[u8]> for EncBuf<'_> {
    fn as_mut(&mut self) -> &mut [u8] {
        self.0.as_mut()
    }
}
impl chacha20poly1305::aead::Buffer for EncBuf<'_> {
    fn extend_from_slice(&mut self, other: &[u8]) -> chacha20poly1305::aead::Result<()> {
        self.0.extend_from_slice(other);
        Ok(())
    }
    fn truncate(&mut self, len: usize) {
        self.0.truncate(len)
    }
}

struct DecBuf<'a, 'p>(&'a mut BorrowedPayload<'p>);

impl AsRef<[u8]> for DecBuf<'_, '_> {
    fn as_ref(&self) -> &[u8] {
        self.0
    }
}
impl AsMut<[u8]> for DecBuf<'_, '_> {
    fn as_mut(&mut self) -> &mut [u8] {
        self.0
    }
}
impl chacha20poly1305::aead::Buffer for DecBuf<'_, '_> {
    fn extend_from_slice(&mut self, _other: &[u8]) -> chacha20poly1305::aead::Result<()> {
        unreachable!("decryption never grows the buffer")
    }
    fn truncate(&mut self, len: usize) {
        self.0.truncate(len)
    }
}

// --- X25519

#[derive(Debug)]
struct X25519;

impl SupportedKxGroup for X25519 {
    fn start(&self) -> Result<Box<dyn rustls::crypto::ActiveKeyExchange>, Error> {
        let secret = x25519_dalek::EphemeralSecret::random_from_rng(crate::rng::Rng);
        let public = x25519_dalek::PublicKey::from(&secret);
        Ok(Box::new(Kx { secret, public }))
    }
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

struct Kx {
    secret: x25519_dalek::EphemeralSecret,
    public: x25519_dalek::PublicKey,
}

impl rustls::crypto::ActiveKeyExchange for Kx {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<rustls::crypto::SharedSecret, Error> {
        let peer: [u8; 32] = peer.try_into().map_err(|_| Error::from(rustls::PeerMisbehaved::InvalidKeyShare))?;
        let shared = self.secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer));
        // A low-order point from the peer gives all zeros: refuse it (RFC 7748 §6.1).
        if !shared.was_contributory() {
            return Err(Error::from(rustls::PeerMisbehaved::InvalidKeyShare));
        }
        Ok(rustls::crypto::SharedSecret::from(&shared.as_bytes()[..]))
    }
    fn pub_key(&self) -> &[u8] {
        self.public.as_bytes()
    }
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

// --- ECDSA P-256: the server's key, and verifying certificates and handshake signatures

#[derive(Debug)]
struct Keys;

impl KeyProvider for Keys {
    fn load_private_key(&self, der: PrivateKeyDer<'static>) -> Result<Arc<dyn SigningKey>, Error> {
        use p256::pkcs8::DecodePrivateKey;
        let PrivateKeyDer::Pkcs8(der) = der else {
            return Err(Error::General("only PKCS#8 ECDSA P-256 keys".into()));
        };
        let key = p256::ecdsa::SigningKey::from_pkcs8_der(der.secret_pkcs8_der()).map_err(|_| Error::General("not an ECDSA P-256 key".into()))?;
        Ok(Arc::new(P256Key(Arc::new(key))))
    }
}

#[derive(Debug, Clone)]
struct P256Key(Arc<p256::ecdsa::SigningKey>);

impl SigningKey for P256Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&SignatureScheme::ECDSA_NISTP256_SHA256).then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

impl Signer for P256Key {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        use p256::ecdsa::signature::Signer as _;
        let sig: p256::ecdsa::Signature = self.0.try_sign(message).map_err(|_| Error::General("signing failed".into()))?;
        Ok(sig.to_der().as_bytes().to_vec())
    }
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

#[derive(Debug)]
struct EcdsaP256Sha256;

impl SignatureVerificationAlgorithm for EcdsaP256Sha256 {
    fn verify_signature(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        use p256::ecdsa::signature::Verifier;
        let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
        let sig = p256::ecdsa::Signature::from_der(signature).map_err(|_| InvalidSignature)?;
        key.verify(message, &sig).map_err(|_| InvalidSignature)
    }
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P256
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_SHA256
    }
}
