// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The TLS client's crypto provider: what servers on the internet use, in pure Rust (RustCrypto),
//! no C, no OS. The spike's provider (`spike/tls-nostd`) is enough for our own edge (one suite,
//! one group, ECDSA P-256), not for someone else's server: most certificate chains are signed
//! with RSA, many servers hold RSA keys (TLS 1.3 then signs with RSA-PSS), some offer AES-GCM only.
//!
//! - TLS 1.3 suites: AES-128-GCM-SHA256, CHACHA20-POLY1305-SHA256, AES-256-GCM-SHA384;
//! - TLS 1.2 suites (for servers that still speak only 1.2), ECDHE
//!   with an AEAD only: ECDHE-ECDSA and ECDHE-RSA with AES-128-GCM-SHA256, CHACHA20-POLY1305-SHA256
//!   and AES-256-GCM-SHA384. No CBC, no RSA key exchange, no static DH (rustls has none of them
//!   either); the PRF is HMAC-SHA256/384 (`PrfUsingHmac`). TLS 1.3 is preferred when both are there;
//! - key exchange: X25519, then secp256r1;
//! - signatures: ECDSA P-256 and P-384 (SHA-256/384), RSA PKCS#1 v1.5 and PSS (SHA-256/384/512,
//!   keys of 2048…4096 bits). RSA is only ever *verified* here (no private RSA key on the node),
//!   so the `rsa` crate's timing issue in decryption (RUSTSEC-2023-0071) does not apply.
//! - randomness: RDRAND (`spark_tls_spike::rng`); time: the PD's clock ([`Clock`]).

use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use aes_gcm::aead::{self, AeadInPlace, KeyInit};
use hmac::Mac;
use pki_types::{alg_id, AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm, UnixTime};
use rustls::crypto::cipher::{
    make_tls12_aad, make_tls13_aad, AeadKey, BorrowedPayload, InboundOpaqueMessage, InboundPlainMessage, Iv, KeyBlockShape, MessageDecrypter, MessageEncrypter, Nonce,
    OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload, Tls12AeadAlgorithm, Tls13AeadAlgorithm, UnsupportedOperationError, NONCE_LEN,
};
use rustls::crypto::{hash, hmac as rhmac, tls12, tls13, CryptoProvider, GetRandomFailed, KeyExchangeAlgorithm, KeyProvider, SecureRandom, SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::sign::SigningKey;
use rustls::{CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, ContentType, Error, NamedGroup, ProtocolVersion, SignatureScheme, SupportedCipherSuite, Tls12CipherSuite, Tls13CipherSuite};
use sha2::Digest;

/// Unix time for certificate checks, set by the PD on every poll (milliseconds; 0 — unknown, and
/// then every certificate is refused: rustls gets no time).
#[derive(Debug, Clone, Default)]
pub struct Clock(pub Arc<AtomicU64>);

impl Clock {
    pub fn set(&self, unix_ms: Option<u64>) {
        self.0.store(unix_ms.unwrap_or(0), Ordering::Relaxed);
    }
}

impl rustls::time_provider::TimeProvider for Clock {
    fn current_time(&self) -> Option<UnixTime> {
        match self.0.load(Ordering::Relaxed) {
            0 => None,
            ms => Some(UnixTime::since_unix_epoch(Duration::from_millis(ms))),
        }
    }
}

pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![
            SupportedCipherSuite::Tls13(&TLS13_AES_128_GCM_SHA256),
            SupportedCipherSuite::Tls13(&TLS13_CHACHA20_POLY1305_SHA256),
            SupportedCipherSuite::Tls13(&TLS13_AES_256_GCM_SHA384),
            SupportedCipherSuite::Tls12(&TLS12_ECDHE_ECDSA_AES_128_GCM_SHA256),
            SupportedCipherSuite::Tls12(&TLS12_ECDHE_RSA_AES_128_GCM_SHA256),
            SupportedCipherSuite::Tls12(&TLS12_ECDHE_ECDSA_CHACHA20_POLY1305_SHA256),
            SupportedCipherSuite::Tls12(&TLS12_ECDHE_RSA_CHACHA20_POLY1305_SHA256),
            SupportedCipherSuite::Tls12(&TLS12_ECDHE_ECDSA_AES_256_GCM_SHA384),
            SupportedCipherSuite::Tls12(&TLS12_ECDHE_RSA_AES_256_GCM_SHA384),
        ],
        kx_groups: vec![&X25519, &Secp256r1],
        signature_verification_algorithms: SIG_ALGS,
        secure_random: &Random,
        key_provider: &NoKeys,
    }
}

static SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[&ECDSA_P256_SHA256, &ECDSA_P256_SHA384, &ECDSA_P384_SHA384, &ECDSA_P384_SHA256, &RSA_PSS_256, &RSA_PSS_384, &RSA_PSS_512, &RSA_PKCS1_256, &RSA_PKCS1_384, &RSA_PKCS1_512],
    mapping: &[
        (SignatureScheme::ECDSA_NISTP384_SHA384, &[&ECDSA_P384_SHA384, &ECDSA_P256_SHA384]),
        (SignatureScheme::ECDSA_NISTP256_SHA256, &[&ECDSA_P256_SHA256, &ECDSA_P384_SHA256]),
        (SignatureScheme::RSA_PSS_SHA512, &[&RSA_PSS_512]),
        (SignatureScheme::RSA_PSS_SHA384, &[&RSA_PSS_384]),
        (SignatureScheme::RSA_PSS_SHA256, &[&RSA_PSS_256]),
        (SignatureScheme::RSA_PKCS1_SHA512, &[&RSA_PKCS1_512]),
        (SignatureScheme::RSA_PKCS1_SHA384, &[&RSA_PKCS1_384]),
        (SignatureScheme::RSA_PKCS1_SHA256, &[&RSA_PKCS1_256]),
    ],
};

static TLS13_AES_128_GCM_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon { suite: CipherSuite::TLS13_AES_128_GCM_SHA256, hash_provider: &Sha256, confidentiality_limit: 1 << 24 },
    hkdf_provider: &tls13::HkdfUsingHmac(&Sha256Hmac),
    aead_alg: &Aes128Gcm,
    quic: None,
};
static TLS13_AES_256_GCM_SHA384: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon { suite: CipherSuite::TLS13_AES_256_GCM_SHA384, hash_provider: &Sha384, confidentiality_limit: 1 << 24 },
    hkdf_provider: &tls13::HkdfUsingHmac(&Sha384Hmac),
    aead_alg: &Aes256Gcm,
    quic: None,
};
static TLS13_CHACHA20_POLY1305_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon { suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256, hash_provider: &Sha256, confidentiality_limit: u64::MAX },
    hkdf_provider: &tls13::HkdfUsingHmac(&Sha256Hmac),
    aead_alg: &Chacha,
    quic: None,
};

/// TLS 1.2 ECDHE suites: what the server may sign its key exchange with (what [`SIG_ALGS`] verifies).
static TLS12_ECDSA_SCHEMES: &[SignatureScheme] = &[SignatureScheme::ECDSA_NISTP384_SHA384, SignatureScheme::ECDSA_NISTP256_SHA256];
static TLS12_RSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];

macro_rules! tls12_suite {
    ($name:ident, $id:ident, $hash:ident, $hmac:ident, $limit:expr, $sign:ident, $aead:ident) => {
        static $name: Tls12CipherSuite = Tls12CipherSuite {
            common: CipherSuiteCommon { suite: CipherSuite::$id, hash_provider: &$hash, confidentiality_limit: $limit },
            kx: KeyExchangeAlgorithm::ECDHE,
            sign: $sign,
            aead_alg: &$aead,
            prf_provider: &tls12::PrfUsingHmac(&$hmac),
        };
    };
}

tls12_suite!(TLS12_ECDHE_ECDSA_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, Sha256, Sha256Hmac, 1 << 24, TLS12_ECDSA_SCHEMES, Gcm12_128);
tls12_suite!(TLS12_ECDHE_RSA_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, Sha256, Sha256Hmac, 1 << 24, TLS12_RSA_SCHEMES, Gcm12_128);
tls12_suite!(TLS12_ECDHE_ECDSA_AES_256_GCM_SHA384, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, Sha384, Sha384Hmac, 1 << 24, TLS12_ECDSA_SCHEMES, Gcm12_256);
tls12_suite!(TLS12_ECDHE_RSA_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, Sha384, Sha384Hmac, 1 << 24, TLS12_RSA_SCHEMES, Gcm12_256);
tls12_suite!(TLS12_ECDHE_ECDSA_CHACHA20_POLY1305_SHA256, TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, Sha256, Sha256Hmac, u64::MAX, TLS12_ECDSA_SCHEMES, Chacha12);
tls12_suite!(TLS12_ECDHE_RSA_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, Sha256, Sha256Hmac, u64::MAX, TLS12_RSA_SCHEMES, Chacha12);

// --- randomness

#[derive(Debug)]
struct Random;

impl SecureRandom for Random {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        spark_tls_spike::rng::fill(buf).map_err(|_| GetRandomFailed)
    }
}

/// The client has no key of its own (no client certificates).
#[derive(Debug)]
struct NoKeys;

impl KeyProvider for NoKeys {
    fn load_private_key(&self, _der: PrivateKeyDer<'static>) -> Result<Arc<dyn SigningKey>, Error> {
        Err(Error::General("the fetch client holds no private keys".into()))
    }
}

// --- hashes and HMAC

macro_rules! hash_impl {
    ($name:ident, $ctx:ident, $hmac:ident, $hkey:ident, $d:ty, $len:expr, $alg:expr) => {
        struct $name;
        impl hash::Hash for $name {
            fn start(&self) -> Box<dyn hash::Context> {
                Box::new($ctx(<$d>::new()))
            }
            fn hash(&self, data: &[u8]) -> hash::Output {
                hash::Output::new(&<$d>::digest(data)[..])
            }
            fn output_len(&self) -> usize {
                $len
            }
            fn algorithm(&self) -> hash::HashAlgorithm {
                $alg
            }
        }
        struct $ctx($d);
        impl hash::Context for $ctx {
            fn fork_finish(&self) -> hash::Output {
                hash::Output::new(&self.0.clone().finalize()[..])
            }
            fn fork(&self) -> Box<dyn hash::Context> {
                Box::new($ctx(self.0.clone()))
            }
            fn finish(self: Box<Self>) -> hash::Output {
                hash::Output::new(&self.0.finalize()[..])
            }
            fn update(&mut self, data: &[u8]) {
                Digest::update(&mut self.0, data);
            }
        }
        struct $hmac;
        impl rhmac::Hmac for $hmac {
            fn with_key(&self, key: &[u8]) -> Box<dyn rhmac::Key> {
                Box::new($hkey(<hmac::Hmac<$d> as Mac>::new_from_slice(key).expect("HMAC takes any key length")))
            }
            fn hash_output_len(&self) -> usize {
                $len
            }
        }
        struct $hkey(hmac::Hmac<$d>);
        impl rhmac::Key for $hkey {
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
                $len
            }
        }
    };
}

hash_impl!(Sha256, Sha256Ctx, Sha256Hmac, Sha256HmacKey, sha2::Sha256, 32, hash::HashAlgorithm::SHA256);
hash_impl!(Sha384, Sha384Ctx, Sha384Hmac, Sha384HmacKey, sha2::Sha384, 48, hash::HashAlgorithm::SHA384);

// --- AEADs (TLS 1.3 record protection)

macro_rules! aead_impl {
    ($name:ident, $cipher:ty, $key_len:expr, $secrets:ident) => {
        struct $name;
        impl Tls13AeadAlgorithm for $name {
            fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
                Box::new(Cipher(<$cipher>::new_from_slice(key.as_ref()).expect("key length"), iv))
            }
            fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
                Box::new(Cipher(<$cipher>::new_from_slice(key.as_ref()).expect("key length"), iv))
            }
            fn key_len(&self) -> usize {
                $key_len
            }
            fn extract_keys(&self, key: AeadKey, iv: Iv) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
                Ok(ConnectionTrafficSecrets::$secrets { key, iv })
            }
        }
    };
}

aead_impl!(Aes128Gcm, aes_gcm::Aes128Gcm, 16, Aes128Gcm);
aead_impl!(Aes256Gcm, aes_gcm::Aes256Gcm, 32, Aes256Gcm);
aead_impl!(Chacha, chacha20poly1305::ChaCha20Poly1305, 32, Chacha20Poly1305);

struct Cipher<A>(A, Iv);

const TAG_LEN: usize = 16;

impl<A: AeadInPlace<NonceSize = aead::consts::U12> + Send + Sync> MessageEncrypter for Cipher<A> {
    fn encrypt(&mut self, m: OutboundPlainMessage<'_>, seq: u64) -> Result<OutboundOpaqueMessage, Error> {
        let total = self.encrypted_payload_len(m.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total);
        payload.extend_from_chunks(&m.payload);
        payload.extend_from_slice(&m.typ.to_array());
        let nonce = aead::Nonce::<A>::from(Nonce::new(&self.1, seq).0);
        let aad = make_tls13_aad(total);
        self.0.encrypt_in_place(&nonce, &aad, &mut EncBuf(&mut payload)).map_err(|_| Error::EncryptError)?;
        Ok(OutboundOpaqueMessage::new(ContentType::ApplicationData, ProtocolVersion::TLSv1_2, payload))
    }
    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }
}

impl<A: AeadInPlace<NonceSize = aead::consts::U12> + Send + Sync> MessageDecrypter for Cipher<A> {
    fn decrypt<'a>(&mut self, mut m: InboundOpaqueMessage<'a>, seq: u64) -> Result<InboundPlainMessage<'a>, Error> {
        if m.payload.len() < TAG_LEN {
            return Err(Error::DecryptError);
        }
        let nonce = aead::Nonce::<A>::from(Nonce::new(&self.1, seq).0);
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
impl aead::Buffer for EncBuf<'_> {
    fn extend_from_slice(&mut self, other: &[u8]) -> aead::Result<()> {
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
impl aead::Buffer for DecBuf<'_, '_> {
    fn extend_from_slice(&mut self, _other: &[u8]) -> aead::Result<()> {
        Err(aead::Error) // decryption never grows the buffer
    }
    fn truncate(&mut self, len: usize) {
        self.0.truncate(len)
    }
}

// --- AEADs (TLS 1.2 record protection, RFC 5288 and RFC 7905)

/// The largest plaintext of a record (RFC 5246 §6.2.1).
const MAX_FRAGMENT_LEN: usize = 16_384;

/// AES-GCM in TLS 1.2: a 4-byte salt from the key block, an 8-byte explicit nonce in every record.
/// Ours is the salt's partner from the key block XOR the sequence number (as rustls' own providers
/// do): unique per key, never sent twice.
struct Gcm12<const K: usize>;
#[allow(non_upper_case_globals)]
static Gcm12_128: Gcm12<16> = Gcm12;
#[allow(non_upper_case_globals)]
static Gcm12_256: Gcm12<32> = Gcm12;

const GCM_EXPLICIT: usize = 8;

fn gcm12_iv(salt: &[u8], explicit: &[u8]) -> Iv {
    let mut iv = [0u8; NONCE_LEN];
    iv[..4].copy_from_slice(salt);
    iv[4..].copy_from_slice(explicit);
    Iv::new(iv)
}

trait GcmKey: AeadInPlace<NonceSize = aead::consts::U12> + KeyInit + Send + Sync + 'static {}
impl GcmKey for aes_gcm::Aes128Gcm {}
impl GcmKey for aes_gcm::Aes256Gcm {}

macro_rules! gcm12_impl {
    ($k:expr, $cipher:ty, $secrets:ident) => {
        impl Tls12AeadAlgorithm for Gcm12<$k> {
            fn encrypter(&self, key: AeadKey, iv: &[u8], explicit: &[u8]) -> Box<dyn MessageEncrypter> {
                Box::new(Gcm12Enc(<$cipher>::new_from_slice(key.as_ref()).expect("key length"), gcm12_iv(iv, explicit)))
            }
            fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
                let mut salt = [0u8; 4];
                salt.copy_from_slice(&iv[..4]);
                Box::new(Gcm12Dec(<$cipher>::new_from_slice(key.as_ref()).expect("key length"), salt))
            }
            fn key_block_shape(&self) -> KeyBlockShape {
                KeyBlockShape { enc_key_len: $k, fixed_iv_len: 4, explicit_nonce_len: GCM_EXPLICIT }
            }
            fn extract_keys(&self, key: AeadKey, iv: &[u8], explicit: &[u8]) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
                Ok(ConnectionTrafficSecrets::$secrets { key, iv: gcm12_iv(iv, explicit) })
            }
        }
    };
}

gcm12_impl!(16, aes_gcm::Aes128Gcm, Aes128Gcm);
gcm12_impl!(32, aes_gcm::Aes256Gcm, Aes256Gcm);

struct Gcm12Enc<A>(A, Iv);
struct Gcm12Dec<A>(A, [u8; 4]);

impl<A: GcmKey> MessageEncrypter for Gcm12Enc<A> {
    fn encrypt(&mut self, m: OutboundPlainMessage<'_>, seq: u64) -> Result<OutboundOpaqueMessage, Error> {
        let total = self.encrypted_payload_len(m.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total);
        let nonce = Nonce::new(&self.1, seq).0;
        let aad = make_tls12_aad(seq, m.typ, m.version, m.payload.len());
        payload.extend_from_slice(&nonce[4..]);
        payload.extend_from_chunks(&m.payload);
        let tag = self
            .0
            .encrypt_in_place_detached(&aead::Nonce::<A>::from(nonce), &aad, &mut payload.as_mut()[GCM_EXPLICIT..])
            .map_err(|_| Error::EncryptError)?;
        payload.extend_from_slice(&tag);
        Ok(OutboundOpaqueMessage::new(m.typ, m.version, payload))
    }
    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + GCM_EXPLICIT + TAG_LEN
    }
}

impl<A: GcmKey> MessageDecrypter for Gcm12Dec<A> {
    fn decrypt<'a>(&mut self, mut m: InboundOpaqueMessage<'a>, seq: u64) -> Result<InboundPlainMessage<'a>, Error> {
        let n = m.payload.len();
        if n < GCM_EXPLICIT + TAG_LEN {
            return Err(Error::DecryptError);
        }
        let plain = n - GCM_EXPLICIT - TAG_LEN;
        if plain > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..4].copy_from_slice(&self.1);
        nonce[4..].copy_from_slice(&m.payload[..GCM_EXPLICIT]);
        let aad = make_tls12_aad(seq, m.typ, m.version, plain);
        let (body, tag) = m.payload[GCM_EXPLICIT..].split_at_mut(plain);
        let tag = aead::Tag::<A>::clone_from_slice(tag);
        self.0.decrypt_in_place_detached(&aead::Nonce::<A>::from(nonce), &aad, body, &tag).map_err(|_| Error::DecryptError)?;
        Ok(m.into_plain_message_range(GCM_EXPLICIT..GCM_EXPLICIT + plain))
    }
}

/// ChaCha20-Poly1305 in TLS 1.2 (RFC 7905): a 12-byte IV from the key block XOR the sequence
/// number, nothing explicit in the record.
struct Chacha12;

impl Tls12AeadAlgorithm for Chacha12 {
    fn encrypter(&self, key: AeadKey, iv: &[u8], _explicit: &[u8]) -> Box<dyn MessageEncrypter> {
        Box::new(Chacha12Cipher(chacha20poly1305::ChaCha20Poly1305::new_from_slice(key.as_ref()).expect("key length"), Iv::copy(iv)))
    }
    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        Box::new(Chacha12Cipher(chacha20poly1305::ChaCha20Poly1305::new_from_slice(key.as_ref()).expect("key length"), Iv::copy(iv)))
    }
    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape { enc_key_len: 32, fixed_iv_len: NONCE_LEN, explicit_nonce_len: 0 }
    }
    fn extract_keys(&self, key: AeadKey, iv: &[u8], _explicit: &[u8]) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv: Iv::copy(iv) })
    }
}

struct Chacha12Cipher(chacha20poly1305::ChaCha20Poly1305, Iv);

impl MessageEncrypter for Chacha12Cipher {
    fn encrypt(&mut self, m: OutboundPlainMessage<'_>, seq: u64) -> Result<OutboundOpaqueMessage, Error> {
        let total = self.encrypted_payload_len(m.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total);
        let nonce = aead::Nonce::<chacha20poly1305::ChaCha20Poly1305>::from(Nonce::new(&self.1, seq).0);
        let aad = make_tls12_aad(seq, m.typ, m.version, m.payload.len());
        payload.extend_from_chunks(&m.payload);
        self.0.encrypt_in_place(&nonce, &aad, &mut EncBuf(&mut payload)).map_err(|_| Error::EncryptError)?;
        Ok(OutboundOpaqueMessage::new(m.typ, m.version, payload))
    }
    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + TAG_LEN
    }
}

impl MessageDecrypter for Chacha12Cipher {
    fn decrypt<'a>(&mut self, mut m: InboundOpaqueMessage<'a>, seq: u64) -> Result<InboundPlainMessage<'a>, Error> {
        let n = m.payload.len();
        if n < TAG_LEN {
            return Err(Error::DecryptError);
        }
        if n - TAG_LEN > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }
        let nonce = aead::Nonce::<chacha20poly1305::ChaCha20Poly1305>::from(Nonce::new(&self.1, seq).0);
        let aad = make_tls12_aad(seq, m.typ, m.version, n - TAG_LEN);
        self.0.decrypt_in_place(&nonce, &aad, &mut DecBuf(&mut m.payload)).map_err(|_| Error::DecryptError)?;
        Ok(m.into_plain_message())
    }
}

// --- key exchange

#[derive(Debug)]
struct X25519;

impl SupportedKxGroup for X25519 {
    fn start(&self) -> Result<Box<dyn rustls::crypto::ActiveKeyExchange>, Error> {
        let secret = x25519_dalek::EphemeralSecret::random_from_rng(spark_tls_spike::rng::Rng);
        let public = x25519_dalek::PublicKey::from(&secret);
        Ok(Box::new(X25519Kx { secret, public }))
    }
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

struct X25519Kx {
    secret: x25519_dalek::EphemeralSecret,
    public: x25519_dalek::PublicKey,
}

impl rustls::crypto::ActiveKeyExchange for X25519Kx {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<rustls::crypto::SharedSecret, Error> {
        let peer: [u8; 32] = peer.try_into().map_err(|_| Error::from(rustls::PeerMisbehaved::InvalidKeyShare))?;
        let shared = self.secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer));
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

#[derive(Debug)]
struct Secp256r1;

impl SupportedKxGroup for Secp256r1 {
    fn start(&self) -> Result<Box<dyn rustls::crypto::ActiveKeyExchange>, Error> {
        let secret = p256::ecdh::EphemeralSecret::random(&mut spark_tls_spike::rng::Rng);
        let public = p256::EncodedPoint::from(secret.public_key()).as_bytes().to_vec();
        Ok(Box::new(P256Kx { secret, public }))
    }
    fn name(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

struct P256Kx {
    secret: p256::ecdh::EphemeralSecret,
    public: Vec<u8>,
}

impl rustls::crypto::ActiveKeyExchange for P256Kx {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<rustls::crypto::SharedSecret, Error> {
        let peer = p256::PublicKey::from_sec1_bytes(peer).map_err(|_| Error::from(rustls::PeerMisbehaved::InvalidKeyShare))?;
        let shared = self.secret.diffie_hellman(&peer);
        Ok(rustls::crypto::SharedSecret::from(&shared.raw_secret_bytes()[..]))
    }
    fn pub_key(&self) -> &[u8] {
        &self.public
    }
    fn group(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

// --- signature verification (certificates and the server's handshake signature)

#[derive(Debug)]
struct Ecdsa {
    curve: Curve,
    hash: Hash,
}

#[derive(Debug, Clone, Copy)]
enum Curve {
    P256,
    P384,
}

#[derive(Debug, Clone, Copy)]
enum Hash {
    S256,
    S384,
    S512,
}

fn digest(h: Hash, m: &[u8]) -> Vec<u8> {
    match h {
        Hash::S256 => sha2::Sha256::digest(m).to_vec(),
        Hash::S384 => sha2::Sha384::digest(m).to_vec(),
        Hash::S512 => sha2::Sha512::digest(m).to_vec(),
    }
}

static ECDSA_P256_SHA256: Ecdsa = Ecdsa { curve: Curve::P256, hash: Hash::S256 };
static ECDSA_P256_SHA384: Ecdsa = Ecdsa { curve: Curve::P256, hash: Hash::S384 };
static ECDSA_P384_SHA384: Ecdsa = Ecdsa { curve: Curve::P384, hash: Hash::S384 };
static ECDSA_P384_SHA256: Ecdsa = Ecdsa { curve: Curve::P384, hash: Hash::S256 };

impl SignatureVerificationAlgorithm for Ecdsa {
    fn verify_signature(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        use p256::ecdsa::signature::hazmat::PrehashVerifier;
        let pre = digest(self.hash, message);
        match self.curve {
            Curve::P256 => {
                let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
                let sig = p256::ecdsa::Signature::from_der(signature).map_err(|_| InvalidSignature)?;
                key.verify_prehash(&pre, &sig).map_err(|_| InvalidSignature)
            }
            Curve::P384 => {
                let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
                let sig = p384::ecdsa::Signature::from_der(signature).map_err(|_| InvalidSignature)?;
                key.verify_prehash(&pre, &sig).map_err(|_| InvalidSignature)
            }
        }
    }
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        match self.curve {
            Curve::P256 => alg_id::ECDSA_P256,
            Curve::P384 => alg_id::ECDSA_P384,
        }
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        match self.hash {
            Hash::S256 => alg_id::ECDSA_SHA256,
            Hash::S384 => alg_id::ECDSA_SHA384,
            Hash::S512 => alg_id::ECDSA_SHA512,
        }
    }
}

#[derive(Debug)]
struct Rsa {
    pss: bool,
    hash: Hash,
}

static RSA_PSS_256: Rsa = Rsa { pss: true, hash: Hash::S256 };
static RSA_PSS_384: Rsa = Rsa { pss: true, hash: Hash::S384 };
static RSA_PSS_512: Rsa = Rsa { pss: true, hash: Hash::S512 };
static RSA_PKCS1_256: Rsa = Rsa { pss: false, hash: Hash::S256 };
static RSA_PKCS1_384: Rsa = Rsa { pss: false, hash: Hash::S384 };
static RSA_PKCS1_512: Rsa = Rsa { pss: false, hash: Hash::S512 };

/// RSA keys we accept: 2048…4096 bits, as webpki's own providers do (the `rsa` crate refuses
/// more than 4096 bits itself).
const RSA_MIN_BYTES: usize = 2048 / 8;

impl SignatureVerificationAlgorithm for Rsa {
    fn verify_signature(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        use rsa::pkcs1::DecodeRsaPublicKey;
        use rsa::traits::PublicKeyParts;
        let key = rsa::RsaPublicKey::from_pkcs1_der(public_key).map_err(|_| InvalidSignature)?;
        if key.size() < RSA_MIN_BYTES {
            return Err(InvalidSignature);
        }
        let pre = digest(self.hash, message);
        let r = if self.pss {
            let scheme = match self.hash {
                Hash::S256 => rsa::Pss::new::<sha2::Sha256>(),
                Hash::S384 => rsa::Pss::new::<sha2::Sha384>(),
                Hash::S512 => rsa::Pss::new::<sha2::Sha512>(),
            };
            key.verify(scheme, &pre, signature)
        } else {
            let scheme = match self.hash {
                Hash::S256 => rsa::Pkcs1v15Sign::new::<sha2::Sha256>(),
                Hash::S384 => rsa::Pkcs1v15Sign::new::<sha2::Sha384>(),
                Hash::S512 => rsa::Pkcs1v15Sign::new::<sha2::Sha512>(),
            };
            key.verify(scheme, &pre, signature)
        };
        r.map_err(|_| InvalidSignature)
    }
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_ENCRYPTION
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        match (self.pss, self.hash) {
            (true, Hash::S256) => alg_id::RSA_PSS_SHA256,
            (true, Hash::S384) => alg_id::RSA_PSS_SHA384,
            (true, Hash::S512) => alg_id::RSA_PSS_SHA512,
            (false, Hash::S256) => alg_id::RSA_PKCS1_SHA256,
            (false, Hash::S384) => alg_id::RSA_PKCS1_SHA384,
            (false, Hash::S512) => alg_id::RSA_PKCS1_SHA512,
        }
    }
}
