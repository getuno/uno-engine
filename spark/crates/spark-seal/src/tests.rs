// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use alloc::vec;
use hpke::aead::ChaCha20Poly1305 as HAead;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};

type HKem = X25519HkdfSha256;

/// TESTS ONLY: not random (splitmix64) — rust-hpke's ephemeral keys in these tests.
struct TestRng(u64);
impl rand_core::RngCore for TestRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn fill_bytes(&mut self, d: &mut [u8]) {
        for c in d.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            c.copy_from_slice(&v[..c.len()]);
        }
    }
    fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(d);
        Ok(())
    }
}
impl rand_core::CryptoRng for TestRng {}

fn bundle() -> Bundle {
    Bundle { items: vec![Item { name: "TG_TOKEN".into(), value: b"123:abc".to_vec(), hosts: vec!["api.telegram.org".into()], readable: false }] }
}

#[test]
fn the_keys_are_rfc_9180_derive_keypair_as_rust_hpke_derives_them() {
    for i in 0..20u8 {
        let ikm = [i; 32];
        let (_, pk) = HKem::derive_keypair(&ikm);
        assert_eq!(NodeKey::from_ikm(&ikm).public()[..], pk.to_bytes()[..], "{i}");
    }
}

#[test]
fn what_rust_hpke_seals_opens_here_and_what_is_sealed_here_opens_there() {
    let ikm = [9u8; 32];
    let k = NodeKey::from_ikm(&ikm);
    let (sk_h, pk_h) = HKem::derive_keypair(&ikm);
    let mut rng = TestRng(5);
    for (deploy, msg) in [(1u64, &b""[..]), (42, b"hello"), (u64::MAX, &[0xa5u8; 5000][..])] {
        let a = aad(deploy, &k.public());
        // rust-hpke seals → we open
        let (enc, ct) = hpke::single_shot_seal::<HAead, HkdfSha256, HKem, _>(&OpModeS::Base, &pk_h, INFO, msg, &a, &mut rng).unwrap();
        let mut s = enc.to_bytes().to_vec();
        s.extend_from_slice(&ct);
        assert_eq!(k.open_raw(deploy, &s).as_deref(), Some(msg));
        // we seal → rust-hpke opens
        let ours = seal_raw(&k.public(), deploy, msg, &[deploy as u8; 32]).unwrap();
        let enc = <HKem as hpke::Kem>::EncappedKey::from_bytes(&ours[..ENC_LEN]).unwrap();
        let back = hpke::single_shot_open::<HAead, HkdfSha256, HKem>(&OpModeR::Base, &sk_h, &enc, INFO, &ours[ENC_LEN..], &a).unwrap();
        assert_eq!(back, msg);
    }
}

#[test]
fn a_bundle_opens_only_on_its_node_for_its_deploy_and_unchanged() {
    let k = NodeKey::from_ikm(&[7; 32]);
    let s = seal(&k.public(), 42, &bundle(), &[1; 32]).unwrap();
    assert_eq!(k.open(42, &s), Some(bundle()));
    assert_eq!(k.open(43, &s), None);
    assert_eq!(NodeKey::from_ikm(&[8; 32]).open(42, &s), None);
    for i in [0, ENC_LEN, s.len() - 1] {
        let mut t = s.clone();
        t[i] ^= 1;
        assert_eq!(k.open(42, &t), None, "{i}");
    }
    assert_eq!(k.open(42, &s[..s.len() - 1]), None);
    assert_eq!(k.open(42, &s[..10]), None);
    assert!(!s.windows(7).any(|w| w == b"123:abc"));
    // a fresh ephemeral key, a different seal
    assert_ne!(seal(&k.public(), 42, &bundle(), &[2; 32]).unwrap(), s);
    // a low-order point is not a key (RFC 9180 7.1.4), and an all-zero enc does not open
    assert_eq!(seal(&[0; 32], 1, &bundle(), &[1; 32]), None);
    let mut z = vec![0u8; ENC_LEN + TAG_LEN + 4];
    z[ENC_LEN] = 1;
    assert_eq!(k.open_raw(1, &z), None);
    // too large
    assert_eq!(seal_raw(&k.public(), 1, &vec![0; SEALED_MAX], &[1; 32]), None);
}
