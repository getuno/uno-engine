// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The control channel (docs/CONTROL_CHANNEL.md): the `KK` handshake, the listener that speaks both
//! handshakes, and the stream multiplexer.

use super::accept::{Accept, Budget, Hello2, Proto, accept, hello2_parse};
use super::kk::{self, StaticKey};
use super::mux::{self, Config, Event, Mux, Read, Role, StreamError, service};
use super::*;
use alloc::collections::BTreeMap;
use alloc::vec;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut b = [0u8; N];
        for x in b.iter_mut() {
            *x = self.next() as u8;
        }
        b
    }
    fn vec(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        for c in v.chunks_mut(8) {
            c.copy_from_slice(&self.next().to_le_bytes()[..c.len()]);
        }
        v
    }
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

const PSK: [u8; 32] = [0x42; 32];
const BOOT: [u8; 8] = *b"boot0007";

/// The gateway's and the node's keys of a test.
fn keys(rng: &mut Rng) -> (StaticKey, StaticKey) {
    (StaticKey::from_secret(rng.bytes()), StaticKey::from_secret(rng.bytes()))
}

fn kk_pair(rng: &mut Rng, gw: &StaticKey, node: &StaticKey) -> (Session, Session, [u8; MSG1_LEN], [u8; MSG2_LEN]) {
    let (init, m1) = kk::Initiator::new(gw, node.public(), rng.bytes(), &kk::hello1(FEAT_MUX, kk::LINE_CONTROL)).unwrap();
    let hello = *b"bootid00\x01\0\0\0\0\0\0\0";
    let (resp, m2, slot) = kk::respond(node, &[*gw.public()], &m1, rng.bytes(), |_, h1| {
        assert_eq!(h1, &kk::hello1(FEAT_MUX, kk::LINE_CONTROL));
        Some(hello)
    })
    .unwrap();
    assert_eq!(slot, 0);
    let (ini, h) = init.finish(&m2).unwrap();
    assert_eq!(h, hello);
    (ini, resp, m1, m2)
}

fn snow_kk<'a>(local: &'a [u8; 32], remote: &'a [u8; 32]) -> snow::Builder<'a> {
    let params: snow::params::NoiseParams = core::str::from_utf8(kk::PROTOCOL).unwrap().parse().unwrap();
    snow::Builder::new(params).local_private_key(local).remote_public_key(remote).prologue(kk::PROLOGUE)
}

// ====================================================================== the KK handshake

/// The published test vector for exactly this protocol name: the cacophony set, entry
/// "Noise_KK_25519_ChaChaPoly_SHA256" (the copy shipped with snow 0.9.6, tests/vectors/cacophony.txt,
/// sha256 3bde7c09a6f349ee11c825c50fcc02649f8f02a47c857a459206b357f9386cae). The vector has its own
/// prologue and payload lengths, so the handshake steps are spelled out here on the crate's own
/// `Symmetric`, `dh` and `public` (the order of steps in `kk::Initiator` / `kk::respond` is what the
/// tests against snow check); the transport messages go through `Session::seal` / `open`.
#[test]
fn the_published_kk_vector() {
    let prologue = unhex("4a6f686e2047616c74");
    let is: [u8; 32] = unhex("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1").try_into().unwrap();
    let ie: [u8; 32] = unhex("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a").try_into().unwrap();
    let irs: [u8; 32] = unhex("31e0303fd6418d2f8c0e78b91f22e8caed0fbe48656dcf4767e4834f701b8f62").try_into().unwrap();
    let rs: [u8; 32] = unhex("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893").try_into().unwrap();
    let re: [u8; 32] = unhex("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b").try_into().unwrap();
    let rrs: [u8; 32] = unhex("6bc3822a2aa7f4e6981d6538692b3cdf3e6df9eea6ed269eb41d93c22757b75a").try_into().unwrap();
    let hash = unhex("24c6b51ecb76277140ca018b5985bc9f03de321dae2d34dcae433dafef0131d9");
    let msgs: [(&str, &str); 6] = [
        (
            "4c756477696720766f6e204d69736573",
            "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79440177015efc1fe7a37c629af7120a96274e6ab7afcc9261901d0e09ae32a5bb96",
        ),
        (
            "4d757272617920526f746862617264",
            "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843b274d3429adc47ca093ba63ef90f8da89fda108db471dccfa4894aa7b00003",
        ),
        ("462e20412e20486179656b", "966b05bc69ec01b8454d3160a214e6f24a3d884eb31ec2408af63f"),
        ("4361726c204d656e676572", "0ad887fba4f611bbb4afe44ba3556b8164332ca7d5934634d63d80"),
        ("4a65616e2d426170746973746520536179", "012b28ae646ae7830e2c5472cb023eab071c1db3d8413ec69b513b83832f974c2d"),
        ("457567656e2042f6686d20766f6e2042617765726b", "bb3e6a48160d9c5971d37f975727294e0d868342db31832e54d07191ab0ca3c3703b5ed3d9"),
    ];
    // The vector's keys are a pair each way.
    assert_eq!(public(&is), rrs);
    assert_eq!(public(&rs), irs);

    // The initiator writes message 1: -> e, es, ss.
    let mut i = Symmetric::with(kk::PROTOCOL, &prologue);
    i.mix_hash(&public(&is));
    i.mix_hash(&irs);
    i.mix_hash(&public(&ie));
    i.mix_key(&dh(&ie, &irs).unwrap());
    i.mix_key(&dh(&is, &irs).unwrap());
    let p0 = unhex(msgs[0].0);
    let mut m1 = public(&ie).to_vec();
    m1.resize(32 + p0.len() + TAG_LEN, 0);
    i.encrypt_and_hash(&p0, &mut m1[32..]).unwrap();
    assert_eq!(m1, unhex(msgs[0].1), "message 1");

    // The responder reads it and writes message 2: <- e, ee, se.
    let mut r = Symmetric::with(kk::PROTOCOL, &prologue);
    r.mix_hash(&rrs);
    r.mix_hash(&public(&rs));
    let ire: [u8; 32] = m1[..32].try_into().unwrap();
    r.mix_hash(&ire);
    r.mix_key(&dh(&rs, &ire).unwrap());
    r.mix_key(&dh(&rs, &rrs).unwrap());
    let mut got = vec![0u8; p0.len()];
    r.decrypt_and_hash(&m1[32..], &mut got).unwrap();
    assert_eq!(got, p0);
    r.mix_hash(&public(&re));
    r.mix_key(&dh(&re, &ire).unwrap());
    r.mix_key(&dh(&re, &rrs).unwrap());
    let p1 = unhex(msgs[1].0);
    let mut m2 = public(&re).to_vec();
    m2.resize(32 + p1.len() + TAG_LEN, 0);
    r.encrypt_and_hash(&p1, &mut m2[32..]).unwrap();
    assert_eq!(m2, unhex(msgs[1].1), "message 2");

    // The initiator reads message 2.
    let rre: [u8; 32] = m2[..32].try_into().unwrap();
    i.mix_hash(&rre);
    i.mix_key(&dh(&ie, &rre).unwrap());
    i.mix_key(&dh(&is, &rre).unwrap());
    let mut got = vec![0u8; p1.len()];
    i.decrypt_and_hash(&m2[32..], &mut got).unwrap();
    assert_eq!(got, p1);
    assert_eq!(i.h.to_vec(), hash, "handshake hash (initiator)");
    assert_eq!(r.h.to_vec(), hash, "handshake hash (responder)");

    // Transport messages: the vector's ciphertexts are raw Noise messages; a record of ours is the
    // same bytes behind the 2-byte length, its first plaintext byte being the kind.
    let (i2r, r2i) = i.split();
    let mut ini = Session { tx_k: i2r, tx_n: 0, rx_k: r2i, rx_n: 0 };
    let mut resp = Session { tx_k: r2i, tx_n: 0, rx_k: i2r, rx_n: 0 };
    for (n, (plain, cipher)) in msgs[2..].iter().enumerate() {
        let (plain, cipher) = (unhex(plain), unhex(cipher));
        let (tx, rx) = if n % 2 == 0 { (&mut ini, &mut resp) } else { (&mut resp, &mut ini) };
        let mut rec = Vec::new();
        tx.seal(plain[0], &plain[1..], &mut rec).unwrap();
        assert_eq!(&rec[2..], &cipher[..], "transport message {n}");
        let (kind, data) = rx.open(&mut rec[2..]).unwrap();
        assert_eq!((kind, data), (plain[0], &plain[1..]));
    }
}

#[test]
fn kk_handshake_and_records_against_snow_as_responder() {
    let mut rng = Rng(0x0101_0202_0303_0404);
    let (gw_secret, node_secret): ([u8; 32], [u8; 32]) = (rng.bytes(), rng.bytes());
    let (gw, node) = (StaticKey::from_secret(gw_secret), StaticKey::from_secret(node_secret));
    let mut theirs = snow_kk(&node_secret, gw.public()).build_responder().unwrap();
    let hello1 = kk::hello1(FEAT_MUX, kk::LINE_CONTROL);
    let (init, m1) = kk::Initiator::new(&gw, node.public(), rng.bytes(), &hello1).unwrap();
    let mut buf = [0u8; 65535];
    let n = theirs.read_message(&m1, &mut buf).unwrap();
    assert_eq!(&buf[..n], &hello1);
    let hello = *b"0123456789abcdef";
    let mut m2 = [0u8; MSG2_LEN];
    assert_eq!(theirs.write_message(&hello, &mut m2).unwrap(), MSG2_LEN);
    let (mut ours, h) = init.finish(&m2).unwrap();
    assert_eq!(h, hello);
    let mut theirs = theirs.into_transport_mode().unwrap();
    for i in 0..200usize {
        let n = if i == 0 { 0 } else if i == 1 { MAX_DATA } else { rng.below(3000) };
        let data = rng.vec(n);
        let mut rec = Vec::new();
        ours.seal(REC_MUX, &data, &mut rec).unwrap();
        let n = theirs.read_message(&rec[2..], &mut buf).unwrap();
        assert_eq!((buf[0], &buf[1..n]), (REC_MUX, &data[..]));
        let mut plain = vec![REC_PONG];
        plain.extend_from_slice(&data);
        let n = theirs.write_message(&plain, &mut buf).unwrap();
        assert_eq!(ours.open(&mut buf[..n]).unwrap(), (REC_PONG, &data[..]));
    }
}

#[test]
fn kk_handshake_and_records_against_snow_as_initiator() {
    let mut rng = Rng(0x0505_0606_0707_0808);
    let (gw_secret, node_secret): ([u8; 32], [u8; 32]) = (rng.bytes(), rng.bytes());
    let (gw, node) = (StaticKey::from_secret(gw_secret), StaticKey::from_secret(node_secret));
    let mut theirs = snow_kk(&gw_secret, node.public()).build_initiator().unwrap();
    let hello1 = kk::hello1(0, kk::LINE_DATA);
    let mut m1 = [0u8; MSG1_LEN];
    assert_eq!(theirs.write_message(&hello1, &mut m1).unwrap(), MSG1_LEN);
    let hello = *b"fedcba9876543210";
    // The gateway's key is the second of the two the node accepts.
    let other = StaticKey::from_secret(rng.bytes());
    let (mut ours, m2, slot) = kk::respond(&node, &[*other.public(), *gw.public()], &m1, rng.bytes(), |slot, h1| {
        assert_eq!((slot, h1), (1, &hello1));
        Some(hello)
    })
    .unwrap();
    assert_eq!(slot, 1);
    let mut buf = [0u8; 65535];
    let n = theirs.read_message(&m2, &mut buf).unwrap();
    assert_eq!(&buf[..n], &hello);
    let mut theirs = theirs.into_transport_mode().unwrap();
    for _ in 0..100 {
        let n = rng.below(5000);
        let data = rng.vec(n);
        let mut plain = vec![REC_MUX];
        plain.extend_from_slice(&data);
        let n = theirs.write_message(&plain, &mut buf).unwrap();
        assert_eq!(ours.open(&mut buf[..n]).unwrap(), (REC_MUX, &data[..]));
        let mut rec = Vec::new();
        ours.seal(REC_PING, &data, &mut rec).unwrap();
        let n = theirs.read_message(&rec[2..], &mut buf).unwrap();
        assert_eq!((buf[0], &buf[1..n]), (REC_PING, &data[..]));
    }
    // A message 1 whose hello is not ours is refused although its keys are right.
    let mut theirs = snow_kk(&gw_secret, node.public()).build_initiator().unwrap();
    theirs.write_message(b"SPRKLNK1\0\0\0\0\0\0\0\0", &mut m1).unwrap();
    assert_eq!(kk::respond(&node, &[*gw.public()], &m1, rng.bytes(), |_, _| Some(hello)).err(), Some(Error::Format));
}

#[test]
fn kk_a_wrong_static_key_on_either_side_is_refused() {
    let mut rng = Rng(0x1357_9bdf_2468_ace0);
    let (gw, node) = keys(&mut rng);
    let stranger = StaticKey::from_secret(rng.bytes());
    let hello1 = kk::hello1(FEAT_MUX, kk::LINE_CONTROL);
    let answer = |_: usize, _: &[u8; HELLO_LEN]| Some([7u8; HELLO_LEN]);

    // A stranger who knows both public keys but holds neither secret: the node says nothing.
    let (_, m1) = kk::Initiator::new(&stranger, node.public(), rng.bytes(), &hello1).unwrap();
    assert_eq!(kk::respond(&node, &[*gw.public()], &m1, rng.bytes(), answer).err(), Some(Error::Auth));
    // The gateway's key is not among those this node accepts (a key that was rotated out).
    let (_, m1) = kk::Initiator::new(&gw, node.public(), rng.bytes(), &hello1).unwrap();
    assert_eq!(kk::respond(&node, &[*stranger.public()], &m1, rng.bytes(), answer).err(), Some(Error::Auth));
    assert_eq!(kk::respond(&node, &[], &m1, rng.bytes(), answer).err(), Some(Error::Auth));
    // The gateway dialled another node's key: this node cannot read message 1.
    let (_, m1) = kk::Initiator::new(&gw, stranger.public(), rng.bytes(), &hello1).unwrap();
    assert_eq!(kk::respond(&node, &[*gw.public()], &m1, rng.bytes(), answer).err(), Some(Error::Auth));
    // Something that answers in the node's place without the node's secret does not get a session
    // with the gateway: a well-formed message 2 made with another key is refused.
    let (init, _) = kk::Initiator::new(&gw, node.public(), rng.bytes(), &hello1).unwrap();
    let (_, to_stranger) = kk::Initiator::new(&gw, stranger.public(), rng.bytes(), &hello1).unwrap();
    let (_, m2, _) = kk::respond(&stranger, &[*gw.public()], &to_stranger, rng.bytes(), answer).unwrap();
    assert_eq!(init.finish(&m2).err(), Some(Error::Auth));
    // With the old shared key in the node's place: the same.
    let (init, _) = kk::Initiator::new(&gw, node.public(), rng.bytes(), &hello1).unwrap();
    let (_, m1_old) = Initiator::new(&PSK, rng.bytes()).unwrap();
    let (_, m2) = respond(&PSK, &m1_old, rng.bytes(), &[0; HELLO_LEN]).unwrap();
    assert_eq!(init.finish(&m2).err(), Some(Error::Auth));
    // A low-order point as the peer's key or ephemeral is refused, not multiplied into zeros.
    assert!(kk::Initiator::new(&gw, &[0; 32], rng.bytes(), &hello1).is_err());
    let (init, _) = kk::Initiator::new(&gw, node.public(), rng.bytes(), &hello1).unwrap();
    assert_eq!(init.finish(&[0; MSG2_LEN]).err(), Some(Error::Auth));
    assert_eq!(kk::respond(&node, &[*gw.public()], &[0; MSG1_LEN], rng.bytes(), answer).err(), Some(Error::Auth));
}

#[test]
fn kk_every_flipped_bit_of_the_handshake_is_refused() {
    let mut rng = Rng(0xfeed_f00d_dead_beef);
    let (gw, node) = keys(&mut rng);
    let (ie, re): ([u8; 32], [u8; 32]) = (rng.bytes(), rng.bytes());
    let hello1 = kk::hello1(FEAT_MUX, kk::LINE_CONTROL);
    let (_, m1) = kk::Initiator::new(&gw, node.public(), ie, &hello1).unwrap();
    let (_, m2, _) = kk::respond(&node, &[*gw.public()], &m1, re, |_, _| Some([9; HELLO_LEN])).unwrap();
    for bit in 0..MSG1_LEN * 8 {
        let mut bad = m1;
        bad[bit / 8] ^= 1 << (bit % 8);
        assert!(kk::respond(&node, &[*gw.public()], &bad, re, |_, _| Some([9; HELLO_LEN])).is_err(), "message 1, bit {bit}");
    }
    for bit in 0..MSG2_LEN * 8 {
        let (init, _) = kk::Initiator::new(&gw, node.public(), ie, &hello1).unwrap();
        let mut bad = m2;
        bad[bit / 8] ^= 1 << (bit % 8);
        assert!(init.finish(&bad).is_err(), "message 2, bit {bit}");
    }
}

#[test]
fn kk_a_replayed_handshake_gets_no_session_and_records_are_bound_to_theirs() {
    let mut rng = Rng(0x0bad_cafe_0bad_cafe);
    let (gw, node) = keys(&mut rng);
    let (mut ini, mut resp, m1, _) = kk_pair(&mut rng, &gw, &node);

    // The gateway's first record, as recorded on the wire.
    let mut first = Vec::new();
    ini.seal(REC_PING, &1u64.to_le_bytes(), &mut first).unwrap();
    let mut copy = first.clone();
    assert_eq!(resp.open(&mut copy[2..]).unwrap().0, REC_PING);

    // Message 1 replayed: the node answers (it cannot know yet) with a new ephemeral, so the
    // session keys differ — the recorded first record does not open, and the replayer, who has
    // no key, can make no other. The connection never becomes a session.
    let (mut replayed, _, _) = kk::respond(&node, &[*gw.public()], &m1, rng.bytes(), |_, _| Some([0; HELLO_LEN])).unwrap();
    let mut copy = first.clone();
    assert_eq!(replayed.open(&mut copy[2..]).err(), Some(Error::Auth));

    // Records: replayed, reordered, dropped, changed, from the other direction — all refused.
    let mut recs: Vec<Vec<u8>> = (0..4u8)
        .map(|i| {
            let mut r = Vec::new();
            ini.seal(REC_MUX, &[i; 40], &mut r).unwrap();
            r
        })
        .collect();
    let mut again = first.clone();
    assert_eq!(resp.open(&mut again[2..]).err(), Some(Error::Auth), "a replayed record");
    let mut out_of_order = recs[1].clone();
    assert_eq!(resp.open(&mut out_of_order[2..]).err(), Some(Error::Auth), "a record ahead of its turn");
    // A failed open consumes nothing: the record whose turn it is still opens.
    assert_eq!(resp.open(&mut recs[0][2..]).unwrap(), (REC_MUX, &[0u8; 40][..]));
    let mut changed = recs[1].clone();
    changed[10] ^= 0x80;
    assert_eq!(resp.open(&mut changed[2..]).err(), Some(Error::Auth), "a changed record");
    assert_eq!(resp.open(&mut recs[1][2..]).unwrap(), (REC_MUX, &[1u8; 40][..]));
    assert_eq!(resp.open(&mut recs[3][2..]).err(), Some(Error::Auth), "a record after a dropped one");
    let mut back = Vec::new();
    resp.seal(REC_MUX, b"from the node", &mut back).unwrap();
    assert_eq!(resp.open(&mut back.clone()[2..]).err(), Some(Error::Auth), "a record reflected to its sender");
    assert_eq!(ini.open(&mut back[2..]).unwrap(), (REC_MUX, &b"from the node"[..]));
}

// ====================================================================== both handshakes at one listener

fn listener<'a>(node: &'a StaticKey, gws: &'a [[u8; 32]], psk: Option<&'a [u8; 32]>) -> Accept<'a> {
    Accept { kk: Some((node, gws)), psk, line: kk::LINE_CONTROL, features: FEAT_MUX, boot_id: BOOT }
}

#[test]
fn a_listener_with_both_keys_serves_the_old_gateway_and_the_new_one() {
    let mut rng = Rng(0x2222_4444_6666_8888);
    let (gw, node) = keys(&mut rng);
    let gws = [*gw.public()];
    let both = listener(&node, &gws, Some(&PSK));

    // A gateway from before the control channel: NNpsk0, nothing offered. It gets the link it
    // always had — the boot id, no features — and its records flow as before.
    let (init, m1) = Initiator::new(&PSK, rng.bytes()).unwrap();
    let a = accept(&both, &m1, &rng.bytes(), || true).unwrap();
    assert_eq!((a.proto, a.features), (Proto::Nnpsk0, 0));
    let (mut old_gw, hello) = init.finish(&a.msg2).unwrap();
    assert_eq!(hello, *b"boot0007\0\0\0\0\0\0\0\0");
    let mut node_side = a.session;
    let mut rec = Vec::new();
    old_gw.seal(REC_PING, &[1; 8], &mut rec).unwrap();
    assert_eq!(node_side.open(&mut rec[2..]).unwrap(), (REC_PING, &[1u8; 8][..]));
    rec.clear();
    node_side.seal(REC_DATA, b"SPRKSYS frames as ever", &mut rec).unwrap();
    assert_eq!(old_gw.open(&mut rec[2..]).unwrap(), (REC_DATA, &b"SPRKSYS frames as ever"[..]));

    // The same, made by an independent implementation of NNpsk0.
    let params: snow::params::NoiseParams = core::str::from_utf8(PROTOCOL).unwrap().parse().unwrap();
    let mut theirs = snow::Builder::new(params).psk(0, &PSK).prologue(PROLOGUE).build_initiator().unwrap();
    let mut m1 = [0u8; MSG1_LEN];
    theirs.write_message(b"SPRKLNK1\0\0\0\0\0\0\0\0", &mut m1).unwrap();
    let a = accept(&both, &m1, &rng.bytes(), || true).unwrap();
    assert_eq!(a.proto, Proto::Nnpsk0);
    let mut buf = [0u8; 64];
    let n = theirs.read_message(&a.msg2, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"boot0007\0\0\0\0\0\0\0\0");

    // A new gateway that still has only the shared key may offer the multiplexer over it.
    let (init, m1) = Initiator::with_features(&PSK, rng.bytes(), FEAT_MUX).unwrap();
    let a = accept(&both, &m1, &rng.bytes(), || true).unwrap();
    assert_eq!((a.proto, a.features), (Proto::Nnpsk0, FEAT_MUX));
    let (_, hello) = init.finish(&a.msg2).unwrap();
    assert_eq!(hello2_parse(&hello, FEAT_MUX).features, FEAT_MUX);

    // The new gateway: KK.
    let (init, m1) = kk::Initiator::new(&gw, node.public(), rng.bytes(), &kk::hello1(FEAT_MUX, kk::LINE_CONTROL)).unwrap();
    let a = accept(&both, &m1, &rng.bytes(), || true).unwrap();
    assert_eq!((a.proto, a.features), (Proto::Kk { key: 0 }, FEAT_MUX));
    let (mut new_gw, hello) = init.finish(&a.msg2).unwrap();
    let h = hello2_parse(&hello, FEAT_MUX);
    assert_eq!((h.boot_id, h.features, h.key_slot, hello[kk::HELLO_LINE]), (BOOT, FEAT_MUX, 0, kk::LINE_CONTROL));
    let mut node_side = a.session;
    let mut rec = Vec::new();
    new_gw.seal(REC_MUX, b"frame", &mut rec).unwrap();
    assert_eq!(node_side.open(&mut rec[2..]).unwrap(), (REC_MUX, &b"frame"[..]));

    // A new gateway against an old node (the plain NNpsk0 responder): KK gets no answer at all;
    // the shared key does, and the old node's hello turns the offered multiplexer down.
    let (_, m1) = kk::Initiator::new(&gw, node.public(), rng.bytes(), &kk::hello1(FEAT_MUX, kk::LINE_CONTROL)).unwrap();
    assert!(respond(&PSK, &m1, rng.bytes(), b"boot0007\0\0\0\0\0\0\0\0").is_err());
    let (init, m1) = Initiator::with_features(&PSK, rng.bytes(), FEAT_MUX).unwrap();
    let (_, m2) = respond(&PSK, &m1, rng.bytes(), b"boot0007\0\0\0\0\0\0\0\0").unwrap();
    let (_, hello) = init.finish(&m2).unwrap();
    assert_eq!(hello2_parse(&hello, FEAT_MUX), Hello2 { boot_id: BOOT, features: 0, key_slot: 0 });
}

#[test]
fn a_listener_takes_only_what_it_was_given_keys_for() {
    let mut rng = Rng(0x9999_aaaa_bbbb_cccc);
    let (gw, node) = keys(&mut rng);
    let next = StaticKey::from_secret(rng.bytes());
    let gws = [*gw.public(), *next.public()];
    let hello1 = kk::hello1(FEAT_MUX, kk::LINE_CONTROL);
    let (_, old_m1) = Initiator::new(&PSK, rng.bytes()).unwrap();
    let (_, new_m1) = kk::Initiator::new(&gw, node.public(), rng.bytes(), &hello1).unwrap();

    // The shared key removed from the image (the last step of the rollout): the old gateway is out.
    let kk_only = listener(&node, &gws, None);
    assert_eq!(accept(&kk_only, &old_m1, &rng.bytes(), || true).err(), Some(Error::Auth));
    assert!(accept(&kk_only, &new_m1, &rng.bytes(), || true).is_ok());
    // An image from before the keys: KK is not answered.
    let psk_only = Accept { kk: None, psk: Some(&PSK), line: kk::LINE_CONTROL, features: FEAT_MUX, boot_id: BOOT };
    assert_eq!(accept(&psk_only, &new_m1, &rng.bytes(), || true).err(), Some(Error::Auth));
    assert!(accept(&psk_only, &old_m1, &rng.bytes(), || true).is_ok());
    // Another shared key, garbage, and a listener that has spent its KK attempts for now.
    let both = listener(&node, &gws, Some(&PSK));
    let (_, foreign) = Initiator::new(&[0x43; 32], rng.bytes()).unwrap();
    assert_eq!(accept(&both, &foreign, &rng.bytes(), || true).err(), Some(Error::Auth));
    assert_eq!(accept(&both, &rng.bytes(), &rng.bytes(), || true).err(), Some(Error::Auth));
    // A listener that limits its Diffie-Hellmans: the KK attempt can be skipped, and is only
    // asked for when the shared key has not answered.
    assert_eq!(accept(&both, &new_m1, &rng.bytes(), || false).err(), Some(Error::Exhausted));
    assert!(accept(&both, &old_m1, &rng.bytes(), || panic!("not asked: the shared key answered")).is_ok(), "the cheap handshake is always tried");
    // The broker's budget: so many KK attempts in a second, strangers' and the gateway's alike;
    // the shared key's handshake takes none of it, and the next second starts afresh.
    let mut budget = Budget::new(3);
    let mut tried = |m1: &[u8; MSG1_LEN], now: u64, rng: &mut Rng| accept(&both, m1, &rng.bytes(), || budget.take(now)).map(|a| a.proto);
    for now in [5000, 5001, 5400] {
        assert_eq!(tried(&rng.bytes(), now, &mut rng), Err(Error::Auth), "a stranger's message, tried and refused");
    }
    assert_eq!(tried(&new_m1, 5999, &mut rng), Err(Error::Exhausted), "the fourth attempt of the second is not made");
    assert_eq!(tried(&rng.bytes(), 5999, &mut rng), Err(Error::Exhausted));
    assert_eq!(tried(&old_m1, 5999, &mut rng), Ok(Proto::Nnpsk0), "the shared key is tried whatever the budget");
    assert_eq!(tried(&new_m1, 6000, &mut rng), Ok(Proto::Kk { key: 0 }), "a second after the first attempt counted");
    assert_eq!(tried(&old_m1, 6001, &mut rng), Ok(Proto::Nnpsk0));
    assert_eq!(tried(&new_m1, 6002, &mut rng), Ok(Proto::Kk { key: 0 }));
    assert_eq!(tried(&new_m1, 6003, &mut rng), Ok(Proto::Kk { key: 0 }));
    assert_eq!(tried(&new_m1, 6999, &mut rng), Err(Error::Exhausted), "three were made since 6000");
    assert_eq!(tried(&new_m1, 60_000, &mut rng), Ok(Proto::Kk { key: 0 }));

    // Strangers who use the attempts up do not shut out the address a session was last made
    // from: it has attempts of its own (and anybody's, while there are any). Before any session
    // nobody is known — that is what `peer=` is for.
    let mut budget = Budget::with_reserve(3, 2);
    let (gw_addr, stranger) = ([10, 0, 0, 1], [203, 0, 113, 9]);
    let tried = |m1: &[u8; MSG1_LEN], now: u64, from: [u8; 4], budget: &mut Budget, rng: &mut Rng| accept(&both, m1, &rng.bytes(), || budget.take_from(now, from)).map(|a| a.proto);
    for _ in 0..3 {
        assert_eq!(tried(&rng.bytes(), 1000, stranger, &mut budget, &mut rng), Err(Error::Auth));
    }
    assert_eq!(tried(&new_m1, 1001, gw_addr, &mut budget, &mut rng), Err(Error::Exhausted), "nobody is known yet: the gateway is shut out with the rest");
    assert_eq!(tried(&new_m1, 2000, gw_addr, &mut budget, &mut rng), Ok(Proto::Kk { key: 0 }));
    budget.proved(gw_addr);
    for now in [3000, 4000] {
        for _ in 0..50 {
            let _ = tried(&rng.bytes(), now, stranger, &mut budget, &mut rng);
        }
        assert_eq!(tried(&rng.bytes(), now, stranger, &mut budget, &mut rng), Err(Error::Exhausted));
        assert_eq!(tried(&new_m1, now + 1, gw_addr, &mut budget, &mut rng), Ok(Proto::Kk { key: 0 }), "the known address gets through the flood");
        assert_eq!(tried(&new_m1, now + 2, gw_addr, &mut budget, &mut rng), Ok(Proto::Kk { key: 0 }));
        assert_eq!(tried(&new_m1, now + 3, gw_addr, &mut budget, &mut rng), Err(Error::Exhausted), "its own two, and the strangers took the rest");
    }
    // A second gateway's address is known next to the first; a third takes the place of the oldest.
    budget.proved([10, 0, 0, 2]);
    budget.proved([10, 0, 0, 2]);
    for _ in 0..3 {
        let _ = tried(&rng.bytes(), 9000, stranger, &mut budget, &mut rng);
    }
    assert!(tried(&new_m1, 9001, gw_addr, &mut budget, &mut rng).is_ok() && tried(&new_m1, 9002, [10, 0, 0, 2], &mut budget, &mut rng).is_ok());
    budget.proved([10, 0, 0, 3]);
    for _ in 0..3 {
        let _ = tried(&rng.bytes(), 11_000, stranger, &mut budget, &mut rng);
    }
    assert_eq!(tried(&new_m1, 11_001, gw_addr, &mut budget, &mut rng), Err(Error::Exhausted), "the oldest address is a stranger's again");
    assert!(tried(&new_m1, 11_002, [10, 0, 0, 3], &mut budget, &mut rng).is_ok());

    // The gateway moves to its next key without a new image: the node says which key it was.
    let (init, m1) = kk::Initiator::new(&next, node.public(), rng.bytes(), &hello1).unwrap();
    let a = accept(&both, &m1, &rng.bytes(), || true).unwrap();
    assert_eq!(a.proto, Proto::Kk { key: 1 });
    let (_, hello) = init.finish(&a.msg2).unwrap();
    assert_eq!(hello2_parse(&hello, FEAT_MUX).key_slot, 1);

    // A handshake for the data link at the control port (and the other way) is refused, silently.
    let (_, m1) = kk::Initiator::new(&gw, node.public(), rng.bytes(), &kk::hello1(FEAT_MUX, kk::LINE_DATA)).unwrap();
    assert_eq!(accept(&both, &m1, &rng.bytes(), || true).err(), Some(Error::Format));
    let data_port = Accept { line: kk::LINE_DATA, ..listener(&node, &gws, Some(&PSK)) };
    assert!(accept(&data_port, &m1, &rng.bytes(), || true).is_ok());
    assert_eq!(accept(&data_port, &new_m1, &rng.bytes(), || true).err(), Some(Error::Format));

    // A listener without the multiplexer turns the offer down; a gateway never gets a feature it
    // did not offer, whatever the answer says.
    let plain = Accept { features: 0, ..listener(&node, &gws, None) };
    let (init, m1) = kk::Initiator::new(&gw, node.public(), rng.bytes(), &hello1).unwrap();
    let a = accept(&plain, &m1, &rng.bytes(), || true).unwrap();
    assert_eq!(a.features, 0);
    let (_, hello) = init.finish(&a.msg2).unwrap();
    assert_eq!(hello2_parse(&hello, FEAT_MUX).features, 0);
    let mut lying = hello;
    lying[HELLO_FEATURES] = 0xff;
    assert_eq!(hello2_parse(&lying, 0).features, 0);
}

// ====================================================================== the multiplexer

/// One end of a session with its multiplexer: frames leave and arrive as sealed records.
struct End {
    sess: Session,
    mux: Mux,
    rec: RecordBuf,
}

impl End {
    /// One sealed record with the next frame, if there is one to send.
    fn emit(&mut self, room: usize) -> Option<Vec<u8>> {
        let mut frame = Vec::new();
        if !self.mux.next_frame(&mut frame, room) {
            return None;
        }
        assert!(frame.len() <= room && frame.len() <= MAX_DATA, "a frame of {} bytes for room {room}", frame.len());
        let mut wire = Vec::new();
        self.sess.seal(REC_MUX, &frame, &mut wire).unwrap();
        Some(wire)
    }

    /// Bytes from the wire, in any fragmentation.
    fn take(&mut self, mut wire: &[u8]) -> Result<(), &'static str> {
        while !wire.is_empty() {
            let n = self.rec.want().min(wire.len());
            self.rec.push(&wire[..n]).map_err(|_| "not a record")?;
            wire = &wire[n..];
            if self.rec.want() == 0 {
                let body = self.rec.body().unwrap();
                let (kind, data) = self.sess.open(body).map_err(|_| "a record that fails authentication")?;
                assert_eq!(kind, REC_MUX);
                let data = data.to_vec();
                self.rec.clear();
                self.mux.on_frame(&data).map_err(|v| v.0)?;
            }
        }
        Ok(())
    }

    fn events(&mut self) -> Vec<Event> {
        core::iter::from_fn(|| self.mux.event()).collect()
    }

    /// Everything readable on a stream now; `true` in the second place at its end. A stream that
    /// is not there (not opened yet, or over) has nothing.
    fn drain(&mut self, id: u32) -> (Vec<u8>, bool) {
        let mut all = Vec::new();
        let mut buf = [0u8; 5000];
        loop {
            match self.mux.read(id, &mut buf) {
                Ok(Read::Bytes(n)) => all.extend_from_slice(&buf[..n]),
                Ok(Read::Pending) | Err(_) => return (all, false),
                Ok(Read::End) => return (all, true),
            }
        }
    }
}

/// A session made with the KK handshake, a multiplexer at each end: (gateway, node).
fn ends(rng: &mut Rng, cfg: Config) -> (End, End) {
    let (gw, node) = keys(rng);
    let (ini, resp, _, _) = kk_pair(rng, &gw, &node);
    (
        End { sess: ini, mux: Mux::new(Role::Initiator, cfg), rec: RecordBuf::new() },
        End { sess: resp, mux: Mux::new(Role::Responder, cfg), rec: RecordBuf::new() },
    )
}

/// Move records both ways until neither end has anything to send. Returns the records moved.
fn settle(a: &mut End, b: &mut End) -> usize {
    let mut moved = 0;
    loop {
        let mut any = false;
        if let Some(w) = a.emit(MAX_DATA) {
            b.take(&w).unwrap();
            any = true;
            moved += 1;
        }
        if let Some(w) = b.emit(MAX_DATA) {
            a.take(&w).unwrap();
            any = true;
            moved += 1;
        }
        if !any {
            return moved;
        }
    }
}

#[test]
fn an_exchange_is_a_stream_a_request_one_way_an_answer_the_other() {
    let mut rng = Rng(0x1234_5678_9abc_def0);
    let (mut gw, mut node) = ends(&mut rng, Config::default());

    // The gateway asks; opening the stream costs no round trip: the first frame carries the request.
    let call = gw.mux.open(service::CALL, false).unwrap();
    assert_eq!(call, 1);
    assert_eq!(gw.mux.send(call, b"EdgeUsage").unwrap(), 9);
    gw.mux.finish(call).unwrap();
    assert_eq!(gw.mux.send(call, b"more"), Err(StreamError::Finished));
    let w = gw.emit(MAX_DATA).unwrap();
    assert!(gw.emit(MAX_DATA).is_none(), "one frame says it all");
    node.take(&w).unwrap();
    assert_eq!(node.events(), [Event::Opened { id: 1, service: service::CALL, bulk: false }, Event::Readable(1)]);
    assert_eq!(node.drain(1), (b"EdgeUsage".to_vec(), true));

    // The node answers on the same stream and is done with it.
    node.mux.send(1, b"EdgeUsageReply").unwrap();
    node.mux.finish(1).unwrap();
    let w = node.emit(MAX_DATA).unwrap();
    assert_eq!(node.mux.streams(), 0, "both sides finished and the node read to the end: forgotten");
    gw.take(&w).unwrap();
    assert_eq!(gw.events(), [Event::Readable(1)]);
    assert_eq!(gw.drain(1), (b"EdgeUsageReply".to_vec(), true));
    assert_eq!(gw.mux.streams(), 0);
    assert_eq!(gw.mux.read(1, &mut [0; 8]), Err(StreamError::NoStream));

    // The node opens its own (even numbers): its report, a stream that stays open.
    let report = node.mux.open(service::REPORT, false).unwrap();
    assert_eq!(report, 2);
    node.mux.send(report, b"Hello").unwrap();
    settle(&mut node, &mut gw);
    assert_eq!(gw.events(), [Event::Opened { id: 2, service: service::REPORT, bulk: false }, Event::Readable(2)]);
    assert_eq!(gw.drain(2), (b"Hello".to_vec(), false));
    node.mux.send(report, b"NodeUsage 1").unwrap();
    settle(&mut node, &mut gw);
    assert_eq!(gw.events(), [Event::Readable(2)], "said again once read had found nothing");
    assert_eq!(gw.drain(2), (b"NodeUsage 1".to_vec(), false));
    gw.mux.send(report, b"NodeUsageAck 1").unwrap();
    settle(&mut node, &mut gw);
    assert_eq!(node.drain(2), (b"NodeUsageAck 1".to_vec(), false));
    // The gateway's next stream is 3: numbers only go up.
    assert_eq!(gw.mux.open(service::CALL, false).unwrap(), 3);
}

/// The reason for all this. A 10 MiB upload is under way on a link that carries four records each
/// way per tick (64 KiB: a slow line). A usage pull that starts in the middle is on the wire in the
/// very next record and answered in the same tick — the upload has moved by a few records, not
/// finished — and every later pull is as quick, while the upload still takes the line's whole
/// capacity otherwise and arrives intact.
#[test]
fn a_long_upload_does_not_hold_a_short_exchange_up() {
    const UPLOAD: usize = 10 << 20;
    const PER_TICK: usize = 4;
    let mut rng = Rng(0x7777_1111_3333_5555);
    let (mut gw, mut node) = ends(&mut rng, Config::default());
    let artifact = rng.vec(UPLOAD);

    let up = gw.mux.open(service::BULK, true).unwrap();
    let (mut fed, mut stored) = (0, Vec::with_capacity(UPLOAD));
    let mut pulls: Vec<(usize, u32, Option<usize>)> = Vec::new(); // (asked at tick, stream, answered at tick)
    let mut ticks = 0;
    let mut first_record_after_pull_was_the_pull = false;
    while stored.len() < UPLOAD {
        ticks += 1;
        assert!(ticks < 10_000, "the upload does not finish");
        // The gateway's applications: the uploader feeds its stream as far as it takes; every 20
        // ticks something asks for the node's usage.
        fed += gw.mux.send(up, &artifact[fed..]).unwrap_or(0);
        if fed == UPLOAD {
            let _ = gw.mux.finish(up);
        }
        let asking = ticks % 20 == 10;
        if asking {
            let id = gw.mux.open(service::CALL, false).unwrap();
            gw.mux.send(id, b"EdgeUsage").unwrap();
            gw.mux.finish(id).unwrap();
            pulls.push((ticks, id, None));
        }
        // The line, gateway to node.
        for n in 0..PER_TICK {
            let Some(w) = gw.emit(MAX_DATA) else { break };
            if asking && n == 0 {
                // sid of the frame in the record's plaintext: read it back through the node
                first_record_after_pull_was_the_pull = true;
                let before = node.mux.streams();
                node.take(&w).unwrap();
                assert!(node.mux.streams() > before || node.events().iter().any(|e| matches!(e, Event::Opened { service: service::CALL, .. })), "the first record after the pull was asked is the pull, not the upload");
                continue;
            }
            node.take(&w).unwrap();
        }
        // The node's applications: the manager stores the upload as it comes and answers calls.
        for e in node.events() {
            if let Event::Opened { id, service: service::CALL, .. } = e {
                assert_eq!(node.drain(id), (b"EdgeUsage".to_vec(), true));
                node.mux.send(id, &[0x55; 2000]).unwrap();
                node.mux.finish(id).unwrap();
            }
        }
        stored.extend(node.drain(up).0);
        // The line, node to gateway.
        for _ in 0..PER_TICK {
            let Some(w) = node.emit(MAX_DATA) else { break };
            gw.take(&w).unwrap();
        }
        for e in gw.events() {
            if let Event::Readable(id) = e
                && let Some(p) = pulls.iter_mut().find(|p| p.1 == id)
            {
                assert_eq!(gw.drain(id), (vec![0x55; 2000], true));
                p.2 = Some(ticks);
            }
        }
    }
    assert!(first_record_after_pull_was_the_pull);
    assert_eq!(stored, artifact, "the upload arrived whole and in order");
    assert!(pulls.len() >= 8, "{} pulls during the upload", pulls.len());
    for (asked, id, answered) in &pulls {
        assert_eq!(*answered, Some(*asked), "pull on stream {id} asked at tick {asked}");
    }
    // The pulls cost the upload next to nothing: it took what the line carries (4 records of at most
    // 16 377 bytes a tick), less one record for each pull.
    let floor = UPLOAD.div_ceil(PER_TICK * mux::MAX_BODY);
    assert!(ticks <= floor + pulls.len() + 2, "{ticks} ticks for the upload, {floor} at the least");
    assert_eq!(gw.mux.streams(), 1, "only the upload is left: its answer is still to come");
}

/// A receiver that does not read one stream stops that stream — at one window, and that is all
/// the memory it costs — and nothing else: other exchanges go on at full speed, and the stalled
/// one goes on from where it was when the reader comes back.
#[test]
fn a_stalled_stream_stops_alone_and_costs_one_window() {
    let mut rng = Rng(0x4242_4242_1717_1717);
    let cfg = Config::default();
    let (mut gw, mut node) = ends(&mut rng, cfg);
    let data = rng.vec(3 << 20);
    let up = gw.mux.open(service::BULK, true).unwrap();
    let mut fed = gw.mux.send(up, &data).unwrap();
    assert_eq!(fed, cfg.window as usize, "the sender's buffer is one window");
    settle(&mut gw, &mut node);
    // Nobody reads the upload on the node. Fifty calls go through meanwhile.
    for i in 0..50u32 {
        fed += gw.mux.send(up, &data[fed..]).unwrap();
        let id = gw.mux.open(service::CALL, false).unwrap();
        gw.mux.send(id, &i.to_le_bytes()).unwrap();
        gw.mux.finish(id).unwrap();
        settle(&mut gw, &mut node);
        assert_eq!(node.drain(id), (i.to_le_bytes().to_vec(), true));
        node.mux.send(id, b"ok").unwrap();
        node.mux.finish(id).unwrap();
        settle(&mut gw, &mut node);
        assert_eq!(gw.drain(id), (b"ok".to_vec(), true));
    }
    assert_eq!(node.mux.readable(up), cfg.window as usize, "the node holds one window of the upload, no more");
    assert_eq!(fed, 2 * cfg.window as usize, "and the gateway one more, waiting for credit");
    assert!(node.mux.buffered() + gw.mux.buffered() <= 2 * cfg.window as usize);
    assert!(!gw.mux.wants_send(), "nothing to send: the upload has no credit");

    // The reader comes back: credit flows, the rest follows.
    let mut stored = Vec::new();
    while stored.len() < data.len() {
        stored.extend(node.drain(up).0);
        fed += gw.mux.send(up, &data[fed..]).unwrap();
        settle(&mut gw, &mut node);
    }
    assert_eq!(stored, data);
}

#[test]
fn bulk_is_not_starved_by_a_stream_of_small_frames() {
    let mut rng = Rng(0x3141_5926_5358_9793);
    let (mut gw, mut node) = ends(&mut rng, Config::default());
    let up = gw.mux.open(service::BULK, true).unwrap();
    let cfgs = gw.mux.open(service::CONFIG, false).unwrap();
    gw.mux.send(up, &[1; 100_000]).unwrap();
    let mut bulk_frames = 0;
    for round in 0..200 {
        // The small stream always has something to say.
        gw.mux.send(cfgs, &[2; 100]).unwrap();
        let w = gw.emit(MAX_DATA).unwrap();
        node.take(&w).unwrap();
        if !node.drain(up).0.is_empty() {
            bulk_frames += 1;
            assert!(round >= 16, "the small stream goes first");
        }
        node.drain(cfgs);
        for e in node.events() {
            assert!(!matches!(e, Event::Reset { .. }));
        }
    }
    assert_eq!(bulk_frames, 7, "one bulk frame for every 16 small ones, until the 100 000 bytes are through");
}

#[test]
fn two_bulk_streams_and_three_small_ones_share_the_line_in_turn() {
    let mut rng = Rng(0x2718_2818_2845_9045);
    let (mut gw, mut node) = ends(&mut rng, Config::default());
    let ups = [gw.mux.open(service::BULK, true).unwrap(), gw.mux.open(service::BULK, true).unwrap()];
    assert_eq!(ups, [1, 3]);
    let smalls = [gw.mux.open(service::CALL, false).unwrap(), gw.mux.open(service::CALL, false).unwrap(), gw.mux.open(service::CALL, false).unwrap()];
    for id in ups {
        gw.mux.send(id, &[0; 200_000]).unwrap();
    }
    for id in smalls {
        gw.mux.send(id, &[0; 40_000]).unwrap();
    }
    // Streams open on the wire in the order of their numbers, so the uploads' opening frames go
    // first — and carry no data: 7 bytes each.
    for id in ups {
        let w = gw.emit(MAX_DATA).unwrap();
        assert_eq!(w.len(), 2 + 1 + mux::HDR + 1 + 16);
        node.take(&w).unwrap();
        assert_eq!(node.events(), [Event::Opened { id, service: service::BULK, bulk: true }]);
    }
    // The order of the data: the small streams one after another, round and round, until they
    // have nothing left; then the two uploads, alternating.
    let mut order = Vec::new();
    for _ in 0..16 {
        let w = gw.emit(MAX_DATA).unwrap();
        node.take(&w).unwrap();
        for id in ups.iter().chain(&smalls) {
            if !node.drain(*id).0.is_empty() {
                order.push(*id);
            }
        }
    }
    let [s1, s2, s3] = smalls;
    let [b1, b2] = ups;
    assert_eq!(order, [s1, s2, s3, s1, s2, s3, s1, s2, s3, b1, b2, b1, b2, b1, b2, b1]);
}

#[test]
fn each_side_opens_at_most_its_limit_and_one_too_many_is_refused_not_fatal() {
    let mut rng = Rng(0x5a5a_a5a5_5a5a_a5a5);
    let cfg = Config { max_streams: 3, ..Config::default() };
    let (mut gw, mut node) = ends(&mut rng, cfg);
    let ids: Vec<u32> = (0..3).map(|_| gw.mux.open(service::CALL, false).unwrap()).collect();
    assert_eq!(gw.mux.open(service::CALL, false), Err(StreamError::TooMany));
    settle(&mut gw, &mut node);
    assert_eq!(node.events().len(), 3);
    // The node's own streams have their own count.
    for _ in 0..3 {
        node.mux.open(service::REPORT, false).unwrap();
    }
    assert_eq!(node.mux.open(service::REPORT, false), Err(StreamError::TooMany));
    settle(&mut gw, &mut node);

    // A gateway that does not keep to the limit (a frame made by hand): refused, the rest lives.
    let mut syn = 7u32.to_le_bytes().to_vec();
    syn.extend_from_slice(&[0, mux::F_SYN, service::CALL]);
    syn.extend_from_slice(b"one too many");
    node.mux.on_frame(&syn).unwrap();
    assert_eq!(node.mux.refused, 1);
    assert!(node.events().is_empty(), "the application never hears of it");
    // What was already under way for the refused stream is late, not a violation.
    let mut more = 7u32.to_le_bytes().to_vec();
    more.extend_from_slice(&[0, mux::F_FIN]);
    node.mux.on_frame(&more).unwrap();
    let mut reset = Vec::new();
    assert!(node.mux.next_frame(&mut reset, MAX_DATA));
    assert_eq!(reset, [7, 0, 0, 0, 2, 0, mux::RESET_REFUSED]);

    // Closing one makes room for another.
    gw.mux.finish(ids[0]).unwrap();
    settle(&mut gw, &mut node);
    assert_eq!(node.drain(ids[0]), (vec![], true));
    node.mux.finish(ids[0]).unwrap();
    settle(&mut gw, &mut node);
    assert_eq!(gw.drain(ids[0]), (vec![], true));
    assert!(gw.mux.open(service::CALL, false).is_ok());
}

#[test]
fn a_reset_ends_a_stream_at_once_and_late_frames_for_it_are_dropped() {
    let mut rng = Rng(0x0f0f_f0f0_0f0f_f0f0);
    let (mut gw, mut node) = ends(&mut rng, Config::default());
    let up = gw.mux.open(service::BULK, true).unwrap();
    gw.mux.send(up, &[3; 100_000]).unwrap();
    for _ in 0..2 {
        let w = gw.emit(MAX_DATA).unwrap();
        node.take(&w).unwrap();
    }
    assert_eq!(node.events(), [Event::Opened { id: up, service: service::BULK, bulk: true }, Event::Readable(up)]);
    // The node refuses the upload (say, the artifact's signature is not good).
    node.mux.reset(up, mux::RESET_ERROR);
    assert_eq!(node.mux.streams(), 0);
    // The gateway has not heard yet and sends on: late frames, dropped.
    for _ in 0..3 {
        let w = gw.emit(MAX_DATA).unwrap();
        node.take(&w).unwrap();
    }
    assert!(node.events().is_empty());
    let w = node.emit(MAX_DATA).unwrap();
    gw.take(&w).unwrap();
    assert_eq!(gw.events(), [Event::Reset { id: up, code: mux::RESET_ERROR }]);
    assert_eq!(gw.mux.send(up, b"x"), Err(StreamError::NoStream));
    assert!(gw.emit(MAX_DATA).is_none(), "what was queued for it is gone");
    assert_eq!(gw.mux.buffered() + node.mux.buffered(), 0);

    // `close` on an exchange that is not finished cancels it; on a finished one it only forgets.
    let call = gw.mux.open(service::CALL, false).unwrap();
    gw.mux.send(call, b"TimersApi").unwrap();
    settle(&mut gw, &mut node);
    node.events();
    gw.mux.close(call);
    settle(&mut gw, &mut node);
    assert_eq!(node.events(), [Event::Reset { id: call, code: mux::RESET_CANCEL }]);

    // A stream given up before its first frame left never existed for the peer: nothing is sent,
    // and the next one opens as usual.
    let never = gw.mux.open(service::CALL, false).unwrap();
    gw.mux.send(never, b"Status").unwrap();
    gw.mux.close(never);
    assert!(gw.emit(MAX_DATA).is_none());
    let next = gw.mux.open(service::CALL, false).unwrap();
    assert_eq!(next, never + 2);
    gw.mux.send(next, b"Status").unwrap();
    settle(&mut gw, &mut node);
    assert_eq!(node.events(), [Event::Opened { id: next, service: service::CALL, bulk: false }, Event::Readable(next)]);
}

#[test]
fn what_breaks_the_protocol_ends_the_session_and_never_panics() {
    let mut rng = Rng(0xdead_beef_0bad_f00d);
    let cfg = Config { window: 1000, max_streams: 4 };
    let frame = |id: u32, kind: u8, flags: u8, body: &[u8]| {
        let mut f = id.to_le_bytes().to_vec();
        f.push(kind);
        f.push(flags);
        f.extend_from_slice(body);
        f
    };
    // A node's multiplexer with one stream opened by the gateway (1) and one of its own (2).
    let fresh = || {
        let mut m = Mux::new(Role::Responder, cfg);
        m.on_frame(&frame(1, 0, mux::F_SYN, &[service::CALL, b'a'])).unwrap();
        m.open(service::REPORT, false).unwrap();
        m
    };
    let cases: [(&str, Vec<u8>); 16] = [
        ("a frame shorter than its header", vec![1, 0, 0, 0, 0]),
        ("stream 0", frame(0, 0, 0, b"x")),
        ("a frame of an unknown kind", frame(1, 3, 0, b"x")),
        ("the peer opened a stream number again", frame(1, 0, mux::F_SYN, &[service::CALL])),
        ("the peer opened a stream with one of our numbers", frame(4, 0, mux::F_SYN, &[service::CALL])),
        ("an opening frame without a service", frame(3, 0, mux::F_SYN, &[])),
        ("data for a stream never opened", frame(3, 0, 0, b"x")),
        ("data for a stream never opened", frame(4, 0, 0, b"x")),
        ("more data than the stream's credit", frame(1, 0, 0, &[0; 1000])),
        ("more data than the stream's credit", frame(3, 0, mux::F_SYN, &[0; 1002])),
        ("a WINDOW frame of the wrong length", frame(1, 1, 0, &[1, 0, 0])),
        ("a WINDOW frame grants more than a window", frame(2, 1, 0, &1u32.to_le_bytes())),
        ("a WINDOW frame grants more than a window", frame(2, 1, 0, &u32::MAX.to_le_bytes())),
        ("a WINDOW frame for a stream never opened", frame(5, 1, 0, &1u32.to_le_bytes())),
        ("a RESET frame of the wrong length", frame(1, 2, 0, &[])),
        ("a RESET frame for a stream never opened", frame(6, 2, 0, &[1])),
    ];
    for (why, f) in cases.iter().map(|(w, f)| (*w, f)) {
        assert_eq!(fresh().on_frame(f), Err(mux::Violation(why)), "{why}: {f:?}");
    }
    let mut m = fresh();
    m.on_frame(&frame(1, 0, mux::F_FIN, b"z")).unwrap();
    assert_eq!(m.on_frame(&frame(1, 0, 0, b"z")), Err(mux::Violation("data after the end of a stream")));
    // Exactly the credit is fine; a WINDOW for what was read is fine; a RESET of a known stream is fine.
    let mut m = fresh();
    m.on_frame(&frame(1, 0, 0, &[0; 999])).unwrap();
    m.on_frame(&frame(2, 2, 0, &[mux::RESET_CANCEL])).unwrap();
    m.on_frame(&frame(2, 2, 0, &[mux::RESET_CANCEL])).unwrap(); // again: late, dropped

    // Whatever arrives — random bytes, and valid frames with a few bytes changed — the answer is
    // Ok or a violation, never a panic, and the buffers stay within the windows.
    let mut m = fresh();
    for i in 0..200_000u32 {
        let n = rng.below(40);
        let f = if i % 2 == 0 {
            rng.vec(n)
        } else {
            let body = rng.vec(n);
            let mut f = frame(1 + rng.below(8) as u32, rng.below(4) as u8, rng.below(8) as u8, &body);
            if rng.below(4) == 0 {
                let at = rng.below(f.len());
                f[at] ^= 1 << rng.below(8);
            }
            f
        };
        if m.on_frame(&f).is_err() {
            m = fresh();
        }
        while m.event().is_some() {}
        let mut out = Vec::new();
        while m.next_frame(&mut out, 64 + rng.below(200)) {}
        assert!(m.buffered() <= 2 * 8 * cfg.window as usize);
        assert!(m.streams() <= 8);
    }
}

/// A peer that opens streams only to have them refused — over the limit, or by an owner that
/// takes none (the gateway's end: `accept: false`) — while this end cannot send: the refusals
/// that wait are bounded, and the peer that overruns the bound loses the session. It costs the
/// same per frame however many wait (200 000 opening frames once made as many waiting RESETs
/// and seconds of CPU). A peer whose refusals do go out can go on for as long as it likes.
#[test]
fn streams_opened_only_to_be_refused_are_bounded_whoever_refuses_them() {
    let cfg = Config { window: 1000, max_streams: 4 };
    let syn = |n: u32| {
        let mut f = (2 * n).to_le_bytes().to_vec();
        f.extend_from_slice(&[0, mux::F_SYN, service::REPORT]);
        f
    };
    // The owner refuses every stream; nothing can be sent.
    let mut m = Mux::new(Role::Initiator, cfg);
    let mut broke_at = None;
    for n in 1..=200_000u32 {
        match m.on_frame(&syn(n)) {
            Ok(()) => {
                while let Some(ev) = m.event() {
                    if let Event::Opened { id, .. } = ev {
                        m.reset(id, mux::RESET_REFUSED);
                    }
                }
            }
            Err(v) => {
                assert_eq!(v, mux::Violation("too many streams opened to be refused"));
                broke_at.get_or_insert(n);
            }
        }
    }
    // The refusal that did not fit is known at once to an owner that asks, and to the next frame.
    assert_eq!(broke_at, Some(1026));
    assert_eq!(m.violation(), Some(mux::Violation("too many streams opened to be refused")));
    let mut waiting = 0;
    let mut out = Vec::new();
    while m.next_frame(&mut out, 4096) {
        waiting += 1;
    }
    assert_eq!((waiting, out.len()), (1024, 1024 * 7));

    // The same over the limit of open streams (nobody resets: the first four stay open).
    let mut m = Mux::new(Role::Initiator, cfg);
    let broke_at = (1..=200_000u32).find(|n| m.on_frame(&syn(*n)).is_err());
    assert_eq!((broke_at, m.refused), (Some(4 + 1025), 1025));

    // A peer whose refusals go out is no flood: as many as it likes.
    let mut m = Mux::new(Role::Initiator, cfg);
    for n in 1..=50_000u32 {
        m.on_frame(&syn(n)).unwrap();
        while let Some(ev) = m.event() {
            if let Event::Opened { id, .. } = ev {
                m.reset(id, mux::RESET_REFUSED);
            }
        }
        if n % 500 == 0 {
            out.clear();
            while m.next_frame(&mut out, 4096) {}
            assert_eq!(out.len(), 500 * 7);
        }
    }
    assert_eq!((m.violation(), m.streams()), (None, 0));

    // One waiting frame a stream: grants add up, a RESET takes their place, and the peer's own
    // RESET takes the frame away.
    let mut m = Mux::new(Role::Initiator, cfg);
    for n in 1..=3u32 {
        m.on_frame(&syn(n)).unwrap();
        for _ in 0..2 {
            let mut data = (2 * n).to_le_bytes().to_vec();
            data.extend_from_slice(&[0, 0]);
            data.extend_from_slice(&[7; 500]);
            m.on_frame(&data).unwrap();
            let mut buf = [0u8; 500];
            assert_eq!(m.read(2 * n, &mut buf), Ok(Read::Bytes(500)));
        }
    }
    m.reset(4, mux::RESET_CANCEL);
    let mut gone = 6u32.to_le_bytes().to_vec();
    gone.extend_from_slice(&[2, 0, mux::RESET_CANCEL]);
    m.on_frame(&gone).unwrap();
    out.clear();
    assert!(m.next_frame(&mut out, 4096) && m.next_frame(&mut out, 4096) && !m.next_frame(&mut out, 4096));
    let mut want = 2u32.to_le_bytes().to_vec();
    want.extend_from_slice(&[1, 0]);
    want.extend_from_slice(&1000u32.to_le_bytes());
    want.extend_from_slice(&4u32.to_le_bytes());
    want.extend_from_slice(&[2, 0, mux::RESET_CANCEL]);
    assert_eq!(out, want);
}

/// Streams in both directions, random sizes, random room in the transport, a small window so that
/// credit runs out all the time, records cut at random places on the wire: every byte arrives, in
/// order, on its stream, and nothing is left behind.
#[test]
fn many_streams_both_ways_through_small_windows_arrive_whole() {
    for seed in 1..=8u64 {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ (seed << 32) ^ seed);
        let cfg = Config { window: 2000 + rng.below(6000) as u32, max_streams: 6 };
        let (mut gw, mut node) = ends(&mut rng, cfg);
        struct Flow {
            data: Vec<u8>,
            fed: usize,
            got: Vec<u8>,
            ended: bool,
        }
        // (sender is the gateway, stream) → what it carries; every stream also answers back.
        let mut flows: BTreeMap<(bool, u32), Flow> = BTreeMap::new();
        let mut opened = 0;
        let mut wire: [Vec<u8>; 2] = [Vec::new(), Vec::new()]; // [to the node, to the gateway]
        let mut rounds = 0;
        loop {
            rounds += 1;
            assert!(rounds < 200_000, "seed {seed}: stuck");
            // Open new streams now and then, from either side.
            if opened < 40 && rng.below(8) == 0 {
                let from_gw = rng.below(2) == 0;
                let end = if from_gw { &mut gw } else { &mut node };
                if let Ok(id) = end.mux.open(service::CALL, rng.below(3) == 0) {
                    opened += 1;
                    let n = [0, 1, 700, 20_000, 60_000][rng.below(5)];
                    flows.insert((from_gw, id), Flow { data: rng.vec(n), fed: 0, got: Vec::new(), ended: false });
                    // and the echo of it, flowing back on the same stream
                    flows.insert((!from_gw, id), Flow { data: rng.vec(n / 3), fed: 0, got: Vec::new(), ended: false });
                }
            }
            // Senders feed, receivers read (not always: a lazy reader makes credit run out).
            for ((from_gw, id), f) in flows.iter_mut() {
                let (tx, rx) = if *from_gw { (&mut gw, &mut node) } else { (&mut node, &mut gw) };
                if f.fed < f.data.len() || !f.ended {
                    match tx.mux.send(*id, &f.data[f.fed..]) {
                        Ok(n) => {
                            f.fed += n;
                            if f.fed == f.data.len() {
                                tx.mux.finish(*id).unwrap();
                            }
                        }
                        Err(StreamError::Finished | StreamError::NoStream) => {}
                        Err(e) => panic!("seed {seed}: {e:?}"),
                    }
                }
                if !f.ended && rng.below(3) != 0 {
                    let mut buf = vec![0u8; 1 + rng.below(3000)];
                    match rx.mux.read(*id, &mut buf) {
                        Ok(Read::Bytes(n)) => f.got.extend_from_slice(&buf[..n]),
                        Ok(Read::End) => f.ended = true,
                        Ok(Read::Pending) | Err(StreamError::NoStream) => {}
                        Err(e) => panic!("seed {seed}: {e:?}"),
                    }
                }
            }
            // The transport: a record when there is room, delivered in pieces.
            for (end, to) in [(&mut gw, 0), (&mut node, 1)] {
                if wire[to].len() < 30_000
                    && let Some(w) = end.emit(mux::MIN_ROOM + rng.below(MAX_DATA - mux::MIN_ROOM + 1))
                {
                    wire[to].extend_from_slice(&w);
                }
            }
            for (end, from) in [(&mut node, 0), (&mut gw, 1)] {
                let n = rng.below(wire[from].len().min(9000) + 1);
                let piece: Vec<u8> = wire[from].drain(..n).collect();
                end.take(&piece).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
                while let Some(e) = end.mux.event() {
                    assert!(!matches!(e, Event::Reset { .. }), "seed {seed}: {e:?}");
                }
            }
            // A stream holds at most a window each way at each end, whatever the others do.
            for end in [&gw, &node] {
                assert!(end.mux.buffered() <= end.mux.streams() * 2 * cfg.window as usize, "seed {seed}");
            }
            if opened == 40 && flows.values().all(|f| f.ended) {
                break;
            }
        }
        for ((from_gw, id), f) in &flows {
            assert!(f.got == f.data, "seed {seed}: stream {id} from the {}: {} of {} bytes", if *from_gw { "gateway" } else { "node" }, f.got.len(), f.data.len());
        }
        // Let the last FINs and WINDOWs through: nothing stays open, nothing stays buffered.
        for w in wire.iter_mut() {
            assert!(w.len() < 30_000 + 2 + MAX_RECORD);
        }
        let (to_node, to_gw) = (core::mem::take(&mut wire[0]), core::mem::take(&mut wire[1]));
        node.take(&to_node).unwrap();
        gw.take(&to_gw).unwrap();
        settle(&mut gw, &mut node);
        assert_eq!((gw.mux.streams(), node.mux.streams()), (0, 0), "seed {seed}");
        assert_eq!(gw.mux.buffered() + node.mux.buffered(), 0, "seed {seed}");
    }
}

/// The link drops in the middle of everything; the gateway dials again. Every exchange that was
/// under way is told so (both ends), nothing of the old session is accepted by the new one, and the
/// new one works from its first record — with the same static keys, new session keys, stream
/// numbers from the start.
#[test]
fn after_a_drop_a_new_handshake_gives_a_clean_session() {
    let mut rng = Rng(0x6060_0606_6060_0606);
    let (gw_key, node_key) = keys(&mut rng);
    let gws = [*gw_key.public()];
    let cfg = Accept { kk: Some((&node_key, &gws)), psk: None, line: kk::LINE_CONTROL, features: FEAT_MUX, boot_id: BOOT };
    let dial = |rng: &mut Rng| {
        let (init, m1) = kk::Initiator::new(&gw_key, node_key.public(), rng.bytes(), &kk::hello1(FEAT_MUX, kk::LINE_CONTROL)).unwrap();
        let a = accept(&cfg, &m1, &rng.bytes(), || true).unwrap();
        let (sess, hello) = init.finish(&a.msg2).unwrap();
        assert_eq!((a.features, hello2_parse(&hello, FEAT_MUX).features), (FEAT_MUX, FEAT_MUX));
        // The first record proves the gateway's session keys; only then is it a session.
        let mut gw = End { sess, mux: Mux::new(Role::Initiator, Config::default()), rec: RecordBuf::new() };
        let mut node = End { sess: a.session, mux: Mux::new(Role::Responder, Config::default()), rec: RecordBuf::new() };
        let mut ping = Vec::new();
        gw.sess.seal(REC_PING, &[0; 8], &mut ping).unwrap();
        assert_eq!(node.sess.open(&mut ping[2..]).unwrap().0, REC_PING);
        (gw, node, hello2_parse(&hello, FEAT_MUX).boot_id)
    };

    let (mut gw, mut node, boot1) = dial(&mut rng);
    let up = gw.mux.open(service::BULK, true).unwrap();
    let call = gw.mux.open(service::CALL, false).unwrap();
    let report = node.mux.open(service::REPORT, false).unwrap();
    gw.mux.send(up, &[1; 200_000]).unwrap();
    gw.mux.send(call, b"DeploySigned").unwrap();
    node.mux.send(report, b"NodeUsage 41").unwrap();
    // Part of it crosses; one record is still on the wire when the link dies.
    for _ in 0..3 {
        let w = gw.emit(MAX_DATA).unwrap();
        node.take(&w).unwrap();
    }
    let w = node.emit(MAX_DATA).unwrap();
    gw.take(&w).unwrap();
    let in_flight = gw.emit(MAX_DATA).unwrap();
    gw.events();
    node.events();

    // The drop. Both ends learn it (a reset, a silence past the deadline) and say so to every stream.
    gw.mux.link_down();
    node.mux.link_down();
    let mut lost = gw.events();
    lost.sort_by_key(|e| if let Event::Reset { id, .. } = e { *id } else { 0 });
    assert_eq!(lost, [up, report, call].map(|id| Event::Reset { id, code: mux::RESET_LINK }));
    assert_eq!(node.events().len(), 3);
    assert_eq!((gw.mux.streams(), gw.mux.buffered(), gw.mux.wants_send()), (0, 0, false));
    assert_eq!(gw.mux.send(up, b"x"), Err(StreamError::NoStream));

    // The gateway dials again: the same node (the same boot id — what it uploaded is still there),
    // new keys. The record left over from the old session does not open in the new one.
    // (A record that fails ends a session; the one it is tried on here is not used further.)
    let (_, mut tried, _) = dial(&mut rng);
    assert_eq!(tried.take(&in_flight).err(), Some("a record that fails authentication"));
    let (mut gw2, mut node2, boot2) = dial(&mut rng);
    assert_eq!(boot1, boot2);
    let mut stale = in_flight.clone();
    assert_eq!(node2.sess.open(&mut stale[2..]).err(), Some(Error::Auth));
    // The exchanges that were lost are made again.
    let call = gw2.mux.open(service::CALL, false).unwrap();
    assert_eq!(call, 1, "stream numbers start over with the session");
    gw2.mux.send(call, b"DeploySigned").unwrap();
    gw2.mux.finish(call).unwrap();
    let report = node2.mux.open(service::REPORT, false).unwrap();
    node2.mux.send(report, b"NodeUsage 41").unwrap(); // the batch that was not acknowledged, again
    settle(&mut gw2, &mut node2);
    assert_eq!(node2.drain(call), (b"DeploySigned".to_vec(), true));
    assert_eq!(gw2.drain(report), (b"NodeUsage 41".to_vec(), false));
    node2.mux.send(call, b"Deployed").unwrap();
    node2.mux.finish(call).unwrap();
    settle(&mut gw2, &mut node2);
    assert_eq!(gw2.drain(call), (b"Deployed".to_vec(), true));

    // A node that rebooted in between says so in its hello: another boot id.
    let rebooted = Accept { kk: Some((&node_key, &gws)), psk: None, line: kk::LINE_CONTROL, features: FEAT_MUX, boot_id: *b"boot0008" };
    let (init, m1) = kk::Initiator::new(&gw_key, node_key.public(), rng.bytes(), &kk::hello1(FEAT_MUX, kk::LINE_CONTROL)).unwrap();
    let a = accept(&rebooted, &m1, &rng.bytes(), || true).unwrap();
    let (_, hello) = init.finish(&a.msg2).unwrap();
    assert_ne!(hello2_parse(&hello, FEAT_MUX).boot_id, boot1);
}

#[test]
fn a_send_cut_short_is_told_when_it_can_go_on() {
    let mut rng = Rng(0x1001_0110_1001_0110);
    let cfg = Config { window: 10_000, max_streams: 4 };
    let (mut gw, mut node) = ends(&mut rng, cfg);
    let id = gw.mux.open(service::BULK, true).unwrap();
    let data = rng.vec(35_000);
    let mut fed = gw.mux.send(id, &data).unwrap();
    assert_eq!((fed, gw.mux.send_room(id)), (10_000, 0));
    assert_eq!(gw.mux.send(id, &data[fed..]).unwrap(), 0);
    let mut got = Vec::new();
    let mut told = 0;
    for _ in 0..200 {
        settle(&mut gw, &mut node);
        got.extend(node.drain(id).0);
        for e in gw.events() {
            assert_eq!(e, Event::Writable(id));
            told += 1;
            assert!(gw.mux.send_room(id) >= 5000, "told when at least half the buffer is free");
            fed += gw.mux.send(id, &data[fed..]).unwrap();
        }
    }
    assert_eq!(got, data);
    assert!((3..=8).contains(&told), "{told} times for 35 000 bytes through a 10 000 byte buffer");
}

/// An end with threads lets go of a stream as soon as its answer is written: the answer must not
/// be lost for that, what the peer still sends must not stall the peer, and the stream must not
/// stay for ever.
#[test]
fn a_released_stream_sends_what_was_queued_and_drops_what_still_comes() {
    let mut rng = Rng(0x0bad_cafe_0000_0007);
    let cfg = Config { window: 4096, max_streams: 4 };
    let (mut gw, mut node) = ends(&mut rng, cfg);

    // The node reads a request, queues an answer of two windows, finishes and lets go at once.
    let call = gw.mux.open(service::CALL, false).unwrap();
    gw.mux.send(call, b"request").unwrap();
    gw.mux.finish(call).unwrap();
    settle(&mut gw, &mut node);
    assert_eq!(node.drain(call), (b"request".to_vec(), true));
    let answer = rng.vec(4096);
    assert_eq!(node.mux.send(call, &answer).unwrap(), 4096);
    node.mux.finish(call).unwrap();
    node.mux.release(call);
    assert_eq!(node.mux.streams(), 1, "the answer is still to go out");
    let mut got = Vec::new();
    for _ in 0..8 {
        settle(&mut node, &mut gw);
        let (bytes, end) = gw.drain(call);
        got.extend(bytes);
        if end {
            break;
        }
    }
    assert_eq!(got, answer, "whole, FIN last");
    settle(&mut gw, &mut node);
    assert_eq!((gw.mux.streams(), node.mux.streams()), (0, 0), "forgotten at both ends without another call");
    assert!(node.events().iter().all(|e| !matches!(e, Event::Writable(_) | Event::Reset { .. })), "no news of a stream let go");

    // A request nobody waits to see answered: the gateway writes two windows, finishes and lets
    // go. All of it still goes out, FIN last; behind the FIN the node is told that its side is
    // not awaited — it reads the request to its end, and cannot answer.
    gw.events();
    let fire = gw.mux.open(service::CALL, false).unwrap();
    let request = rng.vec(4096);
    assert_eq!(gw.mux.send(fire, &request).unwrap(), 4096);
    gw.mux.finish(fire).unwrap();
    gw.mux.release(fire);
    let mut arrived = Vec::new();
    let mut seen = Vec::new();
    for _ in 0..8 {
        settle(&mut gw, &mut node);
        seen.extend(node.events());
        let mut buf = [0u8; 1000];
        while let Ok(Read::Bytes(n)) = node.mux.read(fire, &mut buf) {
            arrived.extend_from_slice(&buf[..n]);
        }
    }
    assert_eq!(gw.mux.streams(), 0, "gone at the gateway as soon as its last byte went out");
    assert_eq!(seen.last(), Some(&Event::Left { id: fire, code: mux::RESET_CANCEL }), "{seen:?}");
    // The whole request was read (the credit kept coming), and with its end the stream is gone.
    assert_eq!(arrived, request);
    assert_eq!(node.mux.streams(), 0);
    settle(&mut gw, &mut node);
    assert_eq!((gw.events(), node.events()), (vec![], vec![]), "and nothing more is said of it");

    // The same when the node had not read a byte yet, and lets go itself instead of reading on.
    let fire = gw.mux.open(service::CALL, false).unwrap();
    gw.mux.send(fire, b"unread").unwrap();
    gw.mux.finish(fire).unwrap();
    gw.mux.release(fire);
    settle(&mut gw, &mut node);
    assert_eq!(node.events(), [Event::Opened { id: fire, service: service::CALL, bulk: false }, Event::Readable(fire), Event::Left { id: fire, code: mux::RESET_CANCEL }]);
    assert_eq!(node.mux.streams(), 1, "kept while the request waits to be read");
    assert_eq!(node.mux.send(fire, b"an answer"), Err(StreamError::NoStream), "nobody to answer");
    assert_eq!(node.mux.readable(fire), 6);
    node.mux.reset(fire, mux::RESET_ERROR);
    assert_eq!(node.mux.streams(), 0);
    assert_eq!(settle(&mut gw, &mut node), 0, "no reset for a stream the peer has let go of");

    // The answer the gateway does not wait for any more (a reader that gave up): what the node
    // had sent is dropped on arrival, what it has not sent yet never leaves.
    let late = gw.mux.open(service::CALL, false).unwrap();
    gw.mux.send(late, b"slow one").unwrap();
    gw.mux.finish(late).unwrap();
    settle(&mut gw, &mut node);
    assert_eq!(node.drain(late), (b"slow one".to_vec(), true));
    node.events();
    assert_eq!(node.mux.send(late, &rng.vec(3000)).unwrap(), 3000);
    // One record of it reaches the gateway before it lets go, one is on the wire when it does.
    let w = node.emit(1000).unwrap();
    gw.take(&w).unwrap();
    let on_the_wire = node.emit(1000).unwrap();
    gw.mux.release(late);
    assert_eq!((gw.mux.streams(), gw.mux.buffered()), (0, 0));
    gw.take(&on_the_wire).unwrap();
    settle(&mut gw, &mut node);
    // The node had read the request to its end: for it the stream is simply over.
    assert_eq!(node.events(), [Event::Reset { id: late, code: mux::RESET_CANCEL }]);
    assert_eq!((gw.mux.streams(), node.mux.streams(), gw.mux.buffered()), (0, 0, 0));
    assert_eq!(gw.events().into_iter().filter(|e| !matches!(e, Event::Readable(_))).count(), 0);

    // A stream let go before it was finished is an exchange given up: the peer is told.
    let half = gw.mux.open(service::CALL, false).unwrap();
    gw.mux.send(half, b"half a requ").unwrap();
    settle(&mut gw, &mut node);
    node.events();
    gw.mux.release(half);
    settle(&mut gw, &mut node);
    assert_eq!(node.events(), [Event::Reset { id: half, code: mux::RESET_CANCEL }]);
    // The peer resets a stream we let go: no event here, and the stream is gone.
    let quiet = gw.mux.open(service::CALL, false).unwrap();
    gw.mux.send(quiet, b"x").unwrap();
    gw.mux.finish(quiet).unwrap();
    gw.mux.release(quiet);
    settle(&mut gw, &mut node);
    node.mux.reset(quiet, mux::RESET_ERROR);
    settle(&mut gw, &mut node);
    assert!(gw.events().is_empty());
    // The session ends: only the streams still in someone's hands are said to be over.
    let held = gw.mux.open(service::CONFIG, false).unwrap();
    let let_go = gw.mux.open(service::CALL, false).unwrap();
    gw.mux.finish(let_go).unwrap();
    gw.mux.release(let_go);
    gw.mux.link_down();
    assert_eq!(gw.events(), [Event::Reset { id: held, code: mux::RESET_LINK }]);
}
