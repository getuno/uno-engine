// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Golden wire-byte tests for `spark-bmsg` verified against `docs/NET_PHASE2.md` §4
//! (hand-constructed 64-byte headers, ring offsets, and manager validation bounds).
use spark_bmsg::{
    MsgHdr, Reader, RingError, Writer, APP_NAME_MAX, CELL_MSG_MAX, CHUNK_MAX, K_ARTIFACT,
    K_CANCEL, K_CHUNK, K_DEPLOY, K_DEPLOY_SIGNED, K_EVICT, K_FRAME, K_INVOKE, K_LINK_DOWN,
    K_RESULT, K_SESSION, K_SESSION_ACK, K_STATS, K_UNDEPLOY, MSG_HDR, OFF_AUX, RESULT_MAX,
    RING_HDR, SIGNED_LEN,
};

#[test]
fn golden_msghdr_64_byte_little_endian_layout() {
    assert_eq!(MSG_HDR, 64);
    assert_eq!(RING_HDR, 0x1000);
    assert_eq!(OFF_AUX, 192);
    assert_eq!(CELL_MSG_MAX, (1 << 20) - 64);
    assert_eq!(CHUNK_MAX, 1 << 20);
    assert_eq!(SIGNED_LEN, 312);
    assert_eq!(APP_NAME_MAX, 63);

    // Hand-constructed 64-byte header:
    //   0..4   kind = K_INVOKE (7)
    //   4..8   len  = 0x0000_0123
    //   8..16  inv  = 0x0102_0304_0506_0708
    //   16..24 a    = 11
    //   24..32 b    = 22
    //   32..40 c    = 33
    //   40..48 d    = 44
    //   48..56 e    = 55
    //   56..64 f    = 66
    let mut raw = [0u8; 64];
    raw[0..4].copy_from_slice(&7u32.to_le_bytes());
    raw[4..8].copy_from_slice(&0x123u32.to_le_bytes());
    raw[8..16].copy_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
    raw[16..24].copy_from_slice(&11u64.to_le_bytes());
    raw[24..32].copy_from_slice(&22u64.to_le_bytes());
    raw[32..40].copy_from_slice(&33u64.to_le_bytes());
    raw[40..48].copy_from_slice(&44u64.to_le_bytes());
    raw[48..56].copy_from_slice(&55u64.to_le_bytes());
    raw[56..64].copy_from_slice(&66u64.to_le_bytes());

    let parsed = MsgHdr::from_bytes(&raw);
    let expected = MsgHdr {
        kind: K_INVOKE,
        len: 0x123,
        inv: 0x0102_0304_0506_0708,
        a: 11,
        b: 22,
        c: 33,
        d: 44,
        e: 55,
        f: 66,
    };
    assert_eq!(parsed, expected);
    assert_eq!(expected.to_bytes(), raw);
}

#[test]
fn golden_message_kind_numbers_and_manager_gate_bounds() {
    // Stable numeric message kinds (NET_PHASE2 §4 + signing/eviction extensions)
    assert_eq!(K_SESSION, 1);
    assert_eq!(K_LINK_DOWN, 2);
    assert_eq!(K_ARTIFACT, 3);
    assert_eq!(K_CHUNK, 4);
    assert_eq!(K_DEPLOY, 5);
    assert_eq!(K_UNDEPLOY, 6);
    assert_eq!(K_INVOKE, 7);
    assert_eq!(K_RESULT, 8);
    assert_eq!(K_CANCEL, 9);
    assert_eq!(K_STATS, 10);
    assert_eq!(K_DEPLOY_SIGNED, 11);
    assert_eq!(K_EVICT, 12);
    assert_eq!(K_FRAME, 64);
    assert_eq!(K_SESSION_ACK, 65);

    // Zero-payload kinds
    for k in [K_SESSION, K_LINK_DOWN, K_UNDEPLOY, K_CANCEL, K_STATS, K_EVICT] {
        assert!(MsgHdr::new(k, 0).valid_for_manager());
        assert!(!MsgHdr::new(k, 1).valid_for_manager());
    }

    // K_ARTIFACT: 32..=32+SIGNED_LEN, b (ArtifactKind) in 0..=2
    for b in 0..=2u64 {
        let mut h = MsgHdr::new(K_ARTIFACT, 32);
        h.b = b;
        assert!(h.valid_for_manager());
        h.len = (32 + SIGNED_LEN) as u32;
        assert!(h.valid_for_manager());
        h.len = 31;
        assert!(!h.valid_for_manager());
        h.len = (32 + SIGNED_LEN + 1) as u32;
        assert!(!h.valid_for_manager());
    }
    let mut bad_kind = MsgHdr::new(K_ARTIFACT, 32);
    bad_kind.b = 3;
    assert!(!bad_kind.valid_for_manager());

    // K_CHUNK: 33..=32+CHUNK_MAX
    assert!(!MsgHdr::new(K_CHUNK, 32).valid_for_manager());
    assert!(MsgHdr::new(K_CHUNK, 33).valid_for_manager());
    assert!(MsgHdr::new(K_CHUNK, 32 + CHUNK_MAX).valid_for_manager());
    assert!(!MsgHdr::new(K_CHUNK, 32 + CHUNK_MAX + 1).valid_for_manager());

    // K_DEPLOY: 32 or 64 only
    assert!(MsgHdr::new(K_DEPLOY, 32).valid_for_manager());
    assert!(MsgHdr::new(K_DEPLOY, 64).valid_for_manager());
    assert!(!MsgHdr::new(K_DEPLOY, 0).valid_for_manager());
    assert!(!MsgHdr::new(K_DEPLOY, 48).valid_for_manager());

    // K_DEPLOY_SIGNED: 1(len) + 1..=63(name) + 312(signed) -> 314..=376
    assert!(!MsgHdr::new(K_DEPLOY_SIGNED, 1 + SIGNED_LEN).valid_for_manager());
    assert!(MsgHdr::new(K_DEPLOY_SIGNED, 2 + SIGNED_LEN).valid_for_manager());
    assert!(MsgHdr::new(K_DEPLOY_SIGNED, 1 + APP_NAME_MAX + SIGNED_LEN).valid_for_manager());
    assert!(!MsgHdr::new(K_DEPLOY_SIGNED, 2 + APP_NAME_MAX + SIGNED_LEN).valid_for_manager());

    // K_INVOKE: 1..=CELL_MSG_MAX; K_RESULT: 1..=RESULT_MAX (a result streams in as one inbound payload)
    for (k, max) in [(K_INVOKE, CELL_MSG_MAX), (K_RESULT, RESULT_MAX)] {
        assert!(!MsgHdr::new(k, 0).valid_for_manager());
        assert!(MsgHdr::new(k, 1).valid_for_manager());
        assert!(MsgHdr::new(k, max).valid_for_manager());
        assert!(!MsgHdr::new(k, max + 1).valid_for_manager());
    }

    // Manager -> broker kinds and unknown kinds are NOT valid broker -> manager messages
    assert!(!MsgHdr::new(K_FRAME, 16).valid_for_manager());
    assert!(!MsgHdr::new(K_SESSION_ACK, 0).valid_for_manager());
    assert!(!MsgHdr::new(0, 0).valid_for_manager());
    assert!(!MsgHdr::new(999, 0).valid_for_manager());
}

#[test]
fn golden_ring_header_word_offsets_and_peer_corruption() {
    const CAP: usize = 256;
    let mut mem = vec![0u64; (RING_HDR + CAP) / 8];
    let base = mem.as_mut_ptr() as *mut u8;
    let mut w = unsafe { Writer::new(base, CAP) };
    let mut r = unsafe { Reader::new(base, CAP) };

    let mut h = MsgHdr::new(K_SESSION, 0);
    h.a = 42;
    assert_eq!(w.put(&h, &[b"abcd"]).unwrap(), true);

    // Byte offset 0 = WPOS = 64 + 4 = 68; offset 64 = RPOS = 0
    assert_eq!(mem[0], 68);
    assert_eq!(mem[64 / 8], 0);
    // Data starts right at RING_HDR (0x1000): first 4 bytes are kind=1 LE
    let raw_bytes = unsafe { core::slice::from_raw_parts(base.add(RING_HDR), 68) };
    assert_eq!(&raw_bytes[0..4], &1u32.to_le_bytes());
    assert_eq!(&raw_bytes[4..8], &4u32.to_le_bytes());
    assert_eq!(&raw_bytes[16..24], &42u64.to_le_bytes());
    assert_eq!(&raw_bytes[64..68], b"abcd");

    let got = r.peek().unwrap().unwrap();
    assert_eq!(got.kind, K_SESSION);
    assert_eq!(got.a, 42);
    assert_eq!(got.len, 4);
    r.consume(&got);
    assert_eq!(mem[64 / 8], 68);

    // Corrupt WPOS to exceed CAP ahead of RPOS -> Reader detects PeerBroken
    mem[0] = 68 + CAP as u64 + 1;
    assert_eq!(r.peek(), Err(RingError::PeerBroken));
}

#[cfg(feature = "proto")]
#[test]
fn golden_frame_to_msgs_translation_matches_contract() {
    use spark_bmsg::{frame_to_msgs, Xlate};
    use spark_proto::{ArtifactKind, Frame};

    // ArtifactOffer sets K_ARTIFACT with c = 1 and payload = hash(32) || sig
    let hash = [0xaa; 32];
    let sig = vec![0x55; SIGNED_LEN];
    match frame_to_msgs(0, Frame::ArtifactOffer { hash, len: 1234, kind: ArtifactKind::Component, sig: sig.clone() }) {
        Xlate::Msgs(msgs) => {
            assert_eq!(msgs.len(), 1);
            let (h, p) = &msgs[0];
            assert_eq!(h.kind, K_ARTIFACT);
            assert_eq!(h.a, 1234);
            assert_eq!(h.b, 1); // Component
            assert_eq!(h.c, 1); // offer flag
            assert_eq!(p.len(), 32 + SIGNED_LEN);
            assert_eq!(&p[..32], &hash);
            assert_eq!(&p[32..], &sig[..]);
            assert!(h.valid_for_manager());
        }
        _ => panic!("expected Xlate::Msgs"),
    }

    // DeploySigned packs u8 app_len || app || signed(312) and puts 6 numeric fields into a..f
    match frame_to_msgs(
        0,
        Frame::DeploySigned {
            deploy: 9,
            tenant: 77,
            app: b"demo".to_vec(),
            signed: sig.clone(),
            mem_bytes: 128 << 20,
            max_cells: 4,
            warm_max: 1,
            idle_ms: 30_000,
        },
    ) {
        Xlate::Msgs(msgs) => {
            assert_eq!(msgs.len(), 1);
            let (h, p) = &msgs[0];
            assert_eq!((h.kind, h.a, h.b, h.c, h.d, h.e, h.f), (K_DEPLOY_SIGNED, 9, 77, 128 << 20, 4, 1, 30_000));
            assert_eq!(p[0], 4);
            assert_eq!(&p[1..5], b"demo");
            assert_eq!(&p[5..], &sig[..]);
            assert!(h.valid_for_manager());
        }
        _ => panic!("expected Xlate::Msgs"),
    }
}
