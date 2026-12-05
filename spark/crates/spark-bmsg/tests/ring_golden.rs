// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Golden ring-offset, wrap-around, and kind-code tests for `spark-bmsg` against
//! `docs/NET_PHASE2.md` §4 (offsets 0/64/128/192, `RING_HDR = 0x1000`, `MsgHdr`,
//! `K_DEPLOY(5)`, `K_DEPLOY_SIGNED(11)`, `K_EVICT(12)`).

use spark_bmsg::{
    MsgHdr, Reader, RingError, Writer, K_DEPLOY, K_DEPLOY_SIGNED, K_EVICT, K_FRAME, K_SESSION,
    K_SESSION_ACK, MSG_HDR, OFF_AUX, RING_HDR,
};

#[test]
fn golden_ring_all_four_header_offsets_0_64_128_192_and_reset() {
    assert_eq!(RING_HDR, 0x1000);
    assert_eq!(MSG_HDR, 64);
    assert_eq!(OFF_AUX, 192);

    const CAP: usize = 256;
    let mut mem = vec![0u64; (RING_HDR + CAP) / 8];
    let base = mem.as_mut_ptr() as *mut u8;

    // Seed OFF_AUX (byte offset 192 = word 24): ring code MUST NOT touch or clear it.
    let aux_sentinel = 0xdead_beef_cafe_babeu64;
    mem[192 / 8] = aux_sentinel;

    let mut w = unsafe { Writer::new(base, CAP) };
    let mut r = unsafe { Reader::new(base, CAP) };

    // Fill ring with two 128-byte messages (64B hdr + 64B body each = 256B = CAP).
    let body = [0x42u8; 64];
    assert_eq!(w.put(&MsgHdr::new(K_FRAME, 0), &[&body]).unwrap(), true);
    assert_eq!(mem[0 / 8], 128, "offset 0 = WPOS must be 128");
    assert_eq!(mem[64 / 8], 0, "offset 64 = RPOS must be 0");
    assert_eq!(mem[128 / 8], 0, "offset 128 = WANT must be 0");
    assert_eq!(mem[192 / 8], aux_sentinel, "offset 192 = OFF_AUX must stay untouched");

    assert_eq!(w.put(&MsgHdr::new(K_FRAME, 0), &[&body]).unwrap(), true);
    assert_eq!(mem[0 / 8], 256, "offset 0 = WPOS must be 256");

    // Next put does not fit -> returns Ok(false) and sets offset 128 (WANT) = 1.
    assert_eq!(w.put(&MsgHdr::new(K_FRAME, 0), &[&[1]]).unwrap(), false);
    assert_eq!(mem[128 / 8], 1, "offset 128 = WANT must be set to 1 when full");
    assert_eq!(mem[192 / 8], aux_sentinel);

    // Reader consumes first message -> advances offset 64 (RPOS) = 128 and clears WANT -> 0.
    let h1 = r.peek().unwrap().unwrap();
    assert!(r.consume(&h1), "consume must report writer was waiting");
    assert_eq!(mem[64 / 8], 128, "offset 64 = RPOS must advance to 128");
    assert_eq!(mem[128 / 8], 0, "offset 128 = WANT must be cleared to 0");
    assert_eq!(mem[192 / 8], aux_sentinel);

    // Wrap-around across RING_HDR + CAP boundary: write 96B msg (64B hdr + 32B body) at pos 256 -> wraps to 0..96.
    let wrap_body = [0x99u8; 32];
    let mut wrap_hdr = MsgHdr::new(K_SESSION_ACK, 0);
    wrap_hdr.a = 0x1122_3344_5566_7788;
    assert_eq!(w.put(&wrap_hdr, &[&wrap_body]).unwrap(), true);
    assert_eq!(mem[0 / 8], 352);
    // Verify wrapped header bytes land right at RING_HDR (0x1000) because 256 & 255 == 0.
    let at_ring_start = unsafe { core::slice::from_raw_parts(base.add(RING_HDR), 96) };
    assert_eq!(&at_ring_start[0..4], &K_SESSION_ACK.to_le_bytes());
    assert_eq!(&at_ring_start[4..8], &32u32.to_le_bytes());
    assert_eq!(&at_ring_start[16..24], &0x1122_3344_5566_7788u64.to_le_bytes());
    assert_eq!(&at_ring_start[64..96], &wrap_body);

    // Reset clears WPOS(0), RPOS(64), WANT(128) to 0, while preserving OFF_AUX(192).
    mem[128 / 8] = 1;
    w.reset();
    r.reset();
    assert_eq!(mem[0 / 8], 0);
    assert_eq!(mem[64 / 8], 0);
    assert_eq!(mem[128 / 8], 0);
    assert_eq!(mem[192 / 8], aux_sentinel, "reset() must preserve OFF_AUX at offset 192");

    // Writer detects corrupted RPOS ahead of WPOS.
    mem[64 / 8] = 8;
    assert_eq!(w.put(&MsgHdr::new(K_SESSION, 0), &[]), Err(RingError::PeerBroken));
}

#[test]
fn golden_deploy_deploy_signed_evict_constants_and_header_bytes() {
    assert_eq!(K_DEPLOY, 5);
    assert_eq!(K_DEPLOY_SIGNED, 11);
    assert_eq!(K_EVICT, 12);

    // Hand-built 64-byte LE header for K_DEPLOY_SIGNED (11) with all 6 fields a..f set.
    let mut raw = [0u8; 64];
    raw[0..4].copy_from_slice(&11u32.to_le_bytes()); // kind = K_DEPLOY_SIGNED
    raw[4..8].copy_from_slice(&318u32.to_le_bytes()); // len = 1 + 5 + 312
    raw[8..16].copy_from_slice(&0u64.to_le_bytes()); // inv = 0
    raw[16..24].copy_from_slice(&100u64.to_le_bytes()); // a = deploy
    raw[24..32].copy_from_slice(&200u64.to_le_bytes()); // b = tenant
    raw[32..40].copy_from_slice(&(128u64 << 20).to_le_bytes()); // c = mem_bytes
    raw[40..48].copy_from_slice(&8u64.to_le_bytes()); // d = max_cells
    raw[48..56].copy_from_slice(&2u64.to_le_bytes()); // e = warm_max
    raw[56..64].copy_from_slice(&60_000u64.to_le_bytes()); // f = idle_ms

    let hdr = MsgHdr::from_bytes(&raw);
    assert_eq!(hdr.kind, K_DEPLOY_SIGNED);
    assert_eq!(hdr.len, 318);
    assert_eq!((hdr.inv, hdr.a, hdr.b, hdr.c, hdr.d, hdr.e, hdr.f), (0, 100, 200, 128 << 20, 8, 2, 60_000));
    assert_eq!(hdr.to_bytes(), raw);
    assert!(hdr.valid_for_manager());

    // Hand-built 64-byte LE header for K_EVICT (12): len=0, a=deploy.
    let mut evict_raw = [0u8; 64];
    evict_raw[0..4].copy_from_slice(&12u32.to_le_bytes());
    evict_raw[16..24].copy_from_slice(&77u64.to_le_bytes());
    let evict = MsgHdr::from_bytes(&evict_raw);
    assert_eq!(evict.kind, K_EVICT);
    assert_eq!(evict.len, 0);
    assert_eq!(evict.a, 77);
    assert!(evict.valid_for_manager());
    assert_eq!(evict.to_bytes(), evict_raw);
}

#[cfg(feature = "proto")]
#[test]
fn golden_proto_translation_for_deploy_5_deploy_signed_11_evict_12_and_overlong_sig() {
    use spark_bmsg::{frame_to_msgs, Xlate, APP_NAME_MAX, K_ARTIFACT, SIGNED_LEN};
    use spark_proto::{ArtifactKind, Frame};

    // 1. Deprecated K_DEPLOY (5): broker forwards code(+bundle) hashes with a..f so manager refuses
    //    with Frame::Deployed { deploy: h.a, error: Some(...) }. Note discrepancy with NET_PHASE2 §4
    //    table which wrote "—" for header numbers and data.
    match frame_to_msgs(
        0,
        Frame::Deploy {
            deploy: 55,
            tenant: 9,
            code: [0x11; 32],
            bundle: Some([0x22; 32]),
            mem_bytes: 64 << 20,
            max_cells: 2,
            warm_max: 1,
            idle_ms: 5_000,
        },
    ) {
        Xlate::Msgs(msgs) => {
            assert_eq!(msgs.len(), 1);
            let (h, p) = &msgs[0];
            assert_eq!(h.kind, K_DEPLOY);
            assert_eq!(h.len, 64);
            assert_eq!((h.a, h.b, h.c, h.d, h.e, h.f), (55, 9, 64 << 20, 2, 1, 5_000));
            assert_eq!(&p[..32], &[0x11; 32]);
            assert_eq!(&p[32..64], &[0x22; 32]);
            assert!(h.valid_for_manager());
        }
        _ => panic!("expected Xlate::Msgs for deprecated Frame::Deploy"),
    }

    // 2. K_DEPLOY_SIGNED (11) malformed shapes are rejected immediately by broker as Xlate::Reply.
    for (app, sig_len, label) in [
        (vec![], SIGNED_LEN, "empty app name"),
        (vec![b'a'; APP_NAME_MAX + 1], SIGNED_LEN, "app name > 63"),
        (b"ok".to_vec(), SIGNED_LEN - 1, "signed len 311"),
        (b"ok".to_vec(), SIGNED_LEN + 1, "signed len 313"),
    ] {
        match frame_to_msgs(
            0,
            Frame::DeploySigned {
                deploy: 17,
                tenant: 1,
                app,
                signed: vec![0xaa; sig_len],
                mem_bytes: 64 << 20,
                max_cells: 1,
                warm_max: 0,
                idle_ms: 1000,
            },
        ) {
            Xlate::Reply(replies) => {
                assert_eq!(replies.len(), 1, "{label}");
                match &replies[0].1 {
                    Frame::Deployed { deploy, error } => {
                        assert_eq!(*deploy, 17, "{label}");
                        assert!(error.is_some(), "{label} must return refusal error");
                    }
                    other => panic!("{label}: unexpected reply {other:?}"),
                }
            }
            _ => panic!("{label}: expected Xlate::Reply"),
        }
    }

    // 3. K_EVICT (12): zero-length payload, deploy id in h.a.
    match frame_to_msgs(0, Frame::Evict { deploy: 88 }) {
        Xlate::Msgs(msgs) => {
            assert_eq!(msgs.len(), 1);
            let (h, p) = &msgs[0];
            assert_eq!(h.kind, K_EVICT);
            assert_eq!(h.len, 0);
            assert_eq!(h.a, 88);
            assert!(p.is_empty());
            assert!(h.valid_for_manager());
        }
        _ => panic!("expected Xlate::Msgs for Frame::Evict"),
    }

    // 4. K_ARTIFACT (3) with sig.len() > SIGNED_LEN (312): broker truncates to SIGNED_LEN - 1 (311)
    //    so it passes valid_for_manager() and reaches the manager for refusal.
    match frame_to_msgs(
        0,
        Frame::Artifact {
            hash: [0x33; 32],
            len: 4096,
            kind: ArtifactKind::Module,
            sig: vec![0x77; SIGNED_LEN + 50],
        },
    ) {
        Xlate::Msgs(msgs) => {
            let (h, p) = &msgs[0];
            assert_eq!(h.kind, K_ARTIFACT);
            assert_eq!(p.len(), 32 + SIGNED_LEN - 1);
            assert!(h.valid_for_manager());
        }
        _ => panic!("expected Xlate::Msgs for overlong artifact sig"),
    }
}
