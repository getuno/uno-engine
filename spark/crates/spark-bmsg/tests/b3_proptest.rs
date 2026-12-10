// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later

//! Property-based tests for boundary B3 (`crates/spark-bmsg`):
//! shared-memory rings (`Writer`/`Reader`), adversarial peers, `MsgHdr` gates,
//! `OpenOut`/`OpenIn` streaming transfers, `StreamCredit`, `whole`/`stream_piece`,
//! `chain_decode`, and (with `--features proto`) `Assembler` split-invariance.

use core::sync::atomic::{AtomicU64, Ordering};
use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::collections::VecDeque;

use proptest::prelude::*;
use spark_bmsg::*;

// Ring header page word offsets (fixed shared-memory layout; OFF_AUX = 192 is public).
const OFF_WPOS: usize = 0;
const OFF_RPOS: usize = 64;
const OFF_WANT: usize = 128;

fn cfg() -> ProptestConfig {
    ProptestConfig {
        cases: if cfg!(miri) { 8 } else { 512 },
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// Miri-safe shared-memory ring backing buffer.
///
/// Never hands out `&mut [u8]` over the whole buffer while `Writer`/`Reader` are alive,
/// keeping raw pointer provenance clean under both Stacked Borrows and Tree Borrows.
struct SharedRing {
    ptr: *mut u8,
    layout: Layout,
    cap: usize,
}

impl SharedRing {
    fn new(cap: usize) -> Self {
        assert!(cap.is_power_of_two() && cap >= 2 * MSG_HDR);
        let layout = Layout::from_size_align(RING_HDR + cap, 8).unwrap();
        // SAFETY: layout has non-zero size and 8-byte alignment.
        let ptr = unsafe { alloc_zeroed(layout) };
        assert!(!ptr.is_null());
        Self { ptr, layout, cap }
    }

    fn base(&self) -> *mut u8 {
        self.ptr
    }

    fn word(&self, off: usize) -> &AtomicU64 {
        assert!(off + 8 <= RING_HDR && off % 8 == 0);
        // SAFETY: `ptr` is 8-byte aligned and valid for `RING_HDR + cap` bytes.
        unsafe { &*(self.ptr.add(off) as *const AtomicU64) }
    }

    fn write_data_at(&self, pos: u64, src: &[u8]) {
        assert!(src.len() <= self.cap);
        let mask = (self.cap - 1) as u64;
        let p = (pos & mask) as usize;
        let first = (self.cap - p).min(src.len());
        // SAFETY: `[RING_HDR..RING_HDR + cap)` is within the allocation and disjoint from `src`.
        unsafe {
            let data = self.ptr.add(RING_HDR);
            core::ptr::copy_nonoverlapping(src.as_ptr(), data.add(p), first);
            if first < src.len() {
                core::ptr::copy_nonoverlapping(src.as_ptr().add(first), data, src.len() - first);
            }
        }
    }

    fn snapshot_data(&self) -> Vec<u8> {
        let mut out = vec![0u8; self.cap];
        // SAFETY: `[RING_HDR..RING_HDR + cap)` is initialized and valid for reads.
        unsafe {
            core::ptr::copy_nonoverlapping(self.ptr.add(RING_HDR), out.as_mut_ptr(), self.cap);
        }
        out
    }
}

impl Drop for SharedRing {
    fn drop(&mut self) {
        // SAFETY: allocated with the exact same `layout` in `SharedRing::new`.
        unsafe { dealloc(self.ptr, self.layout) };
    }
}

fn arb_msghdr() -> impl Strategy<Value = MsgHdr> {
    (
        any::<u32>(),
        any::<u32>(),
        any::<u64>(),
        any::<u64>(),
        any::<u64>(),
        any::<u64>(),
        any::<u64>(),
        any::<u64>(),
        any::<u64>(),
    )
        .prop_map(|(kind, len, inv, a, b, c, d, e, f)| MsgHdr {
            kind,
            len,
            inv,
            a,
            b,
            c,
            d,
            e,
            f,
        })
}

fn arb_structured_msghdr() -> impl Strategy<Value = MsgHdr> {
    let kind = prop_oneof![
        0u32..=64,
        Just(u32::MAX),
        any::<u32>(),
    ];
    let len = prop_oneof![
        0u32..=128,
        Just(EDGE_NAME as u32),
        Just(PART_MAX as u32),
        Just(OPEN_PART_MAX as u32),
        Just(CELL_MSG_MAX as u32),
        Just(CALL_MSG_MAX as u32),
        Just(GUARDIAN_CALL_MAX as u32),
        Just(EDGE_IN_BIG_MAX as u32),
        Just(EDGE_DONE_BIG_MAX as u32),
        Just(u32::MAX),
        any::<u32>(),
    ];
    let field = || {
        prop_oneof![
            0u64..=16,
            Just(MSG_HDR as u64),
            Just(EDGE_HEAD_MAX as u64),
            Just(EDGE_BODY_MAX as u64),
            Just(EDGE_OPEN_MAX),
            Just(FETCH_STREAM_BODY_MAX),
            Just(u32::MAX as u64),
            Just(u64::MAX),
            any::<u64>(),
        ]
    };
    (kind, len, field(), field(), field(), field(), field(), field(), field()).prop_map(
        |(kind, len, inv, a, b, c, d, e, f)| MsgHdr { kind, len, inv, a, b, c, d, e, f },
    )
}

#[derive(Clone, Debug)]
enum RingOp {
    Put {
        hdr: MsgHdr,
        parts: Vec<Vec<u8>>,
    },
    FreeOrWake(usize),
    PeekConsume {
        slice_off: usize,
        slice_len: usize,
    },
    Reset,
    NewAtTail,
}

fn arb_ring_op(cap: usize) -> impl Strategy<Value = RingOp> {
    let max_part = cap / 2 + 16;
    let put = (
        arb_msghdr(),
        prop::collection::vec(prop::collection::vec(any::<u8>(), 0..=max_part), 0..=4),
    )
        .prop_map(|(hdr, parts)| RingOp::Put { hdr, parts });
    let free = (0usize..=cap + 64).prop_map(RingOp::FreeOrWake);
    let peek = (0usize..=cap + 32, 0usize..=cap + 32)
        .prop_map(|(slice_off, slice_len)| RingOp::PeekConsume { slice_off, slice_len });
    prop_oneof![
        5 => put,
        4 => peek,
        2 => free,
        1 => Just(RingOp::Reset),
        1 => Just(RingOp::NewAtTail),
    ]
}

proptest! {
    #![proptest_config(cfg())]

    /// Model ring (`VecDeque`) vs real `Writer`/`Reader` on arbitrary sequences of
    /// scattered `put`, `free_or_wake`, `peek`/`payload`/`consume`, `reset`, and `new_at_tail`.
    #[test]
    fn ring_model_matches_real_writer_reader(
        (cap, ops) in prop_oneof![Just(128usize), Just(256), Just(512), Just(1024)].prop_flat_map(|cap| {
            let max_ops = if cfg!(miri) { 20 } else { 64 };
            (Just(cap), prop::collection::vec(arb_ring_op(cap), 1..=max_ops))
        })
    ) {
        let ring = SharedRing::new(cap);
        // SAFETY: `ring.base()` is valid for `RING_HDR + cap` bytes and outlives `writer`/`reader`.
        let mut writer = unsafe { Writer::new(ring.base(), cap) };
        let mut reader = unsafe { Reader::new(ring.base(), cap) };
        prop_assert_eq!(writer.cap(), cap);

        let mut model: VecDeque<(MsgHdr, Vec<u8>)> = VecDeque::new();
        let mut used: usize = 0;
        let mut want_wake = false;

        for op in ops {
            match op {
                RingOp::Put { hdr, parts } => {
                    let slices: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
                    let payload_len: usize = slices.iter().map(|s| s.len()).sum();
                    let need = MSG_HDR + payload_len;
                    let res = writer.put(&hdr, &slices);

                    if need > cap {
                        prop_assert_eq!(res, Err(RingError::TooBig));
                    } else if cap - used < need {
                        prop_assert_eq!(res, Ok(false));
                        want_wake = true;
                    } else {
                        prop_assert_eq!(res, Ok(true));
                        let mut expected_hdr = hdr;
                        expected_hdr.len = payload_len as u32;
                        let mut flat = Vec::with_capacity(payload_len);
                        for s in &slices {
                            flat.extend_from_slice(s);
                        }
                        model.push_back((expected_hdr, flat));
                        used += need;
                    }
                }
                RingOp::FreeOrWake(need) => {
                    let res = writer.free_or_wake(need);
                    if cap - used < need {
                        prop_assert_eq!(res, Ok(false));
                        want_wake = true;
                    } else {
                        prop_assert_eq!(res, Ok(true));
                    }
                }
                RingOp::PeekConsume { slice_off, slice_len } => {
                    let peeked = reader.peek();
                    match model.pop_front() {
                        None => {
                            prop_assert_eq!(peeked, Ok(None));
                        }
                        Some((exp_hdr, exp_payload)) => {
                            prop_assert_eq!(peeked, Ok(Some(exp_hdr)));
                            let got_hdr = peeked.unwrap().unwrap();

                            // Full payload read matches verbatim.
                            let mut full = vec![0xA5u8; exp_payload.len()];
                            prop_assert!(reader.payload(&got_hdr, 0, &mut full));
                            prop_assert_eq!(&full, &exp_payload);

                            // Arbitrary sub-slice or OOB read.
                            let sentinel = 0x5Au8;
                            let mut sub = vec![sentinel; slice_len];
                            let ok = reader.payload(&got_hdr, slice_off, &mut sub);
                            if slice_off.checked_add(slice_len).is_some_and(|e| e <= exp_payload.len()) {
                                prop_assert!(ok);
                                prop_assert_eq!(&sub[..], &exp_payload[slice_off..slice_off + slice_len]);
                            } else {
                                prop_assert!(!ok);
                                prop_assert!(sub.iter().all(|&b| b == sentinel));
                            }

                            let woke = reader.consume(&got_hdr);
                            prop_assert_eq!(woke, want_wake);
                            want_wake = false;
                            used -= MSG_HDR + exp_payload.len();
                        }
                    }
                }
                RingOp::Reset => {
                    let aux_before = 0xDEAD_BEEF_CAFE_BABEu64;
                    ring.word(OFF_AUX).store(aux_before, Ordering::SeqCst);
                    writer.reset();
                    reader.reset();
                    model.clear();
                    used = 0;
                    want_wake = false;
                    prop_assert_eq!(ring.word(OFF_WANT).load(Ordering::SeqCst), 0);
                    prop_assert_eq!(ring.word(OFF_AUX).load(Ordering::SeqCst), aux_before);
                    prop_assert_eq!(reader.peek(), Ok(None));
                }
                RingOp::NewAtTail => {
                    // SAFETY: `ring.base()` outlives the replacement `Reader`.
                    reader = unsafe { Reader::new_at_tail(ring.base(), cap) };
                    model.clear();
                    used = 0;
                    // `new_at_tail` advances `OFF_RPOS` without clearing `OFF_WANT`.
                    prop_assert_eq!(reader.peek(), Ok(None));
                }
            }
        }
    }

    /// Wrap-around integrity over many ring capacities with arbitrary message sizes and
    /// partial fills crossing ring boundaries repeatedly.
    #[test]
    fn ring_wrap_around_many_cycles(
        cap in prop_oneof![Just(128usize), Just(256)],
        msgs in prop::collection::vec(
            (arb_msghdr(), prop::collection::vec(any::<u8>(), 0..=64)),
            1..=if cfg!(miri) { 12 } else { 40 },
        ),
    ) {
        let ring = SharedRing::new(cap);
        // SAFETY: `ring.base()` outlives `writer` and `reader`.
        let mut writer = unsafe { Writer::new(ring.base(), cap) };
        let mut reader = unsafe { Reader::new(ring.base(), cap) };

        let mut total_bytes = 0u64;
        for (hdr, body) in msgs {
            let mut expected = hdr;
            expected.len = body.len() as u32;
            prop_assert_eq!(writer.put(&hdr, &[&body]), Ok(true));
            let got = reader.peek().unwrap().unwrap();
            prop_assert_eq!(got, expected);
            let mut out = vec![0u8; body.len()];
            prop_assert!(reader.payload(&got, 0, &mut out));
            prop_assert_eq!(&out, &body);
            let _ = reader.consume(&got);
            total_bytes += (MSG_HDR + body.len()) as u64;
        }
        prop_assert_eq!(ring.word(OFF_WPOS).load(Ordering::SeqCst), total_bytes);
        prop_assert_eq!(ring.word(OFF_RPOS).load(Ordering::SeqCst), total_bytes);
        prop_assert_eq!(reader.peek(), Ok(None));
    }

    /// Adversarial writer: arbitrary corrupted `OFF_WPOS` and arbitrary corrupted 64-byte `MsgHdr`
    /// inside the ring (including high `rpos` initialized via `Reader::new_at_tail`).
    /// `Reader::peek` and `Reader::payload` must never read out of bounds or panic.
    #[test]
    fn adversarial_writer_corrupted_header_and_positions(
        cap in prop_oneof![Just(128usize), Just(256), Just(512)],
        rpos in prop_oneof![0u64..=4096, (u64::MAX - 2048)..=u64::MAX],
        wpos_mode in 0u8..8,
        wpos_delta in 0u64..=2048,
        raw_hdr in prop::array::uniform32(any::<u8>()),
        raw_hdr_hi in prop::array::uniform32(any::<u8>()),
        corrupt_len in prop_oneof![
            Just(None),
            Just(Some(0u32)),
            Just(Some(64)),
            Just(Some(65)),
            Just(Some(128)),
            Just(Some(512)),
            Just(Some(u32::MAX)),
        ],
        probe_off in prop_oneof![0usize..=512, Just(usize::MAX - 4), Just(usize::MAX)],
        probe_len in 0usize..=128,
    ) {
        let ring = SharedRing::new(cap);
        ring.word(OFF_WPOS).store(rpos, Ordering::SeqCst);
        // SAFETY: `ring.base()` outlives `reader`; `new_at_tail` positions `reader.r = rpos`.
        let reader = unsafe { Reader::new_at_tail(ring.base(), cap) };

        let mut hdr_bytes = [0u8; MSG_HDR];
        hdr_bytes[..32].copy_from_slice(&raw_hdr);
        hdr_bytes[32..].copy_from_slice(&raw_hdr_hi);
        if let Some(l) = corrupt_len {
            hdr_bytes[4..8].copy_from_slice(&l.to_le_bytes());
        }
        ring.write_data_at(rpos, &hdr_bytes);

        let wpos = match wpos_mode {
            0 => rpos.saturating_sub(1 + (wpos_delta % 1024)), // behind rpos
            1 => rpos.saturating_add(cap as u64 + 1 + (wpos_delta % 512)), // > cap ahead
            2 => u64::MAX,
            3 => 0,
            4 => rpos.saturating_add(wpos_delta % MSG_HDR as u64), // partial header
            5 => rpos.saturating_add((MSG_HDR as u64 + (wpos_delta % (cap as u64 - MSG_HDR as u64 + 1))).min(cap as u64)),
            6 => rpos.saturating_add(cap as u64), // completely full
            _ => rpos,
        };
        ring.word(OFF_WPOS).store(wpos, Ordering::SeqCst);

        let got = reader.peek();
        if wpos < rpos || wpos - rpos > cap as u64 {
            prop_assert_eq!(got, Err(RingError::PeerBroken));
        } else {
            let avail = (wpos - rpos) as usize;
            if avail < MSG_HDR {
                prop_assert_eq!(got, Ok(None));
            } else {
                let expected = MsgHdr::from_bytes(&hdr_bytes);
                let total = MSG_HDR as u64 + expected.len as u64;
                if total > cap as u64 {
                    prop_assert_eq!(got, Err(RingError::PeerBroken));
                } else if (avail as u64) < total {
                    prop_assert_eq!(got, Ok(None));
                } else {
                    prop_assert_eq!(got, Ok(Some(expected)));
                    let mut dst = vec![0xCCu8; probe_len];
                    let ok = reader.payload(&expected, probe_off, &mut dst);
                    let in_bounds = probe_off
                        .checked_add(probe_len)
                        .is_some_and(|end| end <= expected.len as usize);
                    prop_assert_eq!(ok, in_bounds);
                    if !in_bounds {
                        prop_assert!(dst.iter().all(|&b| b == 0xCC));
                    }
                }
            }
        }
    }

    /// Adversarial reader: corrupted `OFF_RPOS` makes `Writer::put` and `Writer::free_or_wake`
    /// return `PeerBroken` without mutating `OFF_WPOS` or the ring data region.
    #[test]
    fn adversarial_reader_corrupted_rpos_rejected_by_writer(
        cap in prop_oneof![Just(128usize), Just(256)],
        advance_steps in 1usize..=6,
        bad_rpos in prop_oneof![
            Just(u64::MAX),
            Just(0u64),
            any::<u64>(),
        ],
        payload in prop::collection::vec(any::<u8>(), 0..=48),
    ) {
        let ring = SharedRing::new(cap);
        let mut writer = unsafe { Writer::new(ring.base(), cap) };
        let mut reader = unsafe { Reader::new(ring.base(), cap) };

        // Advance `writer.w` and `reader.r` legitimately to `advance_steps * MSG_HDR`.
        for _ in 0..advance_steps {
            prop_assert_eq!(writer.put(&MsgHdr::new(K_STATS, 0), &[]), Ok(true));
            let h = reader.peek().unwrap().unwrap();
            let _ = reader.consume(&h);
        }
        let wpos = ring.word(OFF_WPOS).load(Ordering::SeqCst);
        prop_assume!(bad_rpos > wpos || wpos - bad_rpos > cap as u64);

        // Now corrupt OFF_RPOS as a malicious reader.
        ring.word(OFF_RPOS).store(bad_rpos, Ordering::SeqCst);
        let before = ring.snapshot_data();

        prop_assert_eq!(writer.free_or_wake(MSG_HDR), Err(RingError::PeerBroken));
        prop_assert_eq!(writer.put(&MsgHdr::new(K_STATS, payload.len()), &[&payload]), Err(RingError::PeerBroken));
        prop_assert_eq!(ring.word(OFF_WPOS).load(Ordering::SeqCst), wpos);
        prop_assert_eq!(ring.snapshot_data(), before);
    }

    /// Direct adversarial `Reader::payload` calls with forged `MsgHdr` (including `len > cap`
    /// and `off + dst.len()` overflow) must reject out-of-bounds ranges and never touch `dst`.
    #[test]
    fn adversarial_payload_bounds_and_overflow(
        cap in prop_oneof![Just(128usize), Just(256)],
        hdr in arb_structured_msghdr(),
        off in prop_oneof![0usize..=512, Just(usize::MAX - 8), Just(usize::MAX)],
        dst_len in 0usize..=128,
    ) {
        let ring = SharedRing::new(cap);
        let reader = unsafe { Reader::new(ring.base(), cap) };
        let mut dst = vec![0xEEu8; dst_len];

        let ok = reader.payload(&hdr, off, &mut dst);
        let valid = off
            .checked_add(dst_len)
            .is_some_and(|end| end <= hdr.len as usize)
            && MSG_HDR as u64 + hdr.len as u64 <= cap as u64;
        prop_assert_eq!(ok, valid);
        if !ok {
            prop_assert!(dst.iter().all(|&b| b == 0xEE));
        }
    }

    /// `MsgHdr::from_bytes` and `MsgHdr::to_bytes` form an exact bijection over all 64-byte arrays.
    #[test]
    fn msghdr_bytes_bijection(
        lo in prop::array::uniform32(any::<u8>()),
        hi in prop::array::uniform32(any::<u8>()),
    ) {
        let mut raw = [0u8; MSG_HDR];
        raw[..32].copy_from_slice(&lo);
        raw[32..].copy_from_slice(&hi);

        let hdr = MsgHdr::from_bytes(&raw);
        prop_assert_eq!(hdr.to_bytes(), raw);
        prop_assert_eq!(MsgHdr::from_bytes(&hdr.to_bytes()), hdr);
    }

    /// All `MsgHdr` validation gates are total (no panic/overflow) and enforce documented
    /// length ceilings and unknown-kind rejection.
    #[test]
    fn msghdr_gates_enforce_bounds_and_reject_oversized_or_unknown(
        hdr in arb_structured_msghdr(),
        payload_max in prop_oneof![
            0usize..=4096,
            Just(CALL_MSG_MAX),
            Just(GUARDIAN_CALL_MAX),
            Just(EDGE_IN_BIG_MAX),
            Just(usize::MAX - MSG_HDR),
        ],
    ) {
        let len = hdr.len as usize;

        if hdr.part_ok(payload_max) {
            prop_assert_eq!(hdr.kind, K_PART);
            prop_assert!(hdr.inv != 0);
            prop_assert_eq!(hdr.d, 0);
            prop_assert_eq!(hdr.e, 0);
            prop_assert_eq!(hdr.f, 0);
            if hdr.c == 0 {
                prop_assert!(len >= 1 && len <= PART_MAX);
                prop_assert!(hdr.b >= MSG_HDR as u64);
                prop_assert!(hdr.b <= (MSG_HDR + payload_max) as u64);
                prop_assert!(hdr.a.checked_add(len as u64).is_some_and(|e| e <= hdr.b));
            } else {
                prop_assert_eq!(hdr.c, 1);
                prop_assert_eq!(len, 0);
            }
        }

        if hdr.part_open_ok() {
            prop_assert_eq!(hdr.kind, K_PART);
            prop_assert!(hdr.inv != 0);
            prop_assert_eq!(hdr.b, 0);
            prop_assert_eq!(hdr.c, 0);
            prop_assert_eq!(hdr.d, PART_OPEN);
            prop_assert!(hdr.e <= OPEN_BROKE);
            prop_assert_eq!(hdr.f, 0);
            prop_assert!(len <= OPEN_PART_MAX);
            prop_assert!(len >= 1 || hdr.e != OPEN_MORE);
            prop_assert!(hdr.a.checked_add(len as u64).is_some_and(|e| e <= EDGE_OPEN_MAX));
        }

        if hdr.valid_for_edge_open() {
            prop_assert_eq!(hdr.kind, K_EDGE_DONE);
            prop_assert!(hdr.inv != 0);
            prop_assert_eq!(hdr.f, EDGE_DONE_OPEN);
            prop_assert!(len >= 1 && len <= EDGE_HEAD_MAX);
            prop_assert_eq!(len as u64, hdr.c);
        }

        if hdr.valid_for_manager() {
            prop_assert!(len <= IN_PAYLOAD_MAX);
        }
        if hdr.valid_from_edge() {
            prop_assert!(len <= EDGE_IN_MAX.max(EDGE_CSR_MAX).max(PART_MAX));
        }
        if hdr.valid_from_edge_whole() {
            prop_assert_eq!(hdr.kind, K_EDGE_INVOKE);
            prop_assert!(len <= EDGE_IN_BIG_MAX);
        }
        if hdr.valid_for_edge() {
            prop_assert!(len <= CELL_MSG_MAX.max(EDGE_CHAIN_MAX).max(PART_MAX).max(OPEN_PART_MAX));
        }
        if hdr.valid_for_edge_whole() {
            prop_assert_eq!(hdr.kind, K_EDGE_DONE);
            prop_assert!(len <= EDGE_DONE_BIG_MAX);
            prop_assert!(hdr.c as usize <= EDGE_HEAD_MAX && hdr.c as usize <= len);
        }
        if hdr.valid_for_fetch() {
            let fetch_ceiling = (8 + FETCH_NONCE_LEN + FETCH_HEAD_MAX + EDGE_NAME + FETCH_START_BODY_MAX)
                .max(PART_MAX)
                .max(EDGE_SEALED_MAX)
                .max(TIME_REQ_MAX)
                .max(SECRET_NAME_MAX + SECRET_ALG_MAX + SECRET_DATA_MAX);
            prop_assert!(len <= fetch_ceiling);
        }
        if hdr.valid_for_fetch_whole() {
            prop_assert_eq!(hdr.kind, K_FETCH_START);
            let pre = if hdr.e & FETCH_SECRETS != 0 { 8 + FETCH_NONCE_LEN } else { 0 };
            prop_assert!(len <= pre + FETCH_HEAD_MAX + EDGE_NAME + FETCH_BIG_BODY_MAX);
        }
        if hdr.valid_from_fetch() {
            let ceiling = (FETCH_HEAD_MAX + FETCH_BODY_MAX)
                .max(FETCH_PIECE_MAX)
                .max(FETCH_KEY_LEN)
                .max(TIME_ANSWER_MAX)
                .max(FETCH_TAKEN_MAX)
                .max(SECRET_ANS_MAX);
            prop_assert!(len <= ceiling);
        }
        if hdr.valid_from_manager() {
            prop_assert!(len <= CELL_MSG_MAX.max(PART_MAX));
        }
        if hdr.valid_from_manager_whole() {
            prop_assert!(len >= 1 && len <= GUARDIAN_CALL_MAX);
        }
        if hdr.valid_for_manager_from_guardian() {
            prop_assert!(len <= CELL_MSG_MAX.max(PART_MAX));
        }
        if hdr.valid_for_manager_from_guardian_whole() {
            prop_assert!(len >= 1 && len <= CALL_MSG_MAX);
        }
        if hdr.valid_for_guardian() {
            prop_assert!(len <= DATA_MSG_MAX);
        }

        // Any length > EDGE_IN_BIG_MAX (the largest message in the entire crate) must be rejected
        // by every single gate.
        if len > EDGE_IN_BIG_MAX {
            prop_assert!(!hdr.valid_for_manager());
            prop_assert!(!hdr.valid_from_edge());
            prop_assert!(!hdr.valid_from_edge_whole());
            prop_assert!(!hdr.valid_for_edge());
            prop_assert!(!hdr.valid_for_edge_whole());
            prop_assert!(!hdr.valid_for_edge_open());
            prop_assert!(!hdr.valid_for_fetch());
            prop_assert!(!hdr.valid_for_fetch_whole());
            prop_assert!(!hdr.valid_from_fetch());
            prop_assert!(!hdr.valid_from_manager());
            prop_assert!(!hdr.valid_from_manager_whole());
            prop_assert!(!hdr.valid_for_manager_from_guardian());
            prop_assert!(!hdr.valid_for_manager_from_guardian_whole());
            prop_assert!(!hdr.valid_for_guardian());
        }

        // Unknown high kinds (> 100) are rejected by every gate.
        if hdr.kind > 100 {
            prop_assert!(!hdr.valid_for_manager());
            prop_assert!(!hdr.valid_from_edge());
            prop_assert!(!hdr.valid_from_edge_whole());
            prop_assert!(!hdr.valid_for_edge());
            prop_assert!(!hdr.valid_for_edge_whole());
            prop_assert!(!hdr.valid_for_edge_open());
            prop_assert!(!hdr.valid_for_fetch());
            prop_assert!(!hdr.valid_for_fetch_whole());
            prop_assert!(!hdr.valid_from_fetch());
            prop_assert!(!hdr.valid_from_manager());
            prop_assert!(!hdr.valid_from_manager_whole());
            prop_assert!(!hdr.valid_for_manager_from_guardian());
            prop_assert!(!hdr.valid_for_manager_from_guardian_whole());
            prop_assert!(!hdr.valid_for_guardian());
        }
    }

    /// `OpenOut` <-> `OpenIn` credit/offset protocol under valid transfers, stop signals,
    /// terminal states, and hostile interleaved headers.
    #[test]
    fn open_out_open_in_protocol_and_hostile_injections(
        xfer in 1u64..=u64::MAX,
        first_len in 1usize..=OPEN_PART_MAX,
        chunks in prop::collection::vec(0usize..=OPEN_PART_MAX + 32, 1..=16),
        end_kind in prop_oneof![Just(OPEN_END), Just(OPEN_BROKE)],
        hostile_hdr in arb_structured_msghdr(),
    ) {
        let (mut out, first_hdr) = OpenOut::start(xfer, first_len);
        prop_assert!(first_hdr.part_open_ok());
        prop_assert!(first_hdr.valid_for_edge());
        prop_assert_eq!(first_hdr.a, 0);
        prop_assert_eq!(first_hdr.len as usize, first_len);

        let mut inp = OpenIn::new(first_len);
        prop_assert_eq!(out.off, inp.next);

        // Before asking, sender cannot emit and receiver rejects any part.
        prop_assert_eq!(out.next(1, OPEN_MORE), None);
        prop_assert_eq!(inp.take(&first_hdr), OpenPart::Bad);

        // Wrong-xfer or wrong-offset K_MORE is ignored by OpenOut.
        let wrong_xfer = more(xfer.wrapping_add(1), out.off as usize, false);
        prop_assert_eq!(out.word(&wrong_xfer), None);
        let wrong_off = more(xfer, out.off as usize + 1, false);
        prop_assert_eq!(out.word(&wrong_off), None);

        // Hostile header cannot advance OpenIn when not asked.
        prop_assert_eq!(inp.take(&hostile_hdr), OpenPart::Bad);

        for n in chunks {
            let ask = inp.ask(xfer);
            prop_assert!(ask.valid_from_edge());
            prop_assert_eq!(out.word(&ask), Some(true));
            // Duplicate K_MORE at the same offset is ignored while asked.
            prop_assert_eq!(out.word(&ask), None);

            // Hostile header with wrong offset or invalid shape is rejected without moving `inp.next`.
            let saved_in = inp;
            if !hostile_hdr.part_open_ok() || hostile_hdr.a != inp.next {
                prop_assert_eq!(inp.take(&hostile_hdr), OpenPart::Bad);
                prop_assert_eq!(inp, saved_in);
            }

            let maybe_part = out.next(n, OPEN_MORE);
            if n == 0 || n > OPEN_PART_MAX || out.off.checked_add(n as u64).is_none_or(|e| e > EDGE_OPEN_MAX) {
                prop_assert_eq!(maybe_part, None);
                // Re-send a valid 1-byte piece to keep lockstep with `inp.asked`.
                let p = out.next(1, OPEN_MORE).unwrap();
                prop_assert!(p.part_open_ok());
                prop_assert_eq!(inp.take(&p), OpenPart::More);
            } else {
                let p = maybe_part.unwrap();
                prop_assert!(p.part_open_ok());
                prop_assert!(p.valid_for_edge());
                prop_assert_eq!(inp.take(&p), OpenPart::More);
            }
            prop_assert_eq!(out.off, inp.next);
            prop_assert!(!out.asked && !inp.asked);
        }

        // Terminal part (empty allowed with OPEN_END / OPEN_BROKE).
        let ask = inp.ask(xfer);
        prop_assert_eq!(out.word(&ask), Some(true));
        let final_part = out.next(0, end_kind).unwrap();
        prop_assert!(final_part.part_open_ok());
        prop_assert_eq!(inp.take(&final_part), OpenPart::End(end_kind == OPEN_END));
        prop_assert!(out.ended);

        // Once ended, no more credit is accepted and `next` always returns `None`.
        let extra_ask = inp.ask(xfer);
        prop_assert_eq!(out.word(&extra_ask), None);
        prop_assert_eq!(out.next(0, OPEN_END), None);
        // Stop signal (`b == 1`) is still recognized as `Some(false)`.
        let stop = more(xfer, out.off as usize, true);
        prop_assert_eq!(out.word(&stop), Some(false));
    }

    /// `StreamCredit` producer/consumer window accounting and hostile piece/end rejection.
    #[test]
    fn stream_credit_protocol_and_hostile_pieces(
        window in 1024u64..=FETCH_STREAM_WINDOW,
        pieces in prop::collection::vec(1usize..=FETCH_PIECE_MAX, 1..=16),
        allow_jumps in prop::collection::vec(0u64..=u64::MAX, 1..=8),
        hostile in arb_structured_msghdr(),
    ) {
        let mut prod = StreamCredit::window(window);
        let mut cons = StreamCredit::window(window);

        // `allow` is monotonic and capped at `FETCH_STREAM_BODY_MAX + FETCH_STREAM_WINDOW`.
        let mut prev_lim = prod.limit;
        for u in allow_jumps {
            let mut probe = prod;
            probe.allow(u);
            prop_assert!(probe.limit >= prev_lim);
            prop_assert!(probe.limit <= FETCH_STREAM_BODY_MAX + FETCH_STREAM_WINDOW);
            prev_lim = probe.limit;
            prod.limit = prev_lim;
        }
        // Reset producer to match consumer window for lockstep test.
        prod = StreamCredit::window(window);

        let mut consumed = 0u64;
        for req in pieces {
            // Hostile header with wrong kind / offset / zero len / over limit must not advance `cons`.
            let saved = cons;
            let expected_ok = hostile.kind == K_FETCH_PIECE
                && !cons.ended
                && hostile.len >= 1
                && hostile.a == cons.next
                && cons.next.checked_add(hostile.len as u64).is_some_and(|e| e <= cons.limit);
            if !expected_ok {
                prop_assert!(!cons.take_piece(&hostile));
                prop_assert_eq!(cons, saved);
            }

            let room = prod.room();
            if room == 0 {
                if let Some(upto) = cons.more_by(consumed, window) {
                    prod.allow(upto);
                }
            }
            let room = prod.room();
            if room == 0 {
                continue;
            }
            let n = req.min(room);
            let mut p = MsgHdr::new(K_FETCH_PIECE, n);
            p.inv = 1;
            p.a = prod.next;
            prod.sent(n);
            prop_assert!(cons.take_piece(&p));
            prop_assert_eq!(prod.next, cons.next);
            consumed = cons.next;
            if let Some(upto) = cons.more_by(consumed, window) {
                prod.allow(upto);
            }
        }

        // Wrong-total K_FETCH_END is rejected.
        let mut bad_end = MsgHdr::new(K_FETCH_END, 0);
        bad_end.inv = 1;
        bad_end.b = cons.next.wrapping_add(1);
        prop_assert!(!cons.take_end(&bad_end));
        prop_assert!(!cons.ended);

        // Exact K_FETCH_END succeeds once, then rejects repeats and further pieces.
        let mut end = MsgHdr::new(K_FETCH_END, 0);
        end.inv = 1;
        end.b = cons.next;
        prop_assert!(cons.take_end(&end));
        prop_assert!(cons.ended);
        prop_assert!(!cons.take_end(&end));
        prop_assert_eq!(cons.more_by(consumed, window), None);
    }

    /// `stream_piece` reassembled over arbitrary partitions round-trips through `whole`;
    /// arbitrary byte slices passed to `whole` never panic and strictly validate length.
    #[test]
    fn whole_and_stream_piece_roundtrip_and_totality(
        hdr in arb_msghdr(),
        payload in prop::collection::vec(any::<u8>(), 0..=256),
        cuts in prop::collection::vec(1usize..=64, 1..=32),
        arbitrary_stream in prop::collection::vec(any::<u8>(), 0..=300),
    ) {
        let mut real_hdr = hdr;
        real_hdr.len = payload.len() as u32;
        let inner = real_hdr.to_bytes();

        let total = MSG_HDR + payload.len();
        let mut gathered = Vec::with_capacity(total);
        let mut off = 0usize;
        let mut idx = 0usize;
        while off < total {
            let step = cuts[idx % cuts.len()];
            idx += 1;
            let n = step.min(total - off);
            let [a, b] = stream_piece(&inner, &payload, off, n);
            prop_assert_eq!(a.len() + b.len(), n);
            gathered.extend_from_slice(a);
            gathered.extend_from_slice(b);
            off += n;
        }
        prop_assert_eq!(gathered.len(), total);
        prop_assert_eq!(whole(&gathered), Some((real_hdr, payload.as_slice())));

        // Totality & exact-length invariant on arbitrary bytes.
        let res = whole(&arbitrary_stream);
        if arbitrary_stream.len() < MSG_HDR {
            prop_assert_eq!(res, None);
        } else {
            let parsed = MsgHdr::from_bytes(arbitrary_stream[..MSG_HDR].try_into().unwrap());
            if parsed.len as usize == arbitrary_stream.len() - MSG_HDR {
                prop_assert_eq!(res, Some((parsed, &arbitrary_stream[MSG_HDR..])));
            } else {
                prop_assert_eq!(res, None);
            }
        }
    }

    /// `chain_decode` is total, deterministic, and round-trips valid DER certificate chains.
    #[test]
    fn chain_decode_totality_and_roundtrip(
        raw in prop::collection::vec(any::<u8>(), 0..=512),
        certs in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..=64), 1..=6),
    ) {
        let r1: Option<Vec<&[u8]>> = chain_decode(&raw).map(|c| c.collect());
        let r2: Option<Vec<&[u8]>> = chain_decode(&raw).map(|c| c.collect());
        prop_assert_eq!(&r1, &r2);
        if let Some(items) = r1 {
            prop_assert!(!items.is_empty());
            let mut sum = 0usize;
            for item in &items {
                prop_assert!(!item.is_empty());
                sum += 4 + item.len();
            }
            prop_assert_eq!(sum, raw.len());
        }

        // Manual LE encoding (matches `chain_encode`) round-trips identically.
        let mut enc = Vec::new();
        for c in &certs {
            enc.extend_from_slice(&(c.len() as u32).to_le_bytes());
            enc.extend_from_slice(c);
        }
        let decoded: Vec<Vec<u8>> = chain_decode(&enc).unwrap().map(|s| s.to_vec()).collect();
        prop_assert_eq!(decoded, certs);
    }
}

#[cfg(feature = "proto")]
proptest! {
    #![proptest_config(cfg())]

    /// `chain_encode` <-> `chain_decode` exact round-trip (requires `--features proto`).
    #[test]
    fn proto_chain_encode_roundtrip(
        certs in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..=64), 1..=6),
    ) {
        let enc = chain_encode(&certs);
        let decoded: Vec<Vec<u8>> = chain_decode(&enc).unwrap().map(|s| s.to_vec()).collect();
        prop_assert_eq!(decoded, certs);
    }

    /// `Assembler::push` is split-invariant on arbitrary byte streams: feeding the stream whole
    /// produces the exact same sequence of frame/error outputs as feeding it in arbitrary chunks.
    #[test]
    fn proto_assembler_split_invariance(
        max_frame in 16usize..=512,
        input in prop::collection::vec(any::<u8>(), 0..=300),
        chunk_sizes in prop::collection::vec(1usize..=24, 1..=32),
    ) {
        fn drain_all(max_frame: usize, chunks: &[&[u8]]) -> Vec<Result<(u64, spark_proto::Frame), spark_proto::DecodeError>> {
            let mut asm = Assembler::new(max_frame);
            let mut out = Vec::new();
            for &chunk in chunks {
                let mut rest = chunk;
                while !rest.is_empty() {
                    let (used, item) = asm.push(rest);
                    assert!(used > 0, "Assembler::push made zero progress on non-empty input");
                    rest = &rest[used..];
                    if let Some(ev) = item {
                        out.push(ev);
                    }
                }
            }
            out
        }

        let whole_res = drain_all(max_frame, &[&input]);

        let mut slices = Vec::new();
        let mut off = 0usize;
        let mut i = 0usize;
        while off < input.len() {
            let n = chunk_sizes[i % chunk_sizes.len()].min(input.len() - off);
            slices.push(&input[off..off + n]);
            off += n;
            i += 1;
        }
        let split_res = drain_all(max_frame, &slices);
        prop_assert_eq!(whole_res, split_res);
    }
}
