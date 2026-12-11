// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Kani proofs of the ring between two PDs that do not trust each other (bounded model checking:
//! every value within the stated bounds, not samples). The peer — the broker, the edge, the fetch
//! PD, ultimately whatever a cell made them write — controls everything in the shared region: its
//! published position, every data byte, every header byte. Run one at a time (the writer's
//! proofs and `copy_model_is_a_copy` need `-Z stubbing`, see `copy_bytes`):
//!
//! ```text
//! cargo kani -p spark-bmsg --exact --harness kani_proofs::reader_peek_survives_a_hostile_writer
//! cargo kani -p spark-bmsg --exact --harness kani_proofs::reader_payload_and_consume_stay_in_the_message
//! cargo kani -p spark-bmsg --exact --harness kani_proofs::payload_never_leaves_the_ring
//! cargo kani -p spark-bmsg --exact --harness kani_proofs::copy_model_is_a_copy -Z stubbing
//! cargo kani -p spark-bmsg --exact --harness kani_proofs::writer_refuses_or_waits_for_a_hostile_reader -Z stubbing
//! cargo kani -p spark-bmsg --exact --harness kani_proofs::writer_refuses_a_message_larger_than_the_ring -Z stubbing
//! cargo kani -p spark-bmsg --exact --harness kani_proofs::writer_writes_only_its_message -Z stubbing
//! cargo kani -p spark-bmsg --exact --harness kani_proofs::header_codec_is_one_to_one
//! cargo kani -p spark-bmsg --exact --harness kani_proofs::gates_never_panic_and_bound_every_message
//! ```
//!
//! Bounds: a ring of [`CAP`] = 128 data bytes (the product's is 2 MiB; the ring code takes the
//! capacity as a parameter and uses it only through `& (cap - 1)` and comparisons, so 128 is the
//! smallest power of two that still holds a header and a payload, and wrap-around at every offset
//! is covered). The private positions (`Reader::r`, `Writer::w`) are any value below 2^62: a ring
//! that has carried 2^62 bytes (146 years at 1 GB/s) is out of scope.

use super::*;
use core::sync::atomic::Ordering::Relaxed;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, AtomicUsize};

/// Data bytes of the ring under proof.
const CAP: usize = 128;
/// The private positions are below this (see the module's bounds).
const POS_MAX: u64 = 1 << 62;
/// The production rings' capacity (`BK_RING_CAP`, the edge's and fetch PD's `CELL_RING_CAP`).
const PROD_RING: usize = 2 << 20;

/// The shared region: the header page and the data area, one byte array (one object, as the
/// mapping is). Under Kani the header page is 256 bytes ([`RING_HDR`]; 4 KiB in the product):
/// the ring code uses it only as the data area's offset, and a 4 KiB page made every write at a
/// variable offset too large for the model checker on 4 GB.
type Region = [u8; REGION];
/// Bytes of [`Region`].
const REGION: usize = RING_HDR + CAP;

/// A region whose data area and the peer's published word `off` are anything at all.
fn hostile(off: usize, word: u64) -> Region {
    let mut r = [0u8; RING_HDR + CAP];
    let data: [u8; CAP] = kani::any();
    r[RING_HDR..].copy_from_slice(&data);
    r[off..off + 8].copy_from_slice(&word.to_ne_bytes());
    r
}

fn base(reg: &mut Region) -> *mut u8 {
    reg.as_mut_ptr()
}

/// The header word at `off`.
fn word(reg: &Region, off: usize) -> u64 {
    u64::from_ne_bytes(reg[off..off + 8].try_into().unwrap())
}

/// The data area as it is now.
fn data(reg: &Region) -> [u8; CAP] {
    reg[RING_HDR..].try_into().unwrap()
}

/// Stream position `p` lies at this byte of the data area (the spec of wrap-around; `CAP` is a
/// power of two, so this is `p mod CAP`).
fn slot(p: u64) -> usize {
    (p & (CAP as u64 - 1)) as usize
}

/// A reader at any position of its own below [`POS_MAX`], over a region whose data bytes and
/// published write position are anything at all.
fn hostile_reader(reg: &mut Region) -> (Reader, u64) {
    let r0: u64 = kani::any();
    kani::assume(r0 < POS_MAX);
    let mut rd = unsafe { Reader::new(base(reg), CAP) };
    rd.r = r0;
    (rd, r0)
}

/// `peek` facing a writer that publishes any position and any bytes: it never reads outside the
/// region; it refuses exactly the impossible positions (behind the reader, or more than the ring
/// ahead) and the lengths that cannot fit the ring; it waits while the message is not all
/// published; a header it returns is the 64 bytes at the reader's position, and the whole message
/// lies inside what the writer published and inside the ring.
#[kani::proof]
#[kani::unwind(9)]
fn reader_peek_survives_a_hostile_writer() {
    let wpos: u64 = kani::any();
    let mut reg = hostile(OFF_WPOS, wpos);
    let data = data(&reg);
    let (rd, r0) = hostile_reader(&mut reg);

    let got = rd.peek();
    if wpos < r0 || wpos - r0 > CAP as u64 {
        assert!(matches!(got, Err(RingError::PeerBroken)));
        return;
    }
    let avail = wpos - r0;
    if avail < MSG_HDR as u64 {
        assert!(matches!(got, Ok(None)));
        return;
    }
    // the header's length field as it lies in the ring (bytes 4..8 at the reader's position)
    let len = u32::from_le_bytes([data[slot(r0 + 4)], data[slot(r0 + 5)], data[slot(r0 + 6)], data[slot(r0 + 7)]]) as u64;
    match got {
        Err(RingError::PeerBroken) => assert!(MSG_HDR as u64 + len > CAP as u64),
        Err(RingError::TooBig) => panic!("peek never says TooBig"),
        Ok(None) => assert!(MSG_HDR as u64 + len <= CAP as u64 && MSG_HDR as u64 + len > avail),
        Ok(Some(h)) => {
            let i: usize = kani::any();
            kani::assume(i < MSG_HDR);
            assert!(h.to_bytes()[i] == data[slot(r0 + i as u64)]);
            assert!(h.len as u64 == len);
            assert!(MSG_HDR as u64 + len <= avail && avail <= CAP as u64);
        }
    }
}

/// After a `peek` that returned a message: `payload` copies exactly the asked bytes of that
/// message (any range, up to the largest payload a ring of [`CAP`] holds) and refuses every range
/// outside it; `consume` moves the reader to the message's end — never past what the writer
/// published — and publishes that.
#[kani::proof]
#[kani::unwind(9)]
fn reader_payload_and_consume_stay_in_the_message() {
    let wpos: u64 = kani::any();
    let mut reg = hostile(OFF_WPOS, wpos);
    let data = data(&reg);
    let (mut rd, r0) = hostile_reader(&mut reg);
    let Ok(Some(h)) = rd.peek() else { return };

    let off: usize = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= CAP - MSG_HDR);
    let mut dst = [0u8; CAP - MSG_HDR];
    let ok = rd.payload(&h, off, &mut dst[..n]);
    let inside = off.checked_add(n).is_some_and(|end| end <= h.len as usize);
    assert!(ok == inside);
    if ok {
        let k: usize = kani::any();
        kani::assume(k < n);
        assert!(dst[k] == data[slot(r0 + (MSG_HDR + off + k) as u64)]);
    }

    rd.consume(&h);
    assert!(rd.r == r0 + MSG_HDR as u64 + h.len as u64);
    assert!(rd.r <= wpos);
    assert!(word(&reg, OFF_RPOS) == rd.r);
}

/// The payload copy with any header at all (not only one `peek` returned) and any range never
/// leaves the data area, and never copies a range that is not inside the header's length.
#[kani::proof]
#[kani::unwind(9)]
fn payload_never_leaves_the_ring() {
    let mut reg = hostile(OFF_WPOS, kani::any());
    let r0: u64 = kani::any();
    kani::assume(r0 < POS_MAX);
    let mut rd = unsafe { Reader::new(base(&mut reg), CAP) };
    rd.r = r0;
    let h = MsgHdr::from_bytes(&kani::any());
    let off: usize = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= CAP);
    let mut dst = [0u8; CAP];
    if rd.payload(&h, off, &mut dst[..n]) {
        assert!(off + n <= h.len as usize && MSG_HDR + h.len as usize <= CAP);
    }
}

/// What [`copy_bytes`] watches in the writer's proofs: where the data area under proof starts, one
/// byte of it (any byte — the harness picks it symbolically), the last value a copy put there, and
/// whether any copy of at least one byte went into the data area at all.
static DATA_AT: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
static WATCH_J: AtomicUsize = AtomicUsize::new(usize::MAX);
static WATCH_HIT: AtomicBool = AtomicBool::new(false);
static WATCH_VAL: AtomicU8 = AtomicU8::new(0);
static COPIED: AtomicBool = AtomicBool::new(false);

/// The writer's proofs check `put` with `core::ptr::copy_nonoverlapping` replaced by this copy.
/// Any copy: the ranges are asserted not to overlap and every byte read from `src` is checked in
/// bounds by Kani. A copy into the data area under proof is asserted to lie inside it, and instead
/// of writing the area it records what a copy would leave in the watched byte (`src`'s byte that
/// falls on it, the last copy winning) and that something was copied; the writer never reads the
/// data area back (`Writer::put` reads only the reader's position), so not writing it changes
/// nothing `put` does. Any other copy (the header codec's 4- and 8-byte fields) is asserted to be
/// at most 8 bytes and done byte by byte. That this is a copy is [`copy_model_is_a_copy`]. Kani's
/// own model of a copy of variable length at a variable offset, and every model that writes the
/// region byte by byte, exhaust 4 GB in the writer's proofs; the reader's proofs keep Kani's model.
unsafe fn copy_bytes<T>(src: *const T, dst: *mut T, count: usize) {
    let n = count * core::mem::size_of::<T>();
    let (s, d) = (src as *const u8, dst as *mut u8);
    assert!(n == 0 || s as usize + n <= d as usize || d as usize + n <= s as usize);
    let at = DATA_AT.load(Relaxed);
    let (a, da) = (at as usize, d as usize);
    if !at.is_null() && da >= a && da <= a + CAP {
        let off = da - a;
        assert!(off + n <= CAP);
        if n > 0 {
            COPIED.store(true, Relaxed);
        }
        let j = WATCH_J.load(Relaxed);
        if j >= off && j < off + n {
            WATCH_VAL.store(unsafe { *s.add(j - off) }, Relaxed);
            WATCH_HIT.store(true, Relaxed);
        }
    } else {
        assert!(n <= 8);
        let mut i = 0;
        while i < 8 {
            if i < n {
                unsafe { *d.add(i) = *s.add(i) };
            }
            i += 1;
        }
    }
}

/// A writer over `reg`, whose data area [`copy_bytes`] watches at byte `j`; nothing copied yet.
fn writer_over(reg: &mut Region, j: usize) -> Writer {
    DATA_AT.store(unsafe { base(reg).add(RING_HDR) }, Relaxed);
    WATCH_J.store(j, Relaxed);
    WATCH_HIT.store(false, Relaxed);
    COPIED.store(false, Relaxed);
    unsafe { Writer::new(base(reg), CAP) }
}

/// Did a copy write data byte `j` (the watched one), and with what last.
fn watched() -> Option<u8> {
    WATCH_HIT.load(Relaxed).then(|| WATCH_VAL.load(Relaxed))
}

/// Was anything (at least one byte) copied into the data area.
fn copied() -> bool {
    COPIED.load(Relaxed)
}

/// Any data byte `j`.
fn any_j() -> usize {
    let j: usize = kani::any();
    kani::assume(j < CAP);
    j
}

/// [`copy_bytes`] is a copy: through `copy_from_slice` (which calls `copy_nonoverlapping`), any
/// slice of up to `CAP` bytes copied to any place inside the data area is recorded as copied
/// exactly when it is not empty, and the watched byte `j` (any `j`) is recorded with `src`'s byte
/// exactly when `j` lies in the range written; a field of up to 8 bytes copied into a local array
/// (as the header codec does) lands there byte for byte and is not taken for a copy into the ring.
#[kani::proof]
#[kani::unwind(9)]
#[kani::stub(core::ptr::copy_nonoverlapping, copy_bytes)]
fn copy_model_is_a_copy() {
    let mut reg = any_region();
    let j = any_j();
    let _ = writer_over(&mut reg, j);
    let src: [u8; CAP] = kani::any();
    let (off, n): (usize, usize) = (kani::any(), kani::any());
    kani::assume(n <= CAP && off <= CAP - n);
    reg[RING_HDR + off..RING_HDR + off + n].copy_from_slice(&src[..n]);
    assert!(copied() == (n > 0));
    assert!(watched() == if j >= off && j < off + n { Some(src[j - off]) } else { None });
    let mut field = [0u8; 8];
    let m: usize = kani::any();
    kani::assume(m <= 8);
    field[..m].copy_from_slice(&src[..m]);
    let i: usize = kani::any();
    kani::assume(i < 8);
    assert!(field[i] == if i < m { src[i] } else { 0 });
    assert!(copied() == (n > 0));
}

/// A region in which every byte is anything at all — the header page too: the peer can write
/// every word of it, not only its own.
fn any_region() -> Region {
    kani::any()
}

/// A writer at any position of its own below [`POS_MAX`] over a region whose every byte is
/// anything at all ([`any_region`]), watching any data byte `j`, putting a message of any header
/// and any payload of up to `CAP - MSG_HDR` bytes given in two pieces cut anywhere. Returns what
/// `put` said and what the spec needs to judge it.
struct WriterRun {
    res: Result<bool, RingError>,
    rpos: u64,
    w0: u64,
    need: u64,
    hdr: MsgHdr,
    body: [u8; CAP - MSG_HDR],
    j: usize,
}

fn hostile_put(reg: &mut Region, len: usize) -> (Writer, WriterRun) {
    let rpos = word(reg, OFF_RPOS);
    let j = any_j();
    let mut wr = writer_over(reg, j);
    let w0: u64 = kani::any();
    kani::assume(w0 < POS_MAX);
    wr.w = w0;
    let hdr = MsgHdr::from_bytes(&kani::any());
    let body: [u8; CAP - MSG_HDR] = kani::any();
    let cut: usize = kani::any();
    kani::assume(cut <= len);
    let res = wr.put(&hdr, &[&body[..cut], &body[cut..len]]);
    (wr, WriterRun { res, rpos, w0, need: (MSG_HDR + len) as u64, hdr, body, j })
}

/// `put` facing a reader that publishes any position: it refuses exactly the impossible
/// positions (ahead of the writer, or more than the ring behind it), and then copies nothing into
/// the ring; without room it copies nothing, keeps its position and sets the "wake me" flag; with
/// room it moves its position by exactly the message, never more than the ring past what the
/// reader has freed, and publishes it.
#[kani::proof]
#[kani::unwind(9)]
#[kani::stub(core::ptr::copy_nonoverlapping, copy_bytes)]
fn writer_refuses_or_waits_for_a_hostile_reader() {
    let mut reg = any_region();
    let len: usize = kani::any();
    kani::assume(len <= CAP - MSG_HDR);
    let (wr, run) = hostile_put(&mut reg, len);
    let (rpos, w0, need) = (run.rpos, run.w0, run.need);
    if rpos > w0 || w0 - rpos > CAP as u64 {
        assert!(matches!(run.res, Err(RingError::PeerBroken)));
        assert!(!copied() && wr.w == w0);
        return;
    }
    if CAP as u64 - (w0 - rpos) < need {
        assert!(matches!(run.res, Ok(false)));
        assert!(!copied() && wr.w == w0 && word(&reg, OFF_WANT) == 1);
        return;
    }
    assert!(matches!(run.res, Ok(true)));
    assert!(wr.w == w0 + need && word(&reg, OFF_WPOS) == wr.w);
    assert!(wr.w - rpos <= CAP as u64);
}

/// A message larger than the ring is refused before anything is copied or published.
#[kani::proof]
#[kani::unwind(9)]
#[kani::stub(core::ptr::copy_nonoverlapping, copy_bytes)]
fn writer_refuses_a_message_larger_than_the_ring() {
    let mut reg = any_region();
    let wpos = word(&reg, OFF_WPOS);
    let mut wr = writer_over(&mut reg, any_j());
    wr.w = kani::any();
    let w0 = wr.w;
    let big = [0u8; CAP - MSG_HDR + 1];
    let cut: usize = kani::any();
    kani::assume(cut <= big.len());
    assert!(wr.put(&MsgHdr::from_bytes(&kani::any()), &[&big[..cut], &big[cut..]]) == Err(RingError::TooBig));
    assert!(!copied() && wr.w == w0 && word(&reg, OFF_WPOS) == wpos);
}

/// What `put` writes when it writes: data byte `j` (any `j`) is written only if it is one of the
/// message's slots — the header with its `len` set, then the payload, wrapping — and then last
/// with the message's byte; every other byte, in particular every byte the reader has not read
/// yet, is not written.
#[kani::proof]
#[kani::unwind(9)]
#[kani::stub(core::ptr::copy_nonoverlapping, copy_bytes)]
fn writer_writes_only_its_message() {
    let mut reg = any_region();
    let len: usize = kani::any();
    kani::assume(len <= CAP - MSG_HDR);
    let (_wr, run) = hostile_put(&mut reg, len);
    if !matches!(run.res, Ok(true)) {
        return;
    }
    let at = (run.j as u64).wrapping_sub(run.w0) & (CAP as u64 - 1);
    if at < run.need {
        let mut h = run.hdr;
        h.len = len as u32;
        let want = if (at as usize) < MSG_HDR { h.to_bytes()[at as usize] } else { run.body[at as usize - MSG_HDR] };
        assert!(watched() == Some(want));
    } else {
        assert!(watched().is_none());
    }
}

/// The header's wire form is one-to-one: every 64 bytes decode to a header that encodes back to
/// them, and every header survives encode → decode. A peer cannot make two different headers
/// look alike, or one header mean two things.
#[kani::proof]
#[kani::unwind(66)]
fn header_codec_is_one_to_one() {
    let b: [u8; MSG_HDR] = kani::any();
    assert!(MsgHdr::from_bytes(&b).to_bytes() == b);
    let h = MsgHdr {
        kind: kani::any(),
        len: kani::any(),
        inv: kani::any(),
        a: kani::any(),
        b: kani::any(),
        c: kani::any(),
        d: kani::any(),
        e: kani::any(),
        f: kani::any(),
    };
    assert!(MsgHdr::from_bytes(&h.to_bytes()) == h);
}

/// Every gate a PD applies to a header from its peer, on any header at all: no arithmetic
/// overflow or panic; whatever passes the gate of a ring fits the 2 MiB ring whole; the manager
/// takes no broker payload above [`IN_PAYLOAD_MAX`] and the guardian none above
/// [`DATA_MSG_MAX`]; a part ([`K_PART`]) lies inside its transfer; the header of a message
/// gathered from parts stays within the bound named for that kind.
#[kani::proof]
#[kani::unwind(9)]
fn gates_never_panic_and_bound_every_message() {
    let h = MsgHdr::from_bytes(&kani::any());
    let len = h.len as usize;
    let fits = MSG_HDR + len <= PROD_RING;

    if h.valid_for_manager() {
        assert!(fits && len <= IN_PAYLOAD_MAX);
    }
    if h.valid_for_guardian() {
        assert!(fits && len <= DATA_MSG_MAX);
    }
    for ring_gate in [
        h.valid_from_manager(),
        h.valid_for_manager_from_guardian(),
        h.valid_from_edge(),
        h.valid_for_edge(),
        h.valid_for_fetch(),
        h.valid_from_fetch(),
    ] {
        if ring_gate {
            assert!(fits);
        }
    }
    if h.valid_for_edge_open() {
        assert!(len >= 1 && len <= EDGE_HEAD_MAX);
    }
    // a part: a piece inside its transfer (or the empty word that gives it up)
    let max: usize = kani::any();
    kani::assume(max <= FETCH_UP_MAX);
    if h.part_ok(max) && h.c == 0 {
        assert!(len >= 1 && len <= PART_MAX);
        assert!(h.a + len as u64 <= h.b && h.b <= (MSG_HDR + max) as u64);
    }
    if h.part_open_ok() {
        assert!(len <= OPEN_PART_MAX && h.a + len as u64 <= EDGE_OPEN_MAX);
    }
    // the header of a message gathered from parts
    if h.valid_from_edge_whole() {
        assert!(len <= EDGE_IN_BIG_MAX);
    }
    if h.valid_for_edge_whole() {
        assert!(len <= EDGE_DONE_BIG_MAX);
    }
    if h.valid_for_fetch_whole() {
        assert!(len <= FETCH_UP_MAX);
    }
    if h.valid_from_manager_whole() {
        assert!(len <= GUARDIAN_CALL_MAX);
    }
    if h.valid_for_manager_from_guardian_whole() {
        assert!(len <= CALL_MSG_MAX);
    }
}
