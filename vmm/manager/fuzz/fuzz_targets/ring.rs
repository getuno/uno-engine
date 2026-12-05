// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! libFuzzer target (gap 8.1): the pure functions of `uno-ring` against reference models written
//! independently here, in the plainest form (u128 / i64 arithmetic, no early exits that share code
//! with the real ones). Kani proves bounds; this catches a verdict that is in bounds but wrong.
//!
//! R5 snapshot slots (snap_header_check, snap_save_len/restore_len, the answer word) are record 9.
//!
//! The input is a stream of records: a selector byte, then the arguments the selected check takes.
#![no_main]

#[path = "common/input.rs"]
mod input;

use input::Input;
use libfuzzer_sys::fuzz_target;
use uno_ring::*;

const DATA_END: u128 = (DATA_OFF + DATA_SIZE) as u128;

/// Reference `blk_check`: refusal order BadCode, Empty, Data, Blocks, ReadOnly (the documented order).
fn ref_blk_check(raw: &[u8; BLK_REQ_SIZE], disk: u64, ro: bool) -> (u32, Result<BlkOp, BlkRefuse>) {
    let le = |a: usize, n: usize| -> u128 { (0..n).fold(0u128, |v, i| v | (u128::from(raw[a + i]) << (8 * i))) };
    let id = le(28, 4) as u32;
    let code = le(0, 4);
    let off = le(8, 8);
    let block = le(16, 8);
    let count = le(24, 2);
    let v = if code == 2 {
        Ok(BlkOp::Flush)
    } else if code == 3 {
        Ok(BlkOp::Barrier)
    } else if code > 1 {
        Err(BlkRefuse::BadCode)
    } else if count == 0 {
        Err(BlkRefuse::Empty)
    } else if off % 4096 != 0 || u128::from(DATA_OFF) + off + count * 4096 > DATA_END {
        Err(BlkRefuse::Data)
    } else if block + count > u128::from(disk) {
        Err(BlkRefuse::Blocks)
    } else if code == 1 && ro {
        Err(BlkRefuse::ReadOnly)
    } else {
        let (block, count, data) = (block as u64, count as u16, DATA_OFF + off as u64);
        Ok(if code == 1 { BlkOp::Write { block, count, data } } else { BlkOp::Read { block, count, data } })
    };
    (id, v)
}

/// Entries between two u32 indices of a queue (sDDF: free-running, wrapping).
fn dist32(from: u32, to: u32) -> u64 {
    (u64::from(to) + (1u64 << 32) - u64::from(from)) % (1u64 << 32)
}

fn dist16(from: u16, to: u16) -> u32 {
    (u32::from(to) + 65536 - u32::from(from)) % 65536
}

fn ref_blk_take(head: u32, tail: u32, rh: u32, rt: u32, owed: u32, depth: u32) -> Result<u32, BlkHostile> {
    let cap = u64::from(BLK_QUEUE_CAP);
    let queued = dist32(head, tail);
    if queued > cap {
        return Err(BlkHostile::ReqTail(tail));
    }
    let used = dist32(rh, rt);
    if used > cap {
        return Err(BlkHostile::RespHead(rh));
    }
    let room = cap - used;
    let owed = u64::from(owed);
    let by_room = room.saturating_sub(owed);
    let by_depth = u64::from(depth).min(cap).saturating_sub(owed);
    Ok(queued.min(by_room).min(by_depth) as u32)
}

fn ref_blk_io(len: u32, done: u32, res: i32) -> BlkIo {
    let (len, done, res) = (i64::from(len), i64::from(done), i64::from(res));
    if res < 0 {
        return BlkIo::Failed;
    }
    if done >= len {
        // nothing was left to move: only a zero result (a flush, or a finished transfer) is right
        return if res == 0 { BlkIo::Done } else { BlkIo::Failed };
    }
    if res == 0 || done + res > len {
        return BlkIo::Failed;
    }
    if done + res == len {
        BlkIo::Done
    } else {
        BlkIo::More { done: (done + res) as u32 }
    }
}

fn ref_net_desc(raw: &[u8; NET_DESC_SIZE], area: NetArea, filled: bool) -> Result<NetBuf, NetRefuse> {
    let off = u128::from(u64::from_le_bytes(raw[0..8].try_into().unwrap()));
    let len = u16::from_le_bytes([raw[8], raw[9]]);
    let (base, size) = match area {
        NetArea::Rx => (NET_RX_DATA_OFF, NET_RX_DATA_SIZE),
        NetArea::Tx => (NET_TX_DATA_OFF, NET_TX_DATA_SIZE),
    };
    if off % u128::from(NET_BUF) != 0 || off + u128::from(NET_BUF) > u128::from(size) {
        return Err(NetRefuse::Offset);
    }
    if filled && (u32::from(len) < 14 || u32::from(len) > 1514) {
        return Err(NetRefuse::Len);
    }
    Ok(NetBuf { offset: off as u64, data: base + off as u64, len })
}

/// Reference of the source check (Ethernet II; ARP sender @22/@28, IPv4 source @26).
fn ref_is_from(f: &[u8], mac: [u8; 6], ip: [u8; 4]) -> bool {
    // v13/frame_filter.c verdict(), armed with mac/ip, transliterated
    if f.len() < 14 || f[6..12] != mac {
        return false;
    }
    let p = &f[14..];
    match (f[12], f[13]) {
        (0x08, 0x06) => p.len() >= 28 && p[0..6] == [0, 1, 8, 0, 6, 4] && p[8..14] == mac && (p[14..18] == [0; 4] || p[14..18] == ip),
        (0x08, 0x00) => p.len() >= 20 && p[0] >> 4 == 4 && p[12..16] == ip,
        _ => false,
    }
}

/// `struct frame_filter` of v13/frame_filter.h.
#[repr(C)]
struct FrameFilter {
    mac: [u8; 6],
    mac_armed: bool,
    ip4: u32,
    ip4_armed: bool,
    passed: u64,
    dropped: u64,
    dropped_by: [u64; 8],
}

extern "C" {
    fn frame_filter_set(f: *mut FrameFilter, mac: *const u8, ip4: *const u8);
    fn frame_filter_check(f: *mut FrameFilter, frame: *const u8, len: usize) -> u32;
}

/// The VMM's verdict (C) on a frame from the guest of mac/ip: pass or not.
fn vmm_filter_pass(f: &[u8], mac: [u8; 6], ip: [u8; 4]) -> bool {
    let mut st = FrameFilter { mac: [0; 6], mac_armed: false, ip4: 0, ip4_armed: false, passed: 0, dropped: 0, dropped_by: [0; 8] };
    // SAFETY: the C functions read 6 / 4 bytes of mac / ip and `len` bytes of the frame, write `st`.
    unsafe {
        frame_filter_set(&mut st, mac.as_ptr(), ip.as_ptr());
        frame_filter_check(&mut st, f.as_ptr(), f.len()) == 0
    }
}

/// Reference `snap_header_check` (R5): byte-level, from the contract in docs/RING_CONTRACT_1110.md §4.
fn ref_snap_check(raw: &[u8; SNAP_HDR_LEN], slot: u32) -> Option<SnapHeader> {
    let le = |a: usize, n: usize| raw[a..a + n].iter().rev().fold(0u64, |v, &b| v << 8 | u64::from(b));
    let ring_ok = raw[0..8] == *b"UNORING1" && le(8, 4) == 1 && le(12, 4) == 3 && le(20, 4) == u64::from(slot);
    let (op, chunks, gen) = (le(52, 4), le(48, 4), le(56, 4));
    let ok = ring_ok && (op == 1 || op == 2) && (1..=513).contains(&chunks) && (1..(1 << 24)).contains(&gen);
    ok.then(|| SnapHeader {
        op: op as u32,
        handle: le(40, 8),
        chunks: chunks as u32,
        vm_id: le(24, 8),
        incarnation: le(32, 8),
        gen: gen as u32,
    })
}

/// Reference `snap_save_len`/`snap_restore_len` in u128: the S1 magic, total covers the 4 KiB header
/// and fits min(chunks, 513) chunks of 2 MiB (and equals the file for a restore).
fn ref_snap_len(head: &[u8], chunks: u32, file: Option<u64>) -> Option<u64> {
    let total = head[424..432].iter().rev().fold(0u128, |v, &b| v << 8 | u128::from(b));
    let room = u128::from(chunks.min(513)) * (2u128 << 20);
    let ok = head[..8] == *b"UNOS1SNP" && total >= 4096 && total <= room && file.is_none_or(|f| u128::from(f) == total);
    ok.then_some(total as u64)
}

fuzz_target!(|data: &[u8]| {
    let mut inp = Input::new(data);
    while !inp.is_empty() {
        match inp.u8() % 11 {
            0 => {
                let raw: [u8; BLK_REQ_SIZE] = inp.bytes();
                // the disk size: small, near the data-area size, or arbitrary
                let disk = match inp.u8() % 3 {
                    0 => u64::from(inp.u16()),
                    1 => u64::MAX - u64::from(inp.u16()),
                    _ => inp.u64(),
                };
                let ro = inp.bool();
                let got = blk_check(&raw, disk, ro);
                assert_eq!(got, ref_blk_check(&raw, disk, ro), "blk_check {raw:?} disk {disk} ro {ro}");
                // the response a refusal gets is the documented one
                if let Err(r) = got.1 {
                    let want = if r == BlkRefuse::ReadOnly { BLK_RESP_ERR_IO } else { BLK_RESP_ERR_INVALID_PARAM };
                    assert_eq!(blk_refuse_status(r), want);
                }
                let resp = blk_resp(got.0, BLK_RESP_OK, raw[24].into());
                assert_eq!(u32::from_le_bytes(resp[8..12].try_into().unwrap()), got.0);
                assert_eq!(&resp[0..4], &[0; 4]);
            }
            1 => {
                let (head, tail) = (inp.u32(), inp.index_near(0));
                let tail = tail.wrapping_add(head);
                let q = dist32(head, tail);
                let want = (q != 0 && q <= u64::from(BLK_QUEUE_CAP)).then_some(head % BLK_QUEUE_CAP);
                assert_eq!(blk_next(head, tail), want);
                let room = (q <= u64::from(BLK_QUEUE_CAP)).then(|| BLK_QUEUE_CAP - q as u32);
                assert_eq!(blk_resp_room(head, tail), room);
                let i = inp.u32();
                let r = blk_req_offset(i);
                assert_eq!(r, BLK_REQ_ENTRIES_OFF + u64::from(i % 1024) * 32);
                assert!(r >= BLK_REQ_ENTRIES_OFF && r + 32 <= BLK_RESP_Q_OFF);
                let s = blk_resp_offset(i);
                assert_eq!(s, BLK_RESP_ENTRIES_OFF + u64::from(i % 1024) * 12);
                assert!(s >= BLK_RESP_ENTRIES_OFF && s + 12 <= QUEUES_OFF + QUEUES_SIZE);
            }
            2 => {
                let head = inp.u32();
                let tail = inp.index_near(head);
                let rt = inp.u32();
                let rh = inp.index_near(rt).wrapping_sub(2 * u32::from(inp.u16() % 600));
                let owed = u32::from(inp.u16() % 1100);
                let depth = match inp.u8() % 3 {
                    0 => inp.u32(),
                    _ => u32::from(inp.u8()),
                };
                assert_eq!(
                    blk_take(head, tail, rh, rt, owed, depth),
                    ref_blk_take(head, tail, rh, rt, owed, depth),
                    "blk_take({head}, {tail}, {rh}, {rt}, {owed}, {depth})"
                );
                let plugged = inp.u32();
                assert_eq!(blk_quiesced(plugged, head, tail, owed), plugged != 0 && head == tail && owed == 0);
            }
            3 => {
                let len = match inp.u8() % 3 {
                    0 => inp.u32(),
                    _ => u32::from(inp.u16()) * 4096,
                };
                let done = match inp.u8() % 3 {
                    0 => inp.u32(),
                    _ => len.saturating_sub(u32::from(inp.u16())),
                };
                let res = match inp.u8() % 3 {
                    0 => inp.u32() as i32,
                    1 => len.wrapping_sub(done) as i32,
                    _ => len.wrapping_sub(done).wrapping_sub(u32::from(inp.u8())) as i32,
                };
                assert_eq!(blk_io(len, done, res), ref_blk_io(len, done, res), "blk_io({len}, {done}, {res})");
            }
            4 => {
                let (kind, slot, window, vm, inc) = (inp.u32() % 5, inp.u32(), inp.u32() % 1100, inp.u64(), inp.u64());
                let mut h = header(kind, slot, window, vm, inc);
                let (k2, w2) = if inp.bool() { (kind, window) } else { (inp.u32() % 5, inp.u32() % 1100) };
                // flip up to two bytes of the header, as a hostile writer of it would
                let flips = [(inp.u8() as usize % HDR_SIZE, inp.u8()), (inp.u8() as usize % HDR_SIZE, inp.u8())];
                for (at, x) in flips {
                    h[at] ^= x;
                }
                let ok = h[0..8] == MAGIC
                    && h[8..12] == VERSION.to_le_bytes()
                    && h[12..16] == k2.to_le_bytes()
                    && h[20..24] == w2.to_le_bytes();
                let want = ok.then(|| (u64::from_le_bytes(h[24..32].try_into().unwrap()), u64::from_le_bytes(h[32..40].try_into().unwrap())));
                assert_eq!(header_check(&h, k2, w2), want);
                let raw: [u8; HDR_SIZE] = inp.bytes();
                let (k3, w3) = (u32::from_le_bytes(raw[12..16].try_into().unwrap()), u32::from_le_bytes(raw[20..24].try_into().unwrap()));
                assert_eq!(header_check(&raw, k3, w3).is_some(), raw[0..8] == MAGIC && raw[8..12] == [1, 0, 0, 0]);
            }
            5 => {
                let head = inp.u16();
                let tail = inp.index16_near(head);
                let n = dist16(head, tail);
                assert_eq!(net_queued(head, tail), (n <= NET_QUEUE_CAP).then_some(n));
                assert_eq!(net_room(head, tail), (n <= NET_QUEUE_CAP).then(|| NET_QUEUE_CAP - n));
                let q = [NET_RX_FREE_OFF, NET_RX_ACTIVE_OFF, NET_TX_FREE_OFF, NET_TX_ACTIVE_OFF][usize::from(inp.u8() % 4)];
                let i = inp.u16();
                let e = net_entry_offset(q, i);
                assert_eq!(e, q + 8 + u64::from(i % 512) * 16);
                assert!(e >= q + 8 && e + 16 <= q + 0x4000);
            }
            6 => {
                let mut raw: [u8; NET_DESC_SIZE] = inp.bytes();
                if inp.bool() {
                    // mostly near the buffers
                    let off = u64::from(inp.u16() % 800) * if inp.bool() { NET_BUF } else { 1 };
                    raw[0..8].copy_from_slice(&off.to_le_bytes());
                }
                let area = if inp.bool() { NetArea::Rx } else { NetArea::Tx };
                let filled = inp.bool();
                let got = net_desc_check(&raw, area, filled);
                assert_eq!(got, ref_net_desc(&raw, area, filled), "net_desc_check {raw:?}");
                if let Ok(b) = got {
                    assert_eq!(net_desc_check(&net_desc(b.offset, b.len), area, filled), Ok(b));
                    let (base, size) = area.span();
                    assert!(b.data >= base && b.data + NET_BUF <= base + size);
                }
            }
            7 => {
                // a frame from the guest of MAC/IP, with fields set to the guest's or not
                let mac: [u8; 6] = inp.bytes();
                let ip: [u8; 4] = inp.bytes();
                let len = usize::from(inp.u8()) % 80;
                let mut f = [0u8; 80];
                let s = inp.slice(80);
                f[..s.len()].copy_from_slice(s);
                let sel = inp.u8();
                if sel & 1 != 0 {
                    f[6..12].copy_from_slice(&mac);
                }
                if sel & 2 != 0 {
                    let ty: u16 = if sel & 4 != 0 { ETH_ARP } else { ETH_IP4 };
                    f[12..14].copy_from_slice(&ty.to_be_bytes());
                }
                if sel & 8 != 0 {
                    f[22..28].copy_from_slice(&mac);
                }
                if sel & 16 != 0 {
                    f[28..32].copy_from_slice(&ip);
                }
                if sel & 32 != 0 {
                    f[26..30].copy_from_slice(&ip);
                }
                if sel & 64 != 0 {
                    f[0..6].copy_from_slice(&mac);
                }
                if sel & 128 != 0 {
                    // a well-formed ARP / IPv4 header start (shape and version)
                    if f[13] == 0x06 {
                        f[14..20].copy_from_slice(&[0, 1, 8, 0, 6, 4]);
                    } else {
                        f[14] = 0x45;
                    }
                }
                let f = &f[..len];
                let from = net_frame_is_from(f, mac, ip);
                assert_eq!(from, ref_is_from(f, mac, ip), "net_frame_is_from {f:?} {mac:?} {ip:?}");
                // the backend accepts exactly what the VMM's armed filter passes (both addresses set)
                if mac != [0; 6] && ip != [0; 4] {
                    assert_eq!(from, vmm_filter_pass(f, mac, ip), "backend and VMM filter disagree on {f:?} {mac:?} {ip:?}");
                }
                assert_eq!(net_frame_for(f, mac), f.len() >= 14 && (f[0..6] == mac || f[0] & 1 == 1));
                if let Some(s) = net_frame_src(f) {
                    assert_eq!(&s.mac[..], &f[6..12]);
                }
            }
            8 => {
                let n = usize::from(inp.u8() % 80);
                let serial = inp.slice(n);
                let (ro, blocks, depth) = (inp.bool(), inp.u64(), inp.u16());
                let i = storage_info(serial, ro, blocks, depth);
                let n = serial.len().min(63);
                assert_eq!(&i[..n], &serial[..n]);
                assert!(i[n..64].iter().all(|&b| b == 0), "the serial is NUL-terminated");
                assert_eq!(i[INFO_READ_ONLY as usize], u8::from(ro));
                assert_eq!(i[INFO_READY as usize], 0);
                assert_eq!(u64::from_le_bytes(i[80..88].try_into().unwrap()), blocks);
                assert_eq!(u16::from_le_bytes([i[70], i[71]]), depth);
            }
            9 => {
                // R5: a snapshot slot's header (the manager's, read through the driver: torn or stale
                // copies are possible) and the S1 head the cell's VMM wrote
                let mode = inp.u8();
                let slot = if mode & 1 != 0 { inp.u32() } else { u32::from(inp.u8() % 8) };
                let mut raw = [0u8; SNAP_HDR_LEN];
                if mode & 2 != 0 {
                    let h = SnapHeader {
                        op: if mode & 4 != 0 { inp.u32() } else { 1 + u32::from(mode >> 7) },
                        handle: inp.u64(),
                        chunks: if mode & 8 != 0 { inp.u32() } else { u32::from(inp.u16() % 600) },
                        vm_id: inp.u64(),
                        incarnation: inp.u64(),
                        gen: if mode & 16 != 0 { inp.u32() } else { inp.u32() & 0x1ff_ffff },
                    };
                    let vm_slot = inp.u32();
                    raw = snap_header(slot, vm_slot, &h);
                    let back = snap_header_check(&raw, slot);
                    assert!(back.is_none() || back == Some(h), "published {h:?}, read back {back:?}");
                    for _ in 0..inp.u8() % 4 {
                        let at = usize::from(inp.u8()) % SNAP_HDR_LEN;
                        raw[at] ^= inp.u8();
                    }
                } else {
                    let b = inp.slice(SNAP_HDR_LEN);
                    raw[..b.len()].copy_from_slice(b);
                }
                let got = snap_header_check(&raw, slot);
                assert_eq!(got, ref_snap_check(&raw, slot), "snap_header_check {raw:02x?} slot {slot}");
                if let Some(h) = got {
                    // what the backend then maps and answers with
                    assert!(u64::from(h.chunks) * SNAP_CHUNK <= u64::from(SNAP_CHUNKS_MAX) * SNAP_CHUNK);
                    if slot < 8 {
                        let w = snap_done_word(slot, h.gen, mode & 32 != 0).expect("an accepted header has an answer");
                        assert_eq!(snap_done_parts(w), Some((slot, h.gen, mode & 32 != 0)));
                    }
                }
                let mut head = [0u8; S1_TOTAL_SIZE_OFF + 8];
                let b = inp.slice(16);
                if mode & 64 != 0 {
                    head[..8].copy_from_slice(&S1_MAGIC);
                }
                let k = b.len().min(8);
                head[S1_TOTAL_SIZE_OFF..S1_TOTAL_SIZE_OFF + k].copy_from_slice(&b[..k]);
                if b.len() > 8 {
                    head[b[8] as usize % 8] ^= b[b.len() - 1] & 1;
                }
                let chunks = if mode & 8 != 0 { inp.u32() } else { got.map_or(u32::from(inp.u16() % 600), |h| h.chunks) };
                let file = inp.u64();
                let file = if inp.bool() { u64::from_le_bytes(head[S1_TOTAL_SIZE_OFF..].try_into().unwrap()) } else { file };
                assert_eq!(snap_save_len(&head, chunks), ref_snap_len(&head, chunks, None));
                assert_eq!(snap_restore_len(&head, file, chunks), ref_snap_len(&head, chunks, Some(file)));
                // the answer word, any inputs; the decoder, any word
                let (s, g, ok, w) = (inp.u32(), inp.u32(), inp.bool(), inp.u32());
                let want = (s < 8 && (1..1 << 24).contains(&g)).then_some(s | u32::from(ok) << 7 | g << 8);
                assert_eq!(snap_done_word(s, g, ok), want);
                let want = (w & 0x7f < 8 && w >> 8 != 0).then_some((w & 0x7f, w >> 8, w & 0x80 != 0));
                assert_eq!(snap_done_parts(w), want);
            }
            10 => {
                let (mtu, mac) = (inp.u32(), inp.bytes::<6>());
                let i = net_info(mtu, mac);
                assert_eq!(&i[0..4], &[0; 4], "ready last");
                assert_eq!(u32::from_le_bytes(i[4..8].try_into().unwrap()), mtu);
                assert_eq!(&i[8..14], &mac);
            }
            _ => unreachable!(),
        }
    }
});
