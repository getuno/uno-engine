// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The ring window of a VM's disk or network (docs/RING_CONTRACT_1110.md §2): its layout, and the
//! sDDF block queue entries as the backend in the service VM reads them.
//!
//! The VMM of the cell is a C program in another protection domain and may be compromised: every
//! word it wrote into the window is hostile. The backend copies an entry out of shared memory once
//! (the functions here take the copy, so a value cannot change between the check and the use) and
//! acts only on what `blk_check` returns: a data range inside the window's data area and a block
//! range inside the disk. Proved for all inputs by Kani (`cargo kani -p uno-ring`).
#![no_std]
#![forbid(unsafe_code)]

/// One ring window: 4 MiB (two 2 MiB chunks of the manager's pool).
pub const WINDOW: u64 = 4 << 20;
/// Header page: magic, version, kind, slot, incarnation, doorbell counters, in_flight, plugged.
pub const HEADER_OFF: u64 = 0;
/// Disk: `blk_storage_info`; network: MAC, MTU, flags.
pub const INFO_OFF: u64 = 4 << 10;
/// Disk 0: the guest kernel's command line, NUL-terminated.
pub const CMDLINE_OFF: u64 = 8 << 10;
pub const CMDLINE_MAX: u64 = 4 << 10;
/// sDDF queues.
pub const QUEUES_OFF: u64 = 16 << 10;
pub const QUEUES_SIZE: u64 = 64 << 10;
/// Data area (disk: blocks; network: rx then tx buffers).
pub const DATA_OFF: u64 = 1 << 20;
pub const DATA_SIZE: u64 = 3 << 20;

pub const MAGIC: [u8; 8] = *b"UNORING1";
pub const VERSION: u32 = 1;
pub const KIND_DISK: u32 = 1;
pub const KIND_NET: u32 = 2;
pub const KIND_SNAPSHOT: u32 = 3;

// ---- the header page (R2): the manager writes these at CREATE, before either side runs ----

/// `MAGIC`, 8 bytes.
pub const HDR_MAGIC: u64 = 0;
/// u32 `VERSION`.
pub const HDR_VERSION: u64 = 8;
/// u32 `KIND_*`.
pub const HDR_KIND: u64 = 12;
/// u32: the manager's slot of the VM (diagnostics only).
pub const HDR_SLOT: u64 = 16;
/// u32: the window's number (as in `CREATE.disk_ring`).
pub const HDR_WINDOW: u64 = 20;
/// u64: `vm_id` and `incarnation` of the VM the window belongs to.
pub const HDR_VM_ID: u64 = 24;
pub const HDR_INCARNATION: u64 = 32;
/// Bytes of the header the manager writes (the rest of the page: the words of the two sides).
pub const HDR_SIZE: usize = 40;

// ---- the header page (R3): one word of each side, after the manager's bytes ----

/// u32, written by the cell's VMM: non-zero = plugged. On PAUSE the VMM sets it and stops touching
/// the queues (it takes no new virtio request and consumes no response) until RESUME clears it
/// (docs/RING_CONTRACT_1110.md §4, B1 §3.2 item 6). Hostile like every word of the VMM: the backend
/// uses it only to say "quiesced" ([`blk_quiesced`]) and to take nothing more while it says so.
pub const HDR_PLUGGED: u64 = 40;
/// u32, written by the backend: requests it took from the queue and has not answered yet (its own
/// count, published for the VMM and for diagnostics; the backend never reads it back).
pub const HDR_IN_FLIGHT: u64 = 44;
const _: () = assert!(HDR_PLUGGED >= HDR_SIZE as u64 && HDR_IN_FLIGHT + 4 <= INFO_OFF);

// ---- sDDF `blk_storage_info_t` at INFO_OFF (sddf/blk/storage_info.h, x86_64): the backend fills it,
// `ready` last, before the VM is resumed; the VMM reads `capacity` once when it starts ----

pub const INFO_SERIAL: u64 = 0;
pub const INFO_SERIAL_LEN: usize = 64;
/// bool.
pub const INFO_READ_ONLY: u64 = 64;
/// bool, written last (release).
pub const INFO_READY: u64 = 65;
/// u16 bytes.
pub const INFO_SECTOR_SIZE: u64 = 66;
/// u16, in `BLOCK` units.
pub const INFO_BLOCK_SIZE: u64 = 68;
/// u16.
pub const INFO_QUEUE_DEPTH: u64 = 70;
/// u64, in `BLOCK` units.
pub const INFO_CAPACITY: u64 = 80;
pub const INFO_SIZE: usize = 88;

// ---- sDDF block queues (sddf/blk/queue.h, x86_64 C layout) ----

/// `BLK_TRANSFER_SIZE`.
pub const BLOCK: u64 = 4096;
/// Places in the request and in the response queue.
pub const BLK_QUEUE_CAP: u32 = 1024;
/// `blk_req_t`: code u32 @0, io_or_offset u64 @8, block_number u64 @16, count u16 @24, id u32 @28.
pub const BLK_REQ_SIZE: usize = 32;
/// `blk_resp_t`: status u32 @0, success_count u16 @4, id u32 @8.
pub const BLK_RESP_SIZE: usize = 12;
/// `blk_req_queue_t`: head u32, tail u32, plugged bool, then the entries (8-aligned).
pub const BLK_REQ_Q_OFF: u64 = 16 << 10;
const _: () = assert!(BLK_REQ_Q_OFF == QUEUES_OFF);
pub const BLK_REQ_ENTRIES_OFF: u64 = BLK_REQ_Q_OFF + 16;
/// `blk_req_queue_t` field offsets: `head` (the backend's), `tail` (the VMM's), `plugged` (the backend's).
pub const BLK_Q_HEAD: u64 = 0;
pub const BLK_Q_TAIL: u64 = 4;
pub const BLK_REQ_Q_PLUGGED: u64 = 8;
/// `blk_resp_queue_t`: head u32 (the VMM's), tail u32 (the backend's), then the entries (4-aligned);
/// on its own 4 KiB boundary after the request entries (a plain number: the C side reads it too).
pub const BLK_RESP_Q_OFF: u64 = 52 << 10;
pub const BLK_RESP_ENTRIES_OFF: u64 = BLK_RESP_Q_OFF + 8;
const _: () = assert!(
    BLK_RESP_Q_OFF == (BLK_REQ_ENTRIES_OFF + BLK_QUEUE_CAP as u64 * BLK_REQ_SIZE as u64).next_multiple_of(4096)
);
const _: () = assert!(HDR_SIZE as u64 <= INFO_OFF && INFO_OFF + INFO_SIZE as u64 <= CMDLINE_OFF);

const _: () = assert!(BLK_RESP_ENTRIES_OFF + BLK_QUEUE_CAP as u64 * BLK_RESP_SIZE as u64 <= QUEUES_OFF + QUEUES_SIZE);
const _: () = assert!(QUEUES_OFF + QUEUES_SIZE <= DATA_OFF && DATA_OFF + DATA_SIZE == WINDOW);
const _: () = assert!(CMDLINE_OFF + CMDLINE_MAX <= QUEUES_OFF);
const _: () = assert!(BLK_QUEUE_CAP.is_power_of_two());

/// `blk_req_code_t`.
pub const BLK_REQ_READ: u32 = 0;
pub const BLK_REQ_WRITE: u32 = 1;
pub const BLK_REQ_FLUSH: u32 = 2;
pub const BLK_REQ_BARRIER: u32 = 3;
/// `blk_resp_status_t`.
pub const BLK_RESP_OK: u32 = 0;
pub const BLK_RESP_ERR_UNSPEC: u32 = 1;
pub const BLK_RESP_ERR_INVALID_PARAM: u32 = 2;
pub const BLK_RESP_ERR_IO: u32 = 3;

/// The place in the request queue the backend takes next, if the VMM put a request there.
/// `None` when the queue is empty, or when `tail` is more than the capacity ahead of `head`
/// (only a broken or hostile VMM writes that: the backend then stops serving the window).
pub fn blk_next(head: u32, tail: u32) -> Option<u32> {
    let queued = tail.wrapping_sub(head);
    if queued == 0 || queued > BLK_QUEUE_CAP {
        return None;
    }
    Some(head % BLK_QUEUE_CAP)
}

/// Byte offset of place `i` (`i < BLK_QUEUE_CAP`) of the request queue in the window.
pub fn blk_req_offset(i: u32) -> u64 {
    BLK_REQ_ENTRIES_OFF + u64::from(i % BLK_QUEUE_CAP) * BLK_REQ_SIZE as u64
}

/// Byte offset of place `i` of the response queue in the window.
pub fn blk_resp_offset(i: u32) -> u64 {
    BLK_RESP_ENTRIES_OFF + u64::from(i % BLK_QUEUE_CAP) * BLK_RESP_SIZE as u64
}

/// What the backend does for one request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlkOp {
    /// Read `count` blocks from block `block` of the disk into the window at `data` (bytes from the
    /// window's start; `data + count * BLOCK <= WINDOW`).
    Read { block: u64, count: u16, data: u64 },
    /// Write `count` blocks from the window at `data` to the disk at `block`.
    Write { block: u64, count: u16, data: u64 },
    Flush,
    Barrier,
}

/// Why a request is refused; the backend answers it with `BLK_RESP_ERR_INVALID_PARAM`
/// (`ReadOnly`: `BLK_RESP_ERR_IO`, as a read-only device does) and serves the next one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlkRefuse {
    BadCode,
    /// `count` 0 for a read or a write.
    Empty,
    /// The data range is not block-aligned or leaves the data area.
    Data,
    /// The block range leaves the disk.
    Blocks,
    ReadOnly,
}

/// A request entry checked against the disk (`disk_blocks` blocks of `BLOCK` bytes, `read_only`).
/// Returns the request id (echoed in the response) with the verdict.
pub fn blk_check(raw: &[u8; BLK_REQ_SIZE], disk_blocks: u64, read_only: bool) -> (u32, Result<BlkOp, BlkRefuse>) {
    let id = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);
    (id, blk_verdict(raw, disk_blocks, read_only))
}

fn blk_verdict(raw: &[u8; BLK_REQ_SIZE], disk_blocks: u64, read_only: bool) -> Result<BlkOp, BlkRefuse> {
    let u64_at = |o: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&raw[o..o + 8]);
        u64::from_le_bytes(b)
    };
    let code = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let offset = u64_at(8);
    let block = u64_at(16);
    let count = u16::from_le_bytes([raw[24], raw[25]]);
    let write = match code {
        BLK_REQ_READ => false,
        BLK_REQ_WRITE => true,
        BLK_REQ_FLUSH => return Ok(BlkOp::Flush),
        BLK_REQ_BARRIER => return Ok(BlkOp::Barrier),
        _ => return Err(BlkRefuse::BadCode),
    };
    if count == 0 {
        return Err(BlkRefuse::Empty);
    }
    let bytes = u64::from(count) * BLOCK; // <= 65535 * 4096: no overflow
    // io_or_offset is the offset inside the data area (sDDF: "offset of buffer within buffer region")
    if offset % BLOCK != 0 || offset > DATA_SIZE || bytes > DATA_SIZE - offset {
        return Err(BlkRefuse::Data);
    }
    if block > disk_blocks || u64::from(count) > disk_blocks - block {
        return Err(BlkRefuse::Blocks);
    }
    if write && read_only {
        return Err(BlkRefuse::ReadOnly);
    }
    let data = DATA_OFF + offset;
    Ok(if write { BlkOp::Write { block, count, data } } else { BlkOp::Read { block, count, data } })
}

/// The header the manager writes into a new window.
pub fn header(kind: u32, slot: u32, window: u32, vm_id: u64, incarnation: u64) -> [u8; HDR_SIZE] {
    let mut h = [0u8; HDR_SIZE];
    h[0..8].copy_from_slice(&MAGIC);
    h[8..12].copy_from_slice(&VERSION.to_le_bytes());
    h[12..16].copy_from_slice(&kind.to_le_bytes());
    h[16..20].copy_from_slice(&slot.to_le_bytes());
    h[20..24].copy_from_slice(&window.to_le_bytes());
    h[24..32].copy_from_slice(&vm_id.to_le_bytes());
    h[32..40].copy_from_slice(&incarnation.to_le_bytes());
    h
}

/// What a side checks in a window's header (a copy of its first `HDR_SIZE` bytes): the magic, the
/// version, the kind and the window number it opened. Returns `(vm_id, incarnation)` of its VM.
pub fn header_check(raw: &[u8; HDR_SIZE], kind: u32, window: u32) -> Option<(u64, u64)> {
    let u32_at = |o: usize| u32::from_le_bytes([raw[o], raw[o + 1], raw[o + 2], raw[o + 3]]);
    let u64_at = |o: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&raw[o..o + 8]);
        u64::from_le_bytes(b)
    };
    if raw[0..8] != MAGIC || u32_at(8) != VERSION || u32_at(12) != kind || u32_at(20) != window {
        return None;
    }
    Some((u64_at(24), u64_at(32)))
}

// ---- gap 8.1, finding F-SINK: the ring board ----
//
// Nothing in a window can say that the window is live. Where a window has no VM (never given, or after
// DESTROY), the service VM sees the manager's shared sink (one 2 MiB frame over both halves of every such
// window), and the sink takes every late write of every backend: a disk read started before DESTROY lands
// after it at window offset 2 MiB + x = sink offset x, i.e. on the header page and the queues of every
// sunk window, with the guest's own disk blocks. So the header in the window (and the queues) may be the
// guest's forgery: a magic, a window number, a vm_id and an incarnation it knows or guesses.
//
// What says "window `w` has a VM's frames now" is the ring board: page 4 of the uno-ctl device
// (svm/uctl_dev.h `UCTL_RING_BOARD_OFF`), read-only for the service VM's guest (a write faults into its
// VMM, which drops it), written only by the manager, outside every window (no I/O can land on it). One
// u32 per window, the attach generation: 0 while the window has no VM; at attach, a value never given
// before (`ring_gen_next`) written after the VM's frames are mapped; at detach, 0 written before they go.
// A backend learns its generation from the board when it attaches, and serves only while the board
// still has it ([`ring_live`]), looked at again after every copy it takes out of the window and before
// it acts on that copy. The guest controls its disk and every byte of a sunk window, but not the board.

/// Ring windows of the service VM (svm/uctl_dev.h `UCTL_RING_WINDOWS`).
pub const RING_WINDOWS: u32 = 1024;
/// Bytes of one window's word on the ring board (a u32 generation).
pub const RING_BOARD_WORD: u64 = 4;
/// The board: one page.
pub const RING_BOARD_SIZE: u64 = 4096;
const _: () = assert!(RING_WINDOWS as u64 * RING_BOARD_WORD == RING_BOARD_SIZE);

/// Where window `window`'s word is on the board (`None`: no such window).
pub fn ring_board_offset(window: u32) -> Option<u64> {
    (window < RING_WINDOWS).then(|| u64::from(window) * RING_BOARD_WORD)
}

/// The manager's next attach generation after `prev`: never 0 (0 = no VM), never `prev`. One counter for
/// all windows, so a window given again gets a value that window has not had since 2^32 attaches.
pub fn ring_gen_next(prev: u32) -> u32 {
    match prev.wrapping_add(1) {
        0 => 1,
        g => g,
    }
}

/// The VM a backend serves in a window, and the window's attach generation it serves it under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingOwner {
    pub vm_id: u64,
    pub incarnation: u64,
    pub gen: u32,
}

/// A backend attaches: `before` is the window's board word read before it copied the header `raw` (and
/// whatever else it takes at attach) out of the window, `after` the word read again after that. The window
/// is the VM's only if the board had the same non-zero generation all along; then the header (written by
/// the manager into the VM's frames) names the VM. `None` for a window with no VM, whatever its bytes.
pub fn ring_owner(raw: &[u8; HDR_SIZE], kind: u32, window: u32, before: u32, after: u32) -> Option<RingOwner> {
    if before == 0 || before != after {
        return None;
    }
    let (vm_id, incarnation) = header_check(raw, kind, window)?;
    Some(RingOwner { vm_id, incarnation, gen: before })
}

/// The window is still the one a backend attached to under generation `attached`: the board word read
/// now (after the copies it is about to act on) is that generation. Never for a window with no VM
/// (board 0), never after the window was given again (a new generation).
pub fn ring_live(attached: u32, board: u32) -> bool {
    attached != 0 && board == attached
}

/// `blk_storage_info_t` of a disk of `blocks` blocks, `ready` still 0 (the backend writes these
/// bytes, then `INFO_READY` = 1 with a release fence).
pub fn storage_info(serial: &[u8], read_only: bool, blocks: u64, queue_depth: u16) -> [u8; INFO_SIZE] {
    let mut i = [0u8; INFO_SIZE];
    let n = serial.len().min(INFO_SERIAL_LEN - 1);
    i[..n].copy_from_slice(&serial[..n]);
    i[64] = u8::from(read_only);
    i[66..68].copy_from_slice(&512u16.to_le_bytes());
    i[68..70].copy_from_slice(&1u16.to_le_bytes());
    i[70..72].copy_from_slice(&queue_depth.to_le_bytes());
    i[80..88].copy_from_slice(&blocks.to_le_bytes());
    i
}

/// The response entry for request `id`.
pub fn blk_resp(id: u32, status: u32, success_count: u16) -> [u8; BLK_RESP_SIZE] {
    let mut r = [0u8; BLK_RESP_SIZE];
    r[0..4].copy_from_slice(&status.to_le_bytes());
    r[4..6].copy_from_slice(&success_count.to_le_bytes());
    r[8..12].copy_from_slice(&id.to_le_bytes());
    r
}

/// The response status for a refused request (as the `BlkRefuse` doc says): `ReadOnly` is an I/O
/// error, as a read-only device reports it; everything else is an invalid parameter.
pub fn blk_refuse_status(r: BlkRefuse) -> u32 {
    match r {
        BlkRefuse::ReadOnly => BLK_RESP_ERR_IO,
        BlkRefuse::BadCode | BlkRefuse::Empty | BlkRefuse::Data | BlkRefuse::Blocks => BLK_RESP_ERR_INVALID_PARAM,
    }
}

/// Free places in the response queue: `head` is the VMM's (hostile), `tail` the backend's own copy.
/// `None` when `tail` is more than the capacity ahead of `head` (the VMM claims to have consumed
/// responses that were never written: only a broken or hostile VMM writes that).
pub fn blk_resp_room(head: u32, tail: u32) -> Option<u32> {
    let used = tail.wrapping_sub(head);
    if used > BLK_QUEUE_CAP {
        return None;
    }
    Some(BLK_QUEUE_CAP - used)
}

/// Why the backend stops serving a window: an index of the VMM that cannot be right.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlkHostile {
    /// `req.tail` behind `req.head` or more than the capacity ahead of it.
    ReqTail(u32),
    /// `resp.head` claims more consumed responses than were written.
    RespHead(u32),
}

/// R3: how many requests the backend may take from the request queue now, serving them in parallel.
/// `head`/`resp_tail` are its own copies, `tail`/`resp_head` the VMM's (hostile); `owed` = requests it
/// took and has not answered yet (I/O in flight plus responses not yet written), `depth` = the most it
/// keeps in flight. Every request taken needs one place in the response queue later, so the answer
/// never lets `owed` grow past the room the response queue has, nor past `depth`.
pub fn blk_take(head: u32, tail: u32, resp_head: u32, resp_tail: u32, owed: u32, depth: u32) -> Result<u32, BlkHostile> {
    let queued = tail.wrapping_sub(head);
    if queued > BLK_QUEUE_CAP {
        return Err(BlkHostile::ReqTail(tail));
    }
    let room = blk_resp_room(resp_head, resp_tail).ok_or(BlkHostile::RespHead(resp_head))?;
    Ok(queued.min(room.saturating_sub(owed)).min(depth.min(BLK_QUEUE_CAP).saturating_sub(owed)))
}

/// R3, the fence on pause: the VMM has plugged the queues (`plugged`, its header word), and nothing of
/// the VM's disk is moving any more — no request waits in the queue (`head == tail`) and the backend
/// owes no answer (`owed == 0`). From then on, while `plugged` stays set, the backend takes nothing.
pub fn blk_quiesced(plugged: u32, head: u32, tail: u32, owed: u32) -> bool {
    plugged != 0 && head == tail && owed == 0
}

/// R3: what an I/O of `len` bytes, `done` of them already moved, comes to after the kernel reported
/// `res` (bytes moved by this piece, or a negative errno).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlkIo {
    /// All `len` bytes moved.
    Done,
    /// A short transfer: move the rest, `len - done` bytes from `done` on (both inside the range
    /// `blk_check` accepted: `done < len`).
    More { done: u32 },
    /// An error, or no progress (end of file: the disk file shrank under the backend): answer
    /// `BLK_RESP_ERR_IO`.
    Failed,
}

pub fn blk_io(len: u32, done: u32, res: i32) -> BlkIo {
    let Ok(n) = u32::try_from(res) else {
        return BlkIo::Failed;
    };
    if done >= len || n == 0 || n > len - done {
        return if done >= len && n == 0 { BlkIo::Done } else { BlkIo::Failed };
    }
    let done = done + n;
    if done == len {
        BlkIo::Done
    } else {
        BlkIo::More { done }
    }
}

// ---- R4: the network window (docs/RING_CONTRACT_1110.md §2) ----
//
// sDDF net queues (sddf/network/queue.h, x86_64 C layout): `net_queue_t` = tail u16 @0 (the producer's),
// head u16 @2 (the consumer's), consumer_signalled u32 @4 (written by the producer to say "signalled",
// cleared by the consumer to ask for a doorbell), then `net_buff_desc_t` entries of 16 bytes from @8:
// io_or_offset u64 @0 (the buffer's offset in its data area), len u16 @8, oid u8:6 @10. Indices are u16
// and wrap; an entry is at `index % NET_QUEUE_CAP` (65536 is a multiple of the capacity). The VMM of the
// cell is the sDDF client: it owns the rx and tx buffers and offers them in the two free queues (rx free:
// empty buffers for frames to the guest; tx free: empty buffers it fills with the guest's frames); the
// backend takes rx free, fills, gives rx active; takes tx active, sends, gives tx free.

/// Places in each of the four queues (rx free/active, tx free/active).
pub const NET_QUEUE_CAP: u32 = 512;
/// A buffer of either data area, bytes (sDDF `NET_BUFFER_SIZE`).
pub const NET_BUF: u64 = 2048;
/// Buffers the VMM offers per direction (as many as a queue holds).
pub const NET_BUFFERS: u32 = 512;
/// `net_buff_desc_t`.
pub const NET_DESC_SIZE: usize = 16;
/// `net_queue_t` field offsets.
pub const NET_Q_TAIL: u64 = 0;
pub const NET_Q_HEAD: u64 = 2;
pub const NET_Q_SIGNALLED: u64 = 4;
pub const NET_Q_ENTRIES: u64 = 8;
/// The four queues, 16 KiB apart from `QUEUES_OFF`.
pub const NET_RX_FREE_OFF: u64 = 0x4000;
pub const NET_RX_ACTIVE_OFF: u64 = 0x8000;
pub const NET_TX_FREE_OFF: u64 = 0xC000;
pub const NET_TX_ACTIVE_OFF: u64 = 0x10000;
/// The data areas: rx (frames to the guest), then tx (frames from it), 1.5 MiB each.
pub const NET_RX_DATA_OFF: u64 = 0x10_0000;
pub const NET_RX_DATA_SIZE: u64 = 0x18_0000;
pub const NET_TX_DATA_OFF: u64 = 0x28_0000;
pub const NET_TX_DATA_SIZE: u64 = 0x18_0000;
/// The link's MTU and the longest frame either side moves (Ethernet header + MTU; no VLAN tag, no FCS).
pub const NET_MTU: u32 = 1500;
pub const NET_FRAME_MAX: u32 = 1514;
/// The shortest frame: an Ethernet header.
pub const NET_FRAME_MIN: u32 = 14;
const _: () = assert!(NET_RX_FREE_OFF == QUEUES_OFF && NET_TX_ACTIVE_OFF + 0x4000 == QUEUES_OFF + QUEUES_SIZE);
const _: () = assert!(NET_Q_ENTRIES + NET_QUEUE_CAP as u64 * NET_DESC_SIZE as u64 <= 0x4000);
const _: () = assert!(NET_RX_DATA_OFF == DATA_OFF && NET_RX_DATA_OFF + NET_RX_DATA_SIZE == NET_TX_DATA_OFF);
const _: () = assert!(NET_TX_DATA_OFF + NET_TX_DATA_SIZE == WINDOW);
const _: () = assert!(NET_BUFFERS as u64 * NET_BUF <= NET_RX_DATA_SIZE && NET_BUFFERS as u64 * NET_BUF <= NET_TX_DATA_SIZE);
const _: () = assert!(NET_QUEUE_CAP.is_power_of_two() && 65536 % NET_QUEUE_CAP == 0 && NET_FRAME_MAX as u64 <= NET_BUF);

/// The network's info page (at `INFO_OFF`), written by the backend before the VM is resumed: u32 MTU
/// @4, the backend's own MAC (its end of the link, informational) @8, and u32 `ready` @0 last (1).
pub const NET_INFO_READY: u64 = 0;
pub const NET_INFO_MTU: u64 = 4;
pub const NET_INFO_MAC: u64 = 8;
pub const NET_INFO_SIZE: usize = 16;

/// The network window's header words of the cell's VMM after `HDR_PLUGGED` (u32 each, its claims —
/// diagnostics only): frames the V13 filter dropped, of them for a source MAC and for a source IPv4
/// that is not the guest's.
pub const NET_HDR_DROPPED: u64 = 48;
pub const NET_HDR_DROPPED_MAC: u64 = 52;
pub const NET_HDR_DROPPED_IP: u64 = 56;
const _: () = assert!(NET_HDR_DROPPED >= HDR_IN_FLIGHT + 4 && NET_HDR_DROPPED_IP + 4 <= INFO_OFF);

/// Entries waiting in a queue: `head` is the consumer's index, `tail` the producer's. `None` when the
/// producer claims more than the capacity (only a broken or hostile other side writes that).
pub fn net_queued(head: u16, tail: u16) -> Option<u32> {
    let n = u32::from(tail.wrapping_sub(head));
    (n <= NET_QUEUE_CAP).then_some(n)
}

/// Places the producer (`tail`, its own) may still fill: `None` when the consumer's `head` claims to
/// have taken entries that were never put (hostile).
pub fn net_room(head: u16, tail: u16) -> Option<u32> {
    net_queued(head, tail).map(|n| NET_QUEUE_CAP - n)
}

/// Byte offset in the window of entry `index` of the queue at `queue` (one of the four `NET_*_OFF`).
pub fn net_entry_offset(queue: u64, index: u16) -> u64 {
    queue + NET_Q_ENTRIES + u64::from(u32::from(index) % NET_QUEUE_CAP) * NET_DESC_SIZE as u64
}

/// Which data area a descriptor's offset is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetArea {
    Rx,
    Tx,
}

impl NetArea {
    /// `(window offset, size)` of the area.
    pub fn span(self) -> (u64, u64) {
        match self {
            NetArea::Rx => (NET_RX_DATA_OFF, NET_RX_DATA_SIZE),
            NetArea::Tx => (NET_TX_DATA_OFF, NET_TX_DATA_SIZE),
        }
    }
}

/// A buffer named by a checked descriptor: `offset` as the descriptor has it (inside the area, to hand
/// back unchanged), `data` the window offset of its first byte, `len` the descriptor's length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetBuf {
    pub offset: u64,
    pub data: u64,
    pub len: u16,
}

/// Why a descriptor is not used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetRefuse {
    /// The offset is not a buffer of the area (not `NET_BUF`-aligned, or the buffer leaves the area).
    Offset,
    /// A filled buffer whose length is no frame (`NET_FRAME_MIN..=NET_FRAME_MAX`).
    Len,
}

/// A descriptor (16 bytes copied out of a queue once) checked against its data area. `filled`: the
/// buffer carries a frame (tx active), whose length must be a frame's; otherwise (rx free) the length
/// is ignored. Accepted: the whole `NET_BUF` bytes at `data` lie inside the area.
pub fn net_desc_check(raw: &[u8; NET_DESC_SIZE], area: NetArea, filled: bool) -> Result<NetBuf, NetRefuse> {
    let mut b = [0u8; 8];
    b.copy_from_slice(&raw[0..8]);
    let offset = u64::from_le_bytes(b);
    let len = u16::from_le_bytes([raw[8], raw[9]]);
    let (base, size) = area.span();
    if offset % NET_BUF != 0 || offset > size - NET_BUF {
        return Err(NetRefuse::Offset);
    }
    if filled && !(NET_FRAME_MIN..=NET_FRAME_MAX).contains(&u32::from(len)) {
        return Err(NetRefuse::Len);
    }
    Ok(NetBuf { offset, data: base + offset, len })
}

/// The descriptor of buffer `offset` holding `len` bytes (oid 0, as a net client sets it).
pub fn net_desc(offset: u64, len: u16) -> [u8; NET_DESC_SIZE] {
    let mut d = [0u8; NET_DESC_SIZE];
    d[0..8].copy_from_slice(&offset.to_le_bytes());
    d[8..10].copy_from_slice(&len.to_le_bytes());
    d
}

/// The network's info page as the backend writes it, `ready` still 0.
pub fn net_info(mtu: u32, mac: [u8; 6]) -> [u8; NET_INFO_SIZE] {
    let mut i = [0u8; NET_INFO_SIZE];
    i[4..8].copy_from_slice(&mtu.to_le_bytes());
    i[8..14].copy_from_slice(&mac);
    i
}

/// Who a frame says it is from: its source MAC, and for ARP (the sender) and IPv4 (the source) the
/// IPv4 address. What the V13 filter in the VMM checks, looked at again on the backend's side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameSrc {
    pub mac: [u8; 6],
    /// ARP: the sender hardware address (else equal to `mac`).
    pub arp_mac: [u8; 6],
    pub ip4: Option<[u8; 4]>,
}

pub const ETH_ARP: u16 = 0x0806;
pub const ETH_IP4: u16 = 0x0800;

/// The source of `frame` (`None`: shorter than an Ethernet header, a truncated ARP / IPv4 header, an
/// ARP that is not Ethernet/IPv4 — hardware type 1, protocol 0x0800, lengths 6 / 4 — or an IPv4
/// header whose version is not 4: what the V13 filter calls short or not ARP).
pub fn net_frame_src(frame: &[u8]) -> Option<FrameSrc> {
    if frame.len() < 14 {
        return None;
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&frame[6..12]);
    let ty = u16::from_be_bytes([frame[12], frame[13]]);
    let p = &frame[14..];
    let mut src = FrameSrc { mac, arp_mac: mac, ip4: None };
    match ty {
        // ARP for IPv4 over Ethernet: sender hardware address @8, sender protocol address @14
        ETH_ARP => {
            if p.len() < 28 || p[0..6] != [0, 1, 0x08, 0x00, 6, 4] {
                return None;
            }
            src.arp_mac.copy_from_slice(&p[8..14]);
            src.ip4 = Some([p[14], p[15], p[16], p[17]]);
        }
        ETH_IP4 => {
            if p.len() < 20 || p[0] >> 4 != 4 {
                return None;
            }
            src.ip4 = Some([p[12], p[13], p[14], p[15]]);
        }
        _ => {}
    }
    Some(src)
}

/// The frame is from the guest of `mac`/`ip4` as far as its headers say: the source MAC (and an ARP
/// sender's) is `mac`, and an ARP sender's or IPv4 source address is `ip4` (an ARP probe's 0.0.0.0 too).
/// Only ARP and IPv4 are from the guest: the VMM's V13 filter (v13/frame_filter.c, armed) refuses every
/// other EtherType, so another one here (IPv6, an 802.1Q tag around a forged IPv4, ...) comes from a
/// VMM that is not doing its job (gap 8.1: it used to be judged by the MAC alone).
pub fn net_frame_is_from(frame: &[u8], mac: [u8; 6], ip4: [u8; 4]) -> bool {
    let Some(s) = net_frame_src(frame) else { return false };
    let arp = u16::from_be_bytes([frame[12], frame[13]]) == ETH_ARP;
    s.mac == mac && s.arp_mac == mac && s.ip4.is_some_and(|a| a == ip4 || (arp && a == [0; 4]))
}

/// The frame is for the guest of `mac`: its destination is `mac`, or a broadcast or multicast group
/// (bit 0 of the first byte). The backend hands the VM nothing else (on a shared segment it would
/// otherwise see the frames of its neighbours whenever the bridge floods).
pub fn net_frame_for(frame: &[u8], mac: [u8; 6]) -> bool {
    frame.len() >= 14 && (frame[0..6] == mac || frame[0] & 1 != 0)
}

// ---- R5 of gap 2.3: snapshot slots of the service VM (docs/RING_CONTRACT_1110.md §4) ----
//
// The manager maps the snapshot window `w` (C5.1: pool chunks holding the S1 snapshot the cell's VMM
// wrote) at the service VM's slot `w` and describes it in the slot's header (a page of the uno-ctl
// device, the guest's mapping read-only). Only the manager writes the header; the snapshot itself was
// written by the cell's VMM and is hostile like any word of it.

/// Most chunks of a slot (svm/uctl_dev.h `UCTL_SNAP_CHUNKS`: a VM of 512 chunks + the state chunk).
pub const SNAP_CHUNKS_MAX: u32 = 513;
/// A chunk of the window.
pub const SNAP_CHUNK: u64 = 2 << 20;
/// `SNAP_HDR_*`: the header of a slot, after the ring header's bytes (`header`, kind `KIND_SNAPSHOT`,
/// `HDR_WINDOW` = the slot, `HDR_VM_ID`/`HDR_INCARNATION` = the VM saved from or restored into).
/// u64 the snapshot's handle.
pub const SNAP_HDR_HANDLE: usize = 40;
/// u32 chunks mapped at the slot, from chunk 0.
pub const SNAP_HDR_CHUNKS: usize = 48;
/// u32 `SNAP_OP_*`.
pub const SNAP_HDR_OP: usize = 52;
/// u32 the generation: 0 = the slot is empty; written last when the manager publishes, first when it
/// clears; the backend reads it before and after the rest and names it in its answer.
pub const SNAP_HDR_GEN: usize = 56;
pub const SNAP_HDR_LEN: usize = 64;
/// The window holds a snapshot, read-only: write it to the file.
pub const SNAP_OP_SAVE: u32 = 1;
/// The window is empty, writable: fill it from the file.
pub const SNAP_OP_RESTORE: u32 = 2;
/// The highest generation (the answer register has 24 bits for it).
pub const SNAP_GEN_MAX: u32 = (1 << 24) - 1;
/// The S1 format's header (s1/snapshot.h): its magic and `total_size` (the snapshot's bytes from the
/// window's start; manager/sys/cell.h `CELL_SNAP_TOTAL_SIZE_OFF`).
pub const S1_MAGIC: [u8; 8] = *b"UNOS1SNP";
pub const S1_TOTAL_SIZE_OFF: usize = 424;
pub const S1_HEADER: u64 = 4096;

/// A slot's header as the backend may use it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapHeader {
    pub op: u32,
    pub handle: u64,
    pub chunks: u32,
    pub vm_id: u64,
    pub incarnation: u64,
    pub gen: u32,
}

/// The header of slot `slot` the manager writes (`gen` last: [`snap_header_parts`]).
pub fn snap_header(slot: u32, vm_slot: u32, h: &SnapHeader) -> [u8; SNAP_HDR_LEN] {
    let mut b = [0u8; SNAP_HDR_LEN];
    b[..HDR_SIZE].copy_from_slice(&header(KIND_SNAPSHOT, vm_slot, slot, h.vm_id, h.incarnation));
    b[SNAP_HDR_HANDLE..SNAP_HDR_HANDLE + 8].copy_from_slice(&h.handle.to_le_bytes());
    b[SNAP_HDR_CHUNKS..SNAP_HDR_CHUNKS + 4].copy_from_slice(&h.chunks.to_le_bytes());
    b[SNAP_HDR_OP..SNAP_HDR_OP + 4].copy_from_slice(&h.op.to_le_bytes());
    b[SNAP_HDR_GEN..SNAP_HDR_GEN + 4].copy_from_slice(&h.gen.to_le_bytes());
    b
}

/// What the backend may take from a copy of slot `slot`'s header: `None` when the slot is empty
/// (generation 0), or anything is out of the contract (another kind or slot, an operation it does not
/// know, more chunks than a slot has, a generation the answer cannot carry).
pub fn snap_header_check(raw: &[u8; SNAP_HDR_LEN], slot: u32) -> Option<SnapHeader> {
    let mut ring = [0u8; HDR_SIZE];
    ring.copy_from_slice(&raw[..HDR_SIZE]);
    let (vm_id, incarnation) = header_check(&ring, KIND_SNAPSHOT, slot)?;
    let u32_at = |o: usize| u32::from_le_bytes([raw[o], raw[o + 1], raw[o + 2], raw[o + 3]]);
    let mut b = [0u8; 8];
    b.copy_from_slice(&raw[SNAP_HDR_HANDLE..SNAP_HDR_HANDLE + 8]);
    let h = SnapHeader {
        op: u32_at(SNAP_HDR_OP),
        handle: u64::from_le_bytes(b),
        chunks: u32_at(SNAP_HDR_CHUNKS),
        vm_id,
        incarnation,
        gen: u32_at(SNAP_HDR_GEN),
    };
    let op_ok = h.op == SNAP_OP_SAVE || h.op == SNAP_OP_RESTORE;
    (op_ok && (1..=SNAP_CHUNKS_MAX).contains(&h.chunks) && (1..=SNAP_GEN_MAX).contains(&h.gen)).then_some(h)
}

/// SAVE: how many bytes of the window go to the file, from a copy of the window's first
/// `S1_TOTAL_SIZE_OFF + 8` bytes (the cell's VMM wrote them): the S1 magic and a `total_size` that
/// covers the header and fits the `chunks` mapped. `None`: not a snapshot the file may hold.
pub fn snap_save_len(head: &[u8; S1_TOTAL_SIZE_OFF + 8], chunks: u32) -> Option<u64> {
    let mut b = [0u8; 8];
    b.copy_from_slice(&head[S1_TOTAL_SIZE_OFF..]);
    let total = u64::from_le_bytes(b);
    (head[..8] == S1_MAGIC && total >= S1_HEADER && total <= u64::from(chunks.min(SNAP_CHUNKS_MAX)) * SNAP_CHUNK)
        .then_some(total)
}

/// RESTORE: may a file of `file_len` bytes whose first `S1_TOTAL_SIZE_OFF + 8` bytes are `head` fill a
/// window of `chunks`? Its magic is S1's, it says it is `file_len` bytes long, and they fit. (The cell's
/// VMM checks everything else of the snapshot: hashes, records, pages.)
pub fn snap_restore_len(head: &[u8; S1_TOTAL_SIZE_OFF + 8], file_len: u64, chunks: u32) -> Option<u64> {
    snap_save_len(head, chunks).filter(|t| *t == file_len)
}

/// The word the backend writes to `UCTL_REG_SNAP_DONE` (svm/uctl_dev.h): `slot | ok << 7 | gen << 8`.
pub fn snap_done_word(slot: u32, gen: u32, ok: bool) -> Option<u32> {
    (slot < 8 && (1..=SNAP_GEN_MAX).contains(&gen)).then_some(slot | u32::from(ok) << 7 | gen << 8)
}

/// The register word back (the service VM's VMM): (slot, generation, ok).
pub fn snap_done_parts(word: u32) -> Option<(u32, u32, bool)> {
    let (slot, ok, gen) = (word & 0x7f, word & 0x80 != 0, word >> 8);
    (slot < 8 && gen != 0).then_some((slot, gen, ok))
}


#[cfg(test)]
mod tests {
    use super::*;

    fn req(code: u32, offset: u64, block: u64, count: u16, id: u32) -> [u8; BLK_REQ_SIZE] {
        let mut r = [0u8; BLK_REQ_SIZE];
        r[0..4].copy_from_slice(&code.to_le_bytes());
        r[8..16].copy_from_slice(&offset.to_le_bytes());
        r[16..24].copy_from_slice(&block.to_le_bytes());
        r[24..26].copy_from_slice(&count.to_le_bytes());
        r[28..32].copy_from_slice(&id.to_le_bytes());
        r
    }

    #[test]
    fn layout() {
        assert_eq!(BLK_RESP_Q_OFF, 52 << 10);
        assert_eq!(blk_req_offset(BLK_QUEUE_CAP - 1) + BLK_REQ_SIZE as u64, BLK_REQ_ENTRIES_OFF + 32 * 1024);
        assert!(BLK_REQ_ENTRIES_OFF + 32 * 1024 <= BLK_RESP_Q_OFF);
        assert!(blk_resp_offset(BLK_QUEUE_CAP - 1) + BLK_RESP_SIZE as u64 <= QUEUES_OFF + QUEUES_SIZE);
    }

    #[test]
    fn next_place() {
        assert_eq!(blk_next(5, 5), None);
        assert_eq!(blk_next(5, 6), Some(5));
        assert_eq!(blk_next(u32::MAX, 0), Some(BLK_QUEUE_CAP - 1)); // wraps like sDDF
        assert_eq!(blk_next(0, BLK_QUEUE_CAP), Some(0));
        assert_eq!(blk_next(0, BLK_QUEUE_CAP + 1), None);
    }

    #[test]
    fn verdicts() {
        let disk = 1 << 20; // 4 GiB
        assert_eq!(blk_check(&req(0, 0, 0, 1, 7), disk, false), (7, Ok(BlkOp::Read { block: 0, count: 1, data: DATA_OFF })));
        let last = DATA_SIZE - BLOCK;
        assert_eq!(blk_check(&req(1, last, disk - 1, 1, 8), disk, false).1, Ok(BlkOp::Write { block: disk - 1, count: 1, data: DATA_OFF + last }));
        assert_eq!(blk_check(&req(1, last, 0, 2, 0), disk, false).1, Err(BlkRefuse::Data));
        assert_eq!(blk_check(&req(0, 100, 0, 1, 0), disk, false).1, Err(BlkRefuse::Data));
        assert_eq!(blk_check(&req(0, u64::MAX - 4095, 0, 1, 0), disk, false).1, Err(BlkRefuse::Data));
        assert_eq!(blk_check(&req(0, 0, disk, 1, 0), disk, false).1, Err(BlkRefuse::Blocks));
        assert_eq!(blk_check(&req(0, 0, u64::MAX, 2, 0), disk, false).1, Err(BlkRefuse::Blocks));
        assert_eq!(blk_check(&req(0, 0, 0, 0, 0), disk, false).1, Err(BlkRefuse::Empty));
        assert_eq!(blk_check(&req(1, 0, 0, 1, 0), disk, true).1, Err(BlkRefuse::ReadOnly));
        assert_eq!(blk_check(&req(0, 0, 0, 1, 0), disk, true).1, Ok(BlkOp::Read { block: 0, count: 1, data: DATA_OFF }));
        assert_eq!(blk_check(&req(2, 9, 9, 0, 3), disk, true), (3, Ok(BlkOp::Flush)));
        assert_eq!(blk_check(&req(4, 0, 0, 1, 0), disk, false).1, Err(BlkRefuse::BadCode));
        assert_eq!(blk_resp(9, BLK_RESP_OK, 3), [0, 0, 0, 0, 3, 0, 0, 0, 9, 0, 0, 0]);
    }

    #[test]
    fn header_and_info() {
        let h = header(KIND_DISK, 3, 7, 500, 9);
        assert_eq!(header_check(&h, KIND_DISK, 7), Some((500, 9)));
        assert_eq!(header_check(&h, KIND_NET, 7), None);
        assert_eq!(header_check(&h, KIND_DISK, 8), None);
        let mut bad = h;
        bad[0] ^= 1;
        assert_eq!(header_check(&bad, KIND_DISK, 7), None);
        let i = storage_info(b"uno-ring-7", false, 8192, 128);
        assert_eq!(&i[0..10], b"uno-ring-7");
        assert_eq!(i[INFO_READY as usize], 0);
        assert_eq!(u64::from_le_bytes(i[80..88].try_into().unwrap()), 8192);
    }

    #[test]
    fn take_budget() {
        // empty queue: nothing; three queued, room and depth plenty: three
        assert_eq!(blk_take(5, 5, 0, 0, 0, 128), Ok(0));
        assert_eq!(blk_take(5, 8, 0, 0, 0, 128), Ok(3));
        // depth: 128 in flight already, nothing more; 126 -> 2
        assert_eq!(blk_take(0, 10, 0, 0, 128, 128), Ok(0));
        assert_eq!(blk_take(0, 10, 0, 0, 126, 128), Ok(2));
        // the response queue: 1020 unconsumed responses and 3 owed: one more place
        assert_eq!(blk_take(0, 10, 0, 1020, 3, 2048), Ok(1));
        assert_eq!(blk_take(0, 10, 0, 1024, 0, 128), Ok(0));
        // hostile
        assert_eq!(blk_take(5, 4, 0, 0, 0, 128), Err(BlkHostile::ReqTail(4)));
        assert_eq!(blk_take(0, 1025, 0, 0, 0, 128), Err(BlkHostile::ReqTail(1025)));
        assert_eq!(blk_take(0, 1, 9, 0, 0, 128), Err(BlkHostile::RespHead(9)));
        // wraps like sDDF
        assert_eq!(blk_take(u32::MAX, 2, u32::MAX - 1, 1, 0, 128), Ok(3));
    }

    #[test]
    fn quiesce_and_io() {
        assert!(blk_quiesced(1, 7, 7, 0));
        assert!(!blk_quiesced(0, 7, 7, 0));
        assert!(!blk_quiesced(1, 7, 8, 0));
        assert!(!blk_quiesced(1, 7, 7, 1));
        assert_eq!(blk_io(8192, 0, 8192), BlkIo::Done);
        assert_eq!(blk_io(8192, 0, 4096), BlkIo::More { done: 4096 });
        assert_eq!(blk_io(8192, 4096, 4096), BlkIo::Done);
        assert_eq!(blk_io(8192, 4096, 4097), BlkIo::Failed);
        assert_eq!(blk_io(8192, 0, 0), BlkIo::Failed);
        assert_eq!(blk_io(8192, 0, -5), BlkIo::Failed);
        assert_eq!(blk_io(0, 0, 0), BlkIo::Done); // a flush
        assert_eq!(blk_io(0, 0, -5), BlkIo::Failed);
    }

    #[test]
    fn refusals_and_room() {
        assert_eq!(blk_refuse_status(BlkRefuse::ReadOnly), BLK_RESP_ERR_IO);
        for r in [BlkRefuse::BadCode, BlkRefuse::Empty, BlkRefuse::Data, BlkRefuse::Blocks] {
            assert_eq!(blk_refuse_status(r), BLK_RESP_ERR_INVALID_PARAM);
        }
        assert_eq!(blk_resp_room(7, 7), Some(BLK_QUEUE_CAP));
        assert_eq!(blk_resp_room(7, 8), Some(BLK_QUEUE_CAP - 1));
        assert_eq!(blk_resp_room(0, BLK_QUEUE_CAP), Some(0));
        assert_eq!(blk_resp_room(u32::MAX - 1, 1), Some(BLK_QUEUE_CAP - 3)); // wraps like sDDF
        assert_eq!(blk_resp_room(0, BLK_QUEUE_CAP + 1), None);
        assert_eq!(blk_resp_room(8, 7), None); // head ahead of tail
    }
    #[test]
    fn net_layout_and_queues() {
        assert_eq!(net_entry_offset(NET_RX_FREE_OFF, 0), NET_RX_FREE_OFF + 8);
        assert_eq!(net_entry_offset(NET_TX_ACTIVE_OFF, 511) + 16, NET_TX_ACTIVE_OFF + 8 + 512 * 16);
        assert_eq!(net_entry_offset(NET_TX_ACTIVE_OFF, 512), NET_TX_ACTIVE_OFF + 8); // wraps like sDDF
        assert_eq!(net_queued(5, 5), Some(0));
        assert_eq!(net_queued(5, 9), Some(4));
        assert_eq!(net_queued(65535, 1), Some(2));
        assert_eq!(net_queued(0, 512), Some(512));
        assert_eq!(net_queued(0, 513), None);
        assert_eq!(net_queued(9, 5), None);
        assert_eq!(net_room(0, 0), Some(512));
        assert_eq!(net_room(0, 512), Some(0));
        assert_eq!(net_room(1, 0), None);
    }

    #[test]
    fn net_descriptors() {
        let last = NET_RX_DATA_SIZE - NET_BUF;
        assert_eq!(net_desc_check(&net_desc(0, 0), NetArea::Rx, false), Ok(NetBuf { offset: 0, data: NET_RX_DATA_OFF, len: 0 }));
        assert_eq!(net_desc_check(&net_desc(last, 60), NetArea::Tx, true), Ok(NetBuf { offset: last, data: NET_TX_DATA_OFF + last, len: 60 }));
        assert_eq!(net_desc_check(&net_desc(last + NET_BUF, 60), NetArea::Tx, true), Err(NetRefuse::Offset));
        assert_eq!(net_desc_check(&net_desc(100, 60), NetArea::Rx, false), Err(NetRefuse::Offset));
        assert_eq!(net_desc_check(&net_desc(u64::MAX - 2047, 60), NetArea::Rx, false), Err(NetRefuse::Offset));
        assert_eq!(net_desc_check(&net_desc(0, 13), NetArea::Tx, true), Err(NetRefuse::Len));
        assert_eq!(net_desc_check(&net_desc(0, 1515), NetArea::Tx, true), Err(NetRefuse::Len));
        assert_eq!(net_desc_check(&net_desc(0, 1514), NetArea::Tx, true).map(|b| b.len), Ok(1514));
        let i = net_info(1500, [2, 0, 0, 0, 0, 1]);
        assert_eq!(&i[4..8], &1500u32.to_le_bytes());
        assert_eq!(&i[8..14], &[2, 0, 0, 0, 0, 1]);
    }

    /// A frame from 02:00:00:00:00:07 to broadcast; `.0[..len]` is it.
    struct Frame([u8; 64], usize);
    impl core::ops::Deref for Frame {
        type Target = [u8];
        fn deref(&self) -> &[u8] {
            &self.0[..self.1]
        }
    }
    fn frame(ty: u16, payload: &[u8]) -> Frame {
        let mut f = [0u8; 64];
        f[0..6].copy_from_slice(&[0xff; 6]);
        f[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 7]);
        f[12..14].copy_from_slice(&ty.to_be_bytes());
        f[14..14 + payload.len()].copy_from_slice(payload);
        Frame(f, 14 + payload.len())
    }

    #[test]
    fn net_frames() {
        let mac = [2, 0, 0, 0, 0, 7];
        let ip = [10, 77, 0, 2];
        let mut arp = [0u8; 28];
        arp[0..6].copy_from_slice(&[0, 1, 0x08, 0x00, 6, 4]);
        arp[8..14].copy_from_slice(&mac);
        arp[14..18].copy_from_slice(&ip);
        let mut ip4 = [0u8; 20];
        ip4[0] = 0x45;
        ip4[12..16].copy_from_slice(&ip);
        assert!(net_frame_is_from(&frame(ETH_ARP, &arp), mac, ip));
        assert!(net_frame_is_from(&frame(ETH_IP4, &ip4), mac, ip));
        // gap 8.1: only ARP and IPv4, as the VMM's filter: IPv6, a VLAN tag around a forged IPv4, an ARP
        // that is not Ethernet/IPv4, an IPv4 header of another version are not the guest's
        assert!(!net_frame_is_from(&frame(0x86dd, &[0; 40]), mac, ip));
        let mut tagged = [0u8; 24];
        tagged[2..4].copy_from_slice(&ETH_IP4.to_be_bytes());
        tagged[4] = 0x45;
        tagged[16..20].copy_from_slice(&[10, 77, 0, 99]);
        assert!(!net_frame_is_from(&frame(0x8100, &tagged), mac, ip));
        let mut arp6 = arp;
        arp6[2..4].copy_from_slice(&0x86ddu16.to_be_bytes());
        assert!(!net_frame_is_from(&frame(ETH_ARP, &arp6), mac, ip));
        let mut v6 = ip4;
        v6[0] = 0x65;
        assert!(!net_frame_is_from(&frame(ETH_IP4, &v6), mac, ip));
        let mut probe = arp;
        probe[14..18].copy_from_slice(&[0; 4]);
        assert!(net_frame_is_from(&frame(ETH_ARP, &probe), mac, ip));
        let mut forged = ip4;
        forged[15] = 99;
        assert!(!net_frame_is_from(&frame(ETH_IP4, &forged), mac, ip));
        let mut zero_ip = ip4;
        zero_ip[12..16].copy_from_slice(&[0; 4]);
        assert!(!net_frame_is_from(&frame(ETH_IP4, &zero_ip), mac, ip)); // 0.0.0.0 only for an ARP probe
        let mut arp_mac = arp;
        arp_mac[13] = 8;
        assert!(!net_frame_is_from(&frame(ETH_ARP, &arp_mac), mac, ip));
        assert!(!net_frame_is_from(&frame(ETH_ARP, &arp), [2, 0, 0, 0, 0, 8], ip));
        assert!(!net_frame_is_from(&frame(ETH_ARP, &arp[..27]), mac, ip)); // truncated
        assert_eq!(net_frame_src(&[0; 13]), None);
        let f = frame(ETH_IP4, &ip4);
        assert!(net_frame_for(&f, [9; 6])); // broadcast
        let mut uni = frame(ETH_IP4, &ip4);
        uni.0[0..6].copy_from_slice(&mac);
        assert!(net_frame_for(&uni, mac));
        assert!(!net_frame_for(&uni, [2, 0, 0, 0, 0, 8]));
        uni.0[0] = 0x33; // multicast
        assert!(net_frame_for(&uni, [2, 0, 0, 0, 0, 8]));
        assert!(!net_frame_for(&uni[..13], mac));
    }

    #[test]
    fn ring_board() {
        let h = header(KIND_DISK, 3, 7, 500, 9);
        let o = RingOwner { vm_id: 500, incarnation: 9, gen: 41 };
        assert_eq!(ring_owner(&h, KIND_DISK, 7, 41, 41), Some(o));
        assert_eq!(ring_owner(&h, KIND_DISK, 7, 0, 0), None, "a sunk window, however good its header");
        assert_eq!(ring_owner(&h, KIND_DISK, 7, 41, 0), None, "taken away during the attach");
        assert_eq!(ring_owner(&h, KIND_DISK, 7, 41, 42), None, "given again during the attach");
        assert_eq!(ring_owner(&h, KIND_NET, 7, 41, 41), None);
        assert!(ring_live(41, 41) && !ring_live(41, 0) && !ring_live(41, 42) && !ring_live(0, 0));
        assert_eq!(ring_gen_next(0), 1);
        assert_eq!(ring_gen_next(u32::MAX), 1);
        assert_eq!(ring_gen_next(41), 42);
        assert_eq!(ring_board_offset(0), Some(0));
        assert_eq!(ring_board_offset(RING_WINDOWS - 1), Some(RING_BOARD_SIZE - RING_BOARD_WORD));
        assert_eq!(ring_board_offset(RING_WINDOWS), None);
    }

    #[test]
    fn snapshot_slots() {
        let h = SnapHeader { op: SNAP_OP_SAVE, handle: 0x55, chunks: 65, vm_id: 503, incarnation: 7, gen: 9 };
        let b = snap_header(3, 12, &h);
        assert_eq!(snap_header_check(&b, 3), Some(h));
        assert_eq!(snap_header_check(&b, 2), None);
        let empty = snap_header(3, 12, &SnapHeader { gen: 0, ..h });
        assert_eq!(snap_header_check(&empty, 3), None);
        let big = snap_header(3, 12, &SnapHeader { chunks: SNAP_CHUNKS_MAX + 1, ..h });
        assert_eq!(snap_header_check(&big, 3), None);
        let mut head = [0u8; S1_TOTAL_SIZE_OFF + 8];
        head[..8].copy_from_slice(&S1_MAGIC);
        head[S1_TOTAL_SIZE_OFF..].copy_from_slice(&(100u64 << 20).to_le_bytes());
        assert_eq!(snap_save_len(&head, 65), Some(100 << 20));
        assert_eq!(snap_save_len(&head, 49), None, "more than the window");
        assert_eq!(snap_restore_len(&head, 100 << 20, 65), Some(100 << 20));
        assert_eq!(snap_restore_len(&head, (100 << 20) - 1, 65), None, "a truncated file");
        head[0] ^= 1;
        assert_eq!(snap_save_len(&head, 65), None);
        let w = snap_done_word(5, 0x12_3456, true).unwrap();
        assert_eq!(snap_done_parts(w), Some((5, 0x12_3456, true)));
        assert_eq!(snap_done_word(8, 1, true), None);
        assert_eq!(snap_done_word(1, 0, true), None);
        assert_eq!(snap_done_word(1, 1 << 24, true), None);
    }
}

/// Kani: for EVERY request entry (32 arbitrary bytes), disk size and RO flag — no panic, and an
/// accepted read or write names a block-aligned data range inside the window's data area and a
/// block range inside the disk. For every head/tail, the place taken is inside the queue.
#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn blk_check_total() {
        let raw: [u8; BLK_REQ_SIZE] = kani::any();
        let disk: u64 = kani::any();
        let ro: bool = kani::any();
        let (_, v) = blk_check(&raw, disk, ro);
        if let Ok(BlkOp::Read { block, count, data } | BlkOp::Write { block, count, data }) = v {
            assert!(count >= 1);
            assert!(data % BLOCK == 0);
            assert!(data >= DATA_OFF && data + u64::from(count) * BLOCK <= DATA_OFF + DATA_SIZE);
            assert!(block + u64::from(count) <= disk);
        }
        if let Ok(BlkOp::Write { .. }) = v {
            assert!(!ro);
        }
    }

    #[kani::proof]
    fn blk_places_in_bounds() {
        let (head, tail, i): (u32, u32, u32) = (kani::any(), kani::any(), kani::any());
        if let Some(p) = blk_next(head, tail) {
            assert!(p < BLK_QUEUE_CAP);
            assert!(tail != head);
        }
        assert!(blk_req_offset(i) + BLK_REQ_SIZE as u64 <= BLK_RESP_Q_OFF);
        assert!(blk_resp_offset(i) + BLK_RESP_SIZE as u64 <= QUEUES_OFF + QUEUES_SIZE);
    }

    /// For every (hostile) response head: the room reported never lets the backend write more than
    /// the capacity of responses the VMM has not consumed.
    #[kani::proof]
    fn blk_resp_room_bounded() {
        let (head, tail): (u32, u32) = (kani::any(), kani::any());
        if let Some(room) = blk_resp_room(head, tail) {
            assert!(room <= BLK_QUEUE_CAP);
            assert!(tail.wrapping_sub(head) + room == BLK_QUEUE_CAP);
        }
    }

    /// R3: for EVERY index pair of either side and every count the backend keeps: what it may take
    /// is queued, fits the room of the response queue next to what it owes, and stays within its depth.
    #[kani::proof]
    fn blk_take_bounded() {
        let (head, tail, resp_head, resp_tail): (u32, u32, u32, u32) = (kani::any(), kani::any(), kani::any(), kani::any());
        let (owed, depth): (u32, u32) = (kani::any(), kani::any());
        match blk_take(head, tail, resp_head, resp_tail, owed, depth) {
            Ok(n) => {
                assert!(n <= tail.wrapping_sub(head) && tail.wrapping_sub(head) <= BLK_QUEUE_CAP);
                let room = BLK_QUEUE_CAP - resp_tail.wrapping_sub(resp_head);
                assert!(n == 0 || u64::from(n) + u64::from(owed) <= u64::from(room));
                assert!(n == 0 || u64::from(n) + u64::from(owed) <= u64::from(depth.min(BLK_QUEUE_CAP)));
            }
            Err(BlkHostile::ReqTail(t)) => assert!(t == tail && tail.wrapping_sub(head) > BLK_QUEUE_CAP),
            Err(BlkHostile::RespHead(h)) => assert!(h == resp_head && resp_tail.wrapping_sub(resp_head) > BLK_QUEUE_CAP),
        }
    }

    /// R3: "quiesced" exactly when plugged, the queue empty and nothing owed.
    #[kani::proof]
    fn blk_quiesced_exact() {
        let (plugged, head, tail, owed): (u32, u32, u32, u32) = (kani::any(), kani::any(), kani::any(), kani::any());
        assert!(blk_quiesced(plugged, head, tail, owed) == (plugged != 0 && head == tail && owed == 0));
    }

    /// R3: for EVERY kernel result, a short transfer continues strictly inside the range (`done`
    /// grows, stays below `len`), and nothing past `len` is ever counted as done.
    #[kani::proof]
    fn blk_io_bounded() {
        let (len, done, res): (u32, u32, i32) = (kani::any(), kani::any(), kani::any());
        match blk_io(len, done, res) {
            BlkIo::More { done: d } => assert!(d > done && d < len && res > 0 && d - done == res as u32),
            BlkIo::Done => assert!((done >= len && res == 0) || (done < len && res > 0 && done + res as u32 == len)),
            BlkIo::Failed => {}
        }
    }

    /// For EVERY 40 header bytes (the cell's VMM or the service VM may have written them): no panic.
    #[kani::proof]
    fn header_check_total() {
        let raw: [u8; HDR_SIZE] = kani::any();
        let _ = header_check(&raw, kani::any(), kani::any());
    }

    /// What the manager writes is read back as the same VM, and only for its own kind and window.
    #[kani::proof]
    fn header_round_trip() {
        let (kind, slot, window, vm_id, inc): (u32, u32, u32, u64, u64) =
            (kani::any(), kani::any(), kani::any(), kani::any(), kani::any());
        let h = header(kind, slot, window, vm_id, inc);
        assert!(header_check(&h, kind, window) == Some((vm_id, inc)));
        let (k2, w2): (u32, u32) = (kani::any(), kani::any());
        if k2 != kind || w2 != window {
            assert!(header_check(&h, k2, w2).is_none());
        }
    }

    /// F-SINK: for EVERY 40 header bytes (a sunk window's header may be the guest's disk blocks) and
    /// every pair of board words: a backend attaches only under one non-zero generation seen before and
    /// after its copies, and then exactly to the VM the header names; a window with no VM (board 0) is
    /// never attached to, whatever its bytes.
    #[kani::proof]
    fn ring_owner_needs_the_board() {
        let raw: [u8; HDR_SIZE] = kani::any();
        let (kind, window, before, after): (u32, u32, u32, u32) = (kani::any(), kani::any(), kani::any(), kani::any());
        match ring_owner(&raw, kind, window, before, after) {
            Some(o) => {
                assert!(before != 0 && before == after && o.gen == before);
                assert!(header_check(&raw, kind, window) == Some((o.vm_id, o.incarnation)));
            }
            None => assert!(before == 0 || before != after || header_check(&raw, kind, window).is_none()),
        }
        assert!(ring_owner(&raw, kind, window, 0, after).is_none());
    }

    /// F-SINK: a backend is live exactly while the board has its non-zero generation: never on a sunk
    /// window (0), never after the window was given again (the manager's next generation, which differs
    /// from every previous one of its counter for 2^32 attaches, and is never 0).
    #[kani::proof]
    fn ring_live_exact() {
        let (attached, board): (u32, u32) = (kani::any(), kani::any());
        assert!(ring_live(attached, board) == (attached != 0 && board == attached));
        assert!(!ring_live(attached, 0));
        let next = ring_gen_next(attached);
        assert!(next != 0 && next != attached);
        assert!(!ring_live(attached, next));
        // a backend attached under `next` (the window given again) is live under it
        assert!(ring_live(next, next));
    }

    /// F-SINK: every window's word lies inside the board page, words of distinct windows do not overlap,
    /// and there is no word for a window past the last.
    #[kani::proof]
    fn ring_board_words_disjoint() {
        let (a, b): (u32, u32) = (kani::any(), kani::any());
        match (ring_board_offset(a), ring_board_offset(b)) {
            (Some(x), Some(y)) => {
                assert!(x % RING_BOARD_WORD == 0 && x + RING_BOARD_WORD <= RING_BOARD_SIZE);
                assert!(a == b || x + RING_BOARD_WORD <= y || y + RING_BOARD_WORD <= x);
            }
            (None, _) => assert!(a >= RING_WINDOWS),
            (_, None) => assert!(b >= RING_WINDOWS),
        }
    }
    /// R4: for EVERY pair of u16 indices either side may have written: the queue length and the room
    /// are within the capacity and add up to it; `None` exactly when the producer is past the capacity.
    #[kani::proof]
    fn net_queue_bounded() {
        let (head, tail): (u16, u16) = (kani::any(), kani::any());
        match net_queued(head, tail) {
            Some(n) => {
                assert!(n <= NET_QUEUE_CAP && u32::from(tail.wrapping_sub(head)) == n);
                assert!(net_room(head, tail) == Some(NET_QUEUE_CAP - n));
            }
            None => {
                assert!(u32::from(tail.wrapping_sub(head)) > NET_QUEUE_CAP);
                assert!(net_room(head, tail).is_none());
            }
        }
    }

    /// R4: for EVERY index, an entry of each of the four queues lies inside its own 16 KiB page of
    /// the queue area and never on the queue's index words.
    #[kani::proof]
    fn net_entry_in_queue() {
        let i: u16 = kani::any();
        for q in [NET_RX_FREE_OFF, NET_RX_ACTIVE_OFF, NET_TX_FREE_OFF, NET_TX_ACTIVE_OFF] {
            let e = net_entry_offset(q, i);
            assert!(e >= q + NET_Q_ENTRIES && e + NET_DESC_SIZE as u64 <= q + 0x4000);
            assert!(e + NET_DESC_SIZE as u64 <= QUEUES_OFF + QUEUES_SIZE);
            assert!((e - q - NET_Q_ENTRIES) % NET_DESC_SIZE as u64 == 0);
        }
    }

    /// R4: for EVERY 16 descriptor bytes the other side wrote and either area: an accepted buffer is a
    /// whole `NET_BUF` inside that area (and not in the other one, nor in the queues), aligned, the
    /// offset handed back unchanged; a filled one carries a frame's length that fits the buffer.
    #[kani::proof]
    fn net_desc_check_total() {
        let raw: [u8; NET_DESC_SIZE] = kani::any();
        let rx: bool = kani::any();
        let filled: bool = kani::any();
        let area = if rx { NetArea::Rx } else { NetArea::Tx };
        let (base, size) = area.span();
        if let Ok(b) = net_desc_check(&raw, area, filled) {
            assert!(b.offset % NET_BUF == 0 && b.offset + NET_BUF <= size);
            assert!(b.data == base + b.offset && b.data >= base && b.data + NET_BUF <= base + size);
            assert!(b.data >= DATA_OFF && b.data + NET_BUF <= WINDOW);
            assert!(b.offset == u64::from_le_bytes([raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]]));
            if filled {
                assert!(u32::from(b.len) >= NET_FRAME_MIN && u32::from(b.len) <= NET_FRAME_MAX);
                assert!(u64::from(b.len) <= NET_BUF);
            }
            assert!(net_desc_check(&net_desc(b.offset, b.len), area, filled) == Ok(b));
        }
    }

    /// R4: for EVERY frame of up to 64 bytes (the headers looked at fit in 14 + 28): looking at its
    /// source never panics, and "from the guest" needs the guest's MAC as the source and an ARP or IPv4
    /// EtherType; "for the guest" needs at least an Ethernet header.
    #[kani::proof]
    fn net_frame_total() {
        let buf: [u8; 64] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 64);
        let f = &buf[..len];
        let mac: [u8; 6] = kani::any();
        let ip: [u8; 4] = kani::any();
        if net_frame_is_from(f, mac, ip) {
            assert!(len >= 14 && f[6..12] == mac);
            // gap 8.1: only ARP and IPv4 (as the VMM's V13 filter)
            assert!(f[12] == 0x08 && (f[13] == 0x06 || f[13] == 0x00));
        }
        if net_frame_for(f, mac) {
            assert!(len >= 14);
        }
        if let Some(s) = net_frame_src(f) {
            assert!(len >= 14 && s.mac[..] == f[6..12]);
        }
    }

    /// R5: for EVERY 64 bytes of a slot's header: no panic, and what is accepted is in the contract
    /// (a known operation, 1..=SNAP_CHUNKS_MAX chunks, a generation the answer carries, this slot).
    #[kani::proof]
    fn snap_header_check_total() {
        let raw: [u8; SNAP_HDR_LEN] = kani::any();
        let slot: u32 = kani::any();
        if let Some(h) = snap_header_check(&raw, slot) {
            assert!(h.op == SNAP_OP_SAVE || h.op == SNAP_OP_RESTORE);
            assert!(h.chunks >= 1 && h.chunks <= SNAP_CHUNKS_MAX && h.gen >= 1 && h.gen <= SNAP_GEN_MAX);
            assert!(u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]) == slot);
        }
    }

    /// R5: what the manager publishes is read back as the same, and for no other slot.
    #[kani::proof]
    fn snap_header_round_trip() {
        let h = SnapHeader {
            op: kani::any(),
            handle: kani::any(),
            chunks: kani::any(),
            vm_id: kani::any(),
            incarnation: kani::any(),
            gen: kani::any(),
        };
        let (slot, vm_slot, other): (u32, u32, u32) = (kani::any(), kani::any(), kani::any());
        let b = snap_header(slot, vm_slot, &h);
        let valid = (h.op == SNAP_OP_SAVE || h.op == SNAP_OP_RESTORE)
            && h.chunks >= 1
            && h.chunks <= SNAP_CHUNKS_MAX
            && h.gen >= 1
            && h.gen <= SNAP_GEN_MAX;
        assert!(snap_header_check(&b, slot) == if valid { Some(h) } else { None });
        if other != slot {
            assert!(snap_header_check(&b, other).is_none());
        }
    }

    /// R5: for EVERY first bytes of a window (the cell's VMM wrote them), any chunk count and any file
    /// length: the bytes the backend writes or reads cover the S1 header and stay inside the window it
    /// has mapped (so `offset < len` never reaches past the slot), and a file is taken only whole.
    #[kani::proof]
    fn snap_lengths_in_window() {
        let head: [u8; S1_TOTAL_SIZE_OFF + 8] = kani::any();
        let (chunks, file_len): (u32, u64) = (kani::any(), kani::any());
        if let Some(n) = snap_save_len(&head, chunks) {
            assert!(n >= S1_HEADER && n <= u64::from(chunks) * SNAP_CHUNK && n <= u64::from(SNAP_CHUNKS_MAX) * SNAP_CHUNK);
        }
        if let Some(n) = snap_restore_len(&head, file_len, chunks) {
            assert!(n == file_len && n >= S1_HEADER && n <= u64::from(chunks) * SNAP_CHUNK);
        }
    }

    /// R5: the answer word round-trips for every valid (slot, generation, ok), and every word the
    /// VMM decodes names a slot and a non-zero generation.
    #[kani::proof]
    fn snap_done_word_round_trip() {
        let (slot, gen, ok): (u32, u32, bool) = (kani::any(), kani::any(), kani::any());
        if let Some(w) = snap_done_word(slot, gen, ok) {
            assert!(snap_done_parts(w) == Some((slot, gen, ok)));
        } else {
            assert!(slot >= 8 || gen == 0 || gen > SNAP_GEN_MAX);
        }
        let word: u32 = kani::any();
        if let Some((s, g, _)) = snap_done_parts(word) {
            assert!(s < 8 && g >= 1 && g <= SNAP_GEN_MAX);
        }
    }
}
