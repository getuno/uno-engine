// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! R2 of gap 2.3 (docs/RING_CONTRACT_1110.md §2-§3): a VM's disk ring window; R4: and its network
//! window, made the same way (ring `i` of `CELL_RINGS`: 0 disk, 1 network — `VmSpec::rings[i]`, the
//! header's kind `RING_KIND[i]`, in the cell at `ring_hva(i)`, its channel `RING_CH[i]`).
//!
//! Two metadata chunks of the VM (the model charges `meta_ring_chunks` for every ring window of a
//! CREATE), each one 2 MiB frame, zeroed by the retype. They are mapped:
//!   - in the VM's cell at `CELL_RING_HVA` (its VMM runs virtio-blk on the sDDF queues in them);
//!   - in the service VM's guest at `UCTL_RING_GPA + window * UCTL_RING_WINDOW` (its backend serves them),
//!     through capabilities of the cell's own arena, so the cell's revoke would take them too;
//! with the header (`uno_ring::header`) written by the manager before either side runs. Doorbells:
//! the cell gets the service VM's notification with the badge of the window's ring group at its
//! output channel `CELL_CH_RING_DISK`; the service VM's VMM gets the cell's notification with the
//! badge of `CELL_CH_RING_DISK` at slot `window` of its CNode of doorbells. On DESTROY (`vm_kill`)
//! the service VM loses both first, then the cell is stopped and its chunks go back to the pool.
//!
//! R3: the service VM's guest never faults in the window range. Every window without a VM (never
//! given, or after DESTROY) has the **sink** there: one zeroed 2 MiB frame of the service VM's own
//! (a chunk it keeps for good), mapped read-write over both halves of every such window through a
//! capability per mapping (2048 copies, in `SINK_BLOCKS` blocks of the service VM's arena).
//! `ring_attach` takes the window's two sink mappings away before it maps the VM's frames;
//! `ring_detach` puts them back after it unmapped them. So a backend still touching a window after
//! DESTROY — whatever instruction it uses, `rep movs`, vector moves, the kernel's copies — reads and
//! writes the sink, which no cell ever sees (only the service VM's guest has it mapped: it is shared
//! between that guest's own windows only). In the instant between the two the access faults and
//! the VMM retries it (svm/svm_vmm.c `ring_npf`).
//!
//! F-SINK: the sink is shared by every window without a VM and the backends' disk reads in flight
//! at DESTROY land in it late, so it can hold any bytes, a valid header too (the guest's own disk
//! blocks, at window offset 2 MiB + x = sink offset x). So whether window `w` is a VM's is said by the
//! **ring board**, page 4 of the uno-ctl device (`UCTL_RING_BOARD_OFF`, read-only in the guest,
//! written only here): word `w` is the generation of the window's attach (`uno_ring::ring_gen_next`
//! of the last one given, never 0), stored after the VM's frames are mapped into the service VM, and
//! 0, stored before they go. The backends trust it, not the window (`uno_ring::ring_owner`,
//! `ring_live`): a late write into the sink makes no sunk window look like a VM's.
//!
//! R3: the windows the service VM's guest holds (`/dev/uno-ring<w>` open, or mapped, or in an
//! io_uring) are in `svm_held`; the model asks `ring_held` before it gives a window to a VM.
//!
//! The manager writes the window once and never reads it: nothing here decodes what the cell or the
//! service VM wrote.
//!
//! R5: the snapshot slots (docs/RING_CONTRACT_1110.md §4, svm/uctl_dev.h `UCTL_SNAP_*`). Slot `w` of
//! the service VM is where snapshot window `w` (C5.1, the model's) goes into its guest, chunk `j` at
//! `UCTL_SNAP_GPA + w * UCTL_SNAP_STRIDE + j * 2 MiB` through the chunk frame's second capability
//! (`snap_frame + 1`; the first one maps the window into a cell), read-only for a SAVE and writable
//! for a RESTORE from a file. The same sink as the ring range lies under every chunk of every slot
//! without a window (`UCTL_SNAP_SLOTS * UCTL_SNAP_CHUNKS` copies more), so the slots never fault
//! either. The slot's header (`uno_ring::snap_header`) is in page 3 of the uno-ctl device, which the
//! guest has read-only: the manager writes it after the chunks are mapped and clears it (generation
//! first) before they go. The service VM's guest holds slot `w` as hold number `UCTL_RING_WINDOWS + w`.
use super::*;
use crate::svm::{
    CELL_CH_RING_DISK, CELL_CH_RING_GROUP, CELL_CH_RING_NET, CELL_RING_CAP_BITS, CELL_RING_CAP_ROOT, CELL_RING_HVA, UCTL_RING_GPA,
    UCTL_RING_BOARD_WORD, UCTL_RING_GROUPS, UCTL_RING_WINDOW, UCTL_RING_WINDOWS, UCTL_SNAP_CHUNKS, UCTL_SNAP_GPA, UCTL_SNAP_HDR_SIZE, UCTL_SNAP_SLOTS,
    UCTL_SNAP_STRIDE,
};

const _: () = assert!(UCTL_RING_WINDOW == 2 * LARGE && CELL_RING_HVA % (1 << 30) == 0 && UCTL_RING_GPA % (1 << 30) == 0);
// the window's guest range of the service VM is above its RAM and the uno-ctl device
const _: () = assert!(UCTL_RING_GPA > crate::svm::UCTL_DEV_GPA && (crate::svm::SVM_RAM_CHUNKS as u64) << CHUNK_BITS <= UCTL_RING_GPA);
// in the cell: above the RAM window (guest-physical below 64 GiB, `ram_place`, whatever the image's
// layout: CELL_VMEM_* of gap 4.3 too) and the snapshot window (RAM + 1 chunk), in the first 512 GiB (the
// page directory pointer table `build` makes for the image; the IPC buffer's is another one)
const _: () = assert!(RAM_HVA + (64 << 30) <= CELL_SNAP_HVA);
const _: () = assert!(CELL_SNAP_HVA + ((RAM_MAX as u64 + 1) << LARGE_BITS) <= CELL_RING_HVA);
const _: () = assert!(CELL_RING_HVA + (1 << 30) <= 1 << 39);

/// Blocks of the service VM's arena holding the sink's copies: one per window half.
pub(super) const SINK_BLOCKS: usize = (2 * UCTL_RING_WINDOWS / SINK_PER_BLOCK) as usize;
const SINK_PER_BLOCK: u32 = 256;
const _: () = assert!(SINK_PER_BLOCK == BLOCK_SLOTS && (2 * UCTL_RING_WINDOWS) % SINK_PER_BLOCK == 0);
/// Words of the bitmap of held windows.
pub(super) const HELD_WORDS: usize = (UCTL_RING_WINDOWS / 64) as usize;
/// R5: blocks of the service VM's arena holding the sink's copies over the snapshot slots.
pub(super) const SNAP_SINK_BLOCKS: usize = (UCTL_SNAP_SLOTS * UCTL_SNAP_CHUNKS).div_ceil(SINK_PER_BLOCK) as usize;
// with the ring range's, within the 32 blocks of a cell's arena (and some left for the cell itself)
const _: () = assert!(SINK_BLOCKS + SNAP_SINK_BLOCKS <= 26 && UCTL_SNAP_SLOTS <= 32);
const _: () = assert!(SNAP_WINDOW_MAX >= UCTL_SNAP_CHUNKS && UCTL_SNAP_STRIDE % (1 << 30) == 0);

/// Where chunk `j` of snapshot slot `w` is in the service VM's guest.
const fn snap_gpa(w: u32, j: u32) -> u64 {
    UCTL_SNAP_GPA + w as u64 * UCTL_SNAP_STRIDE + j as u64 * LARGE
}

/// The ring windows a cell can have: disk (`VmSpec::rings[0]`) and network (`rings[1]`).
pub(super) const CELL_RINGS: usize = 2;
const RING_KIND: [u32; CELL_RINGS] = [uno_ring::KIND_DISK, uno_ring::KIND_NET];
const RING_CH: [u32; CELL_RINGS] = [CELL_CH_RING_DISK, CELL_CH_RING_NET];
const RING_CAP: [u64; CELL_RINGS] = [CELL_CAP_DISK_RING, CELL_CAP_NET_RING];
// both in the page directory of `CELL_RING_HVA` (1 GiB), the channels are libmicrokit's (below 63)
const _: () = assert!(CELL_RINGS as u64 * UCTL_RING_WINDOW <= 1 << 30 && CELL_CH_RING_NET < 63 && CELL_CH_RING_DISK != CELL_CH_RING_NET);

/// Where ring `i` of a VM is in its cell (manager/sys/cell.h `CELL_RING_HVA`, 4 MiB apart).
pub(super) const fn ring_hva(i: usize) -> u64 {
    CELL_RING_HVA + i as u64 * UCTL_RING_WINDOW
}

/// A VM's ring window: its number and the first of the two capabilities the service VM's guest maps.
#[derive(Clone, Copy)]
pub(super) struct RingMap {
    window: u32,
    svm_frames: u32,
}

impl RingMap {
    pub(super) const NONE: Self = RingMap { window: u32::MAX, svm_frames: 0 };
}

impl SelBackend {
    /// The ring windows a VM being built gets: where the service VM runs (and can serve them) and the
    /// VMM image has virtio-blk (disk) / virtio-net (network) on them. Otherwise none (the model's
    /// charge for a window not given is unused metadata).
    pub(super) fn ring_wanted(&self, slot: Slot, spec: &VmSpec, caps: u64) -> [Option<u32>; CELL_RINGS] {
        let served = slot != SVM_SLOT && self.svm_rings != 0 && self.is_svm(SVM_SLOT);
        core::array::from_fn(|i| {
            let w = spec.rings[i];
            (served && caps & RING_CAP[i] != 0 && w < UCTL_RING_WINDOWS).then_some(w)
        })
    }

    /// The service VM's side of the ring windows, made once when its cell is built: its CNode of
    /// doorbells (root slot `CELL_RING_CAP_ROOT`, guard so that cptr `CELL_RING_CAP_ROOT << 58 | w`
    /// is slot `w`), the nested page directories of the whole window range, and the sink (R3) from
    /// chunk `sink`, mapped over all of it.
    pub(super) fn svm_rings_init(&mut self, sink: u32) -> Result<(), BackendError> {
        let kern = self.kern;
        let sink_frame = CHUNK_BASE + self.n_chunks + 2 * sink;
        self.ka.retype(sink, large_frame(), sink_frame, 1).map_err(kerr)?;
        let c = self.cells.get_mut(usize::from(SVM_SLOT)).ok_or(BackendError(ERR_BAD_SLOT))?;
        macro_rules! alloc {
            ($o:expr) => {
                c.arena.alloc(&mut self.ka, &mut self.sb, $o, 1).map_err(aerr)?
            };
        }
        let cn = alloc!(obj(sel4::ObjectBlueprint::CNode { size_bits: usize::from(CELL_RING_CAP_BITS) }));
        let guard = sel4::CNodeCapData::new(0, usize::from(64 - CELL_ROOT_BITS - CELL_RING_CAP_BITS)).into_word();
        kern.mint_into(c.root, CELL_ROOT_BITS, CELL_RING_CAP_ROOT, cn, rights(true, true, true), guard).map_err(kerr)?;
        let ept = kern.cptr(c.ept);
        let end = UCTL_RING_GPA + u64::from(UCTL_RING_WINDOWS) * UCTL_RING_WINDOW;
        for gib in (UCTL_RING_GPA >> 30)..(end >> 30) {
            if c.ept_pd & (1 << gib) == 0 {
                let pd = alloc!(x86(sel4::ObjectBlueprintX86::EPTPageDirectory));
                k::ept_pd_map(kern.cptr(pd), ept, gib << 30).map_err(kerr)?;
                c.ept_pd |= 1 << gib;
            }
        }
        for b in 0..SINK_BLOCKS {
            let first = c.arena.slots::<u32>(&mut self.sb, SINK_PER_BLOCK).map_err(aerr)?;
            for j in 0..SINK_PER_BLOCK {
                let half = b as u32 * SINK_PER_BLOCK + j;
                kern.copy(first + j, sink_frame, rights(true, true, false)).map_err(kerr)?;
                k::ept_page_map(kern.cptr(first + j), ept, UCTL_RING_GPA + u64::from(half) * LARGE, true).map_err(kerr)?;
            }
            self.svm_sink[b] = first;
        }
        // R5: the snapshot slots: their page directories, the sink over every chunk
        for w in 0..UCTL_SNAP_SLOTS {
            for gib in (snap_gpa(w, 0) >> 30)..=((snap_gpa(w, UCTL_SNAP_CHUNKS) - 1) >> 30) {
                if c.ept_pd & (1 << gib) == 0 {
                    let pd = alloc!(x86(sel4::ObjectBlueprintX86::EPTPageDirectory));
                    k::ept_pd_map(kern.cptr(pd), ept, gib << 30).map_err(kerr)?;
                    c.ept_pd |= 1 << gib;
                }
            }
        }
        let all = UCTL_SNAP_SLOTS * UCTL_SNAP_CHUNKS;
        for b in 0..SNAP_SINK_BLOCKS {
            let n = (all - b as u32 * SINK_PER_BLOCK).min(SINK_PER_BLOCK);
            let first = c.arena.slots::<u32>(&mut self.sb, n).map_err(aerr)?;
            for i in 0..n {
                let at = b as u32 * SINK_PER_BLOCK + i;
                kern.copy(first + i, sink_frame, rights(true, true, false)).map_err(kerr)?;
                let gpa = snap_gpa(at / UCTL_SNAP_CHUNKS, at % UCTL_SNAP_CHUNKS);
                k::ept_page_map(kern.cptr(first + i), ept, gpa, true).map_err(kerr)?;
            }
            self.svm_snap_sink[b] = first;
        }
        self.svm_rings = cn;
        Ok(())
    }

    /// R5: the capability of the sink's mapping over chunk `j` of snapshot slot `w`.
    fn snap_sink_cap(&self, w: u32, j: u32) -> Option<u32> {
        if w >= UCTL_SNAP_SLOTS || j >= UCTL_SNAP_CHUNKS {
            return None;
        }
        let at = w * UCTL_SNAP_CHUNKS + j;
        self.svm_snap_sink.get((at / SINK_PER_BLOCK) as usize).map(|b| b + at % SINK_PER_BLOCK)
    }

    /// R5: map snapshot window chunk `chunk` (its frame `f`, made by `snap_chunk_init`) as chunk `index`
    /// of slot `w` in the service VM's guest, through the frame's second capability; the sink goes first.
    pub(super) fn svm_snap_map(&mut self, w: u32, index: u32, chunk: Chunk, write: bool) -> Result<(), BackendError> {
        let kern = self.kern;
        let f = self.snap_frame(chunk)?;
        let sink = self.snap_sink_cap(w, index).ok_or(BackendError(ERR_RANGE))?;
        if self.svm_board == 0 {
            return Err(BackendError(ERR_BAD_STATE));
        }
        let svm_ept = self.cells.get(usize::from(SVM_SLOT)).ok_or(BackendError(ERR_BAD_SLOT))?.ept;
        kern.copy(f + 1, f, rights(true, write, false)).map_err(kerr)?;
        let _ = k::page_unmap(kern.cptr(sink));
        k::ept_page_map(kern.cptr(f + 1), kern.cptr(svm_ept), snap_gpa(w, index), write).map_err(kerr)
    }

    /// R5: chunk `index` of slot `w` leaves the service VM's guest (its capability goes), the sink is back.
    pub(super) fn svm_snap_unmap(&mut self, w: u32, index: u32, chunk: Chunk) {
        let kern = self.kern;
        let (Ok(f), Some(sink)) = (self.snap_frame(chunk), self.snap_sink_cap(w, index)) else { return };
        let Some(svm_ept) = self.cells.get(usize::from(SVM_SLOT)).map(|s| s.ept) else { return };
        let _ = k::page_unmap(kern.cptr(f + 1));
        let _ = kern.delete(f + 1);
        // a failure leaves the chunk unmapped: the VMM reads it as 0 there
        let _ = k::ept_page_map(kern.cptr(sink), kern.cptr(svm_ept), snap_gpa(w, index), true);
    }

    /// R5: the header of slot `w`: written whole with the generation last, or cleared generation first.
    pub(super) fn svm_snap_board(&mut self, w: u32, b: Option<vm_model::SnapBoard>) {
        if self.svm_board == 0 || w >= UCTL_SNAP_SLOTS {
            return;
        }
        let at = (self.svm_board + u64::from(w) * UCTL_SNAP_HDR_SIZE) as *mut u8;
        let gen_at = uno_ring::SNAP_HDR_GEN;
        let bytes = match b {
            Some(b) => {
                let op = match b.op {
                    vm_model::SnapFileOp::Save => uno_ring::SNAP_OP_SAVE,
                    vm_model::SnapFileOp::Restore => uno_ring::SNAP_OP_RESTORE,
                };
                let h = uno_ring::SnapHeader {
                    op,
                    handle: b.handle,
                    chunks: b.chunks,
                    vm_id: b.vm_id,
                    incarnation: b.incarnation,
                    gen: b.gen,
                };
                uno_ring::snap_header(w, u32::from(b.slot), &h)
            }
            None => [0; uno_ring::SNAP_HDR_LEN],
        };
        // SAFETY: `svm_board` is the manager's own writable mapping of the header page (svm_window),
        // UCTL_SNAP_SLOTS headers of UCTL_SNAP_HDR_SIZE >= SNAP_HDR_LEN bytes in it; the service VM's
        // guest reads it (read-only), so every store is volatile and the generation is ordered.
        unsafe {
            if b.is_none() {
                core::ptr::write_volatile(at.add(gen_at) as *mut u32, 0);
                core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            }
            for (i, v) in bytes.iter().enumerate() {
                if !(gen_at..gen_at + 4).contains(&i) {
                    core::ptr::write_volatile(at.add(i), *v);
                }
            }
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            let mut g = [0u8; 4];
            g.copy_from_slice(&bytes[gen_at..gen_at + 4]);
            core::ptr::write_volatile(at.add(gen_at) as *mut u32, u32::from_le_bytes(g));
        }
    }

    /// F-SINK: window `w`'s word on the ring board: `gen` (its attach's generation) or 0 (no VM). A
    /// SeqCst fence after the store: the next step (DESTROY's unmapping, or the start of the cell) comes
    /// after the service VM can see it.
    fn ring_board_set(&mut self, w: u32, gen: u32) {
        if self.svm_ring_board == 0 || w >= UCTL_RING_WINDOWS {
            return;
        }
        let at = (self.svm_ring_board + u64::from(w) * UCTL_RING_BOARD_WORD) as *mut u32;
        // SAFETY: `svm_ring_board` is the manager's own writable mapping of the ring board page
        // (svm_window), UCTL_RING_WINDOWS aligned words in it; the service VM's guest reads it
        // (read-only), so the store is volatile and fenced.
        unsafe {
            core::ptr::write_volatile(at, gen);
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    }

    /// The capability of the sink's mapping over half `i` of window `w`.
    fn sink_cap(&self, w: u32, i: u32) -> u32 {
        let half = 2 * w + i;
        self.svm_sink[(half / SINK_PER_BLOCK) as usize] + half % SINK_PER_BLOCK
    }

    /// R3: the service VM's guest holds window `w` (`held`) or let go of it (the last user is gone).
    /// R5: `UCTL_RING_WINDOWS + s` is snapshot slot `s`.
    pub(crate) fn ring_hold(&mut self, w: u32, held: bool) {
        if let Some(s) = w.checked_sub(UCTL_RING_WINDOWS).filter(|s| *s < UCTL_SNAP_SLOTS) {
            if held {
                self.svm_snap_held |= 1 << s;
            } else {
                self.svm_snap_held &= !(1 << s);
            }
            return;
        }
        if let Some(word) = self.svm_held.get_mut((w / 64) as usize) {
            if held {
                *word |= 1 << (w % 64);
            } else {
                *word &= !(1 << (w % 64));
            }
        }
    }

    pub(super) fn ring_is_held(&self, w: u32) -> bool {
        self.svm_held.get((w / 64) as usize).is_some_and(|word| word & (1 << (w % 64)) != 0)
    }

    /// Give VM `slot` (built, not started) its ring windows `wanted` (`ring_wanted`): the page directory
    /// of `CELL_RING_HVA` once, then each window. Distinct windows: the model refuses one twice.
    pub(super) fn rings_attach(&mut self, slot: Slot, wanted: [Option<u32>; CELL_RINGS], spec: &VmSpec) -> Result<(), BackendError> {
        if wanted.iter().all(Option::is_none) {
            return Ok(());
        }
        let kern = self.kern;
        let c = self.cells.get_mut(usize::from(slot)).ok_or(BackendError(ERR_BAD_SLOT))?;
        let pd = c.arena.alloc(&mut self.ka, &mut self.sb, x86(sel4::ObjectBlueprintX86::PageDirectory), 1).map_err(aerr)?;
        k::pd_map(kern.cptr(pd), kern.cptr(c.vspace), CELL_RING_HVA).map_err(kerr)?;
        for (i, w) in wanted.into_iter().enumerate() {
            if let Some(w) = w {
                self.ring_attach(slot, i, w, spec)?;
            }
        }
        Ok(())
    }

    /// Give VM `slot` ring window `w` as its ring `i`; see the module comment.
    fn ring_attach(&mut self, slot: Slot, i: usize, w: u32, spec: &VmSpec) -> Result<(), BackendError> {
        let kern = self.kern;
        let rings = self.svm_rings;
        let (svm_ept, svm_ntfn) = {
            let s = self.cells.get(usize::from(SVM_SLOT)).ok_or(BackendError(ERR_BAD_SLOT))?;
            (s.ept, s.ntfn)
        };
        let sink = [self.sink_cap(w, 0), self.sink_cap(w, 1)];
        let (hva, ch) = (ring_hva(i), RING_CH[i]);
        let c = self.cells.get_mut(usize::from(slot)).ok_or(BackendError(ERR_BAD_SLOT))?;
        if c.rings[i].window != RingMap::NONE.window {
            return Err(BackendError(ERR_BAD_SLOT));
        }
        let vs = kern.cptr(c.vspace);
        // the service VM's capabilities to the two frames (one mapping per capability), and the
        // manager's to the header frame
        let copies = c.arena.slots::<u32>(&mut self.sb, 3).map_err(aerr)?;
        let mut header = 0;
        for j in 0..2u32 {
            let chunk = c.arena.take_meta().ok_or(BackendError(ERR_ARENA_MEMORY))?;
            let f = c.arena.alloc_whole(&mut self.ka, &mut self.sb, chunk, large_frame()).map_err(aerr)?;
            k::page_map(kern.cptr(f), vs, hva + u64::from(j) * LARGE, true).map_err(kerr)?;
            kern.copy(copies + j, f, rights(true, true, false)).map_err(kerr)?;
            if j == 0 {
                header = f;
            }
        }
        kern.copy(copies + 2, header, rights(true, true, false)).map_err(kerr)?;
        let h = uno_ring::header(RING_KIND[i], u32::from(slot), w, spec.vm_id, spec.incarnation);
        k::page_map(kern.cptr(copies + 2), MK_VSPACE, SCRATCH, true).map_err(kerr)?;
        // SAFETY: SCRATCH..SCRATCH + 2 MiB is mapped writable to the new frame, which nobody else has
        // mapped yet into a running program (the cell is not started, the service VM gets it below).
        unsafe { core::ptr::copy_nonoverlapping(h.as_ptr(), SCRATCH as *mut u8, h.len()) };
        k::page_unmap(kern.cptr(copies + 2)).map_err(kerr)?;
        // the cell rings the service VM: libmicrokit's output notification of the ring's channel
        let group = 1u64 << (CELL_CH_RING_GROUP + w % UCTL_RING_GROUPS);
        kern.mint_into(c.cnode, CELL_CNODE_BITS, MK_BASE_NTFN as u32 + ch, svm_ntfn, rights(false, true, false), group)
            .map_err(kerr)?;
        // from here on `ring_detach` undoes what the service VM got, whatever fails below
        c.rings[i] = RingMap { window: w, svm_frames: copies };
        let gpa = UCTL_RING_GPA + u64::from(w) * UCTL_RING_WINDOW;
        for j in 0..2u32 {
            // the sink goes, the VM's frame comes (in between the service VM's VMM retries)
            let _ = k::page_unmap(kern.cptr(sink[j as usize]));
            k::ept_page_map(kern.cptr(copies + j), kern.cptr(svm_ept), gpa + u64::from(j) * LARGE, true).map_err(kerr)?;
        }
        kern.mint_into(rings, CELL_RING_CAP_BITS, w, c.ntfn, rights(false, true, false), 1 << ch).map_err(kerr)?;
        // F-SINK: the window is the VM's now, with a generation no earlier attach had (the board says
        // 0 until here: nothing failed in between, the frames with the header are in place)
        let gen = uno_ring::ring_gen_next(self.ring_gen);
        self.ring_gen = gen;
        self.ring_board_set(w, gen);
        Ok(())
    }

    /// The service VM loses VM `slot`'s windows: for each, its word on the ring board (F-SINK), its
    /// VMM's doorbell to the cell, then its guest's mapping. Idempotent (DESTROY, and the forgetting of a cell whose build failed).
    pub(super) fn ring_detach(&mut self, slot: Slot) {
        let kern = self.kern;
        let rings = self.svm_rings;
        let Some(svm_ept) = self.cells.get(usize::from(SVM_SLOT)).map(|s| s.ept) else { return };
        let Some(c) = self.cells.get_mut(usize::from(slot)) else { return };
        let all = core::mem::replace(&mut c.rings, [RingMap::NONE; CELL_RINGS]);
        for r in all {
            if r.window == RingMap::NONE.window {
                continue;
            }
            // F-SINK: the board first: no backend trusts the window from here on, whatever lands in
            // the sink after the unmapping below
            self.ring_board_set(r.window, 0);
            let _ = kern.delete_in(rings, CELL_RING_CAP_BITS, r.window);
            let gpa = UCTL_RING_GPA + u64::from(r.window) * UCTL_RING_WINDOW;
            for j in 0..2 {
                let _ = k::page_unmap(kern.cptr(r.svm_frames + j));
                // the sink is back (a failure leaves the half unmapped: the VMM reads it as 0 there)
                let _ = k::ept_page_map(kern.cptr(self.sink_cap(r.window, j)), kern.cptr(svm_ept), gpa + u64::from(j) * LARGE, true);
            }
        }
    }
}
