// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The Storage PD on seL4 Microkit (x86_64), the system of `foundation/nvme` (`make FND_STORAGE=1`).
//!
//! Linked as a static library with `libmicrokit.a` (`_start`, the event loop, calling `init` /
//! `notified`) and `foundation/nvme/fnd_storage_shim.c` (the two inline Microkit calls we need).
//! What the system description gives this PD (`foundation/nvme/meta.py --storage`, GLUE.md):
//!
//! - `.blk_client_config`: sdfgen's `blk_client_config_t` — the request/response queues, the data
//!   region and the storage info of our connection to `blk_virt`, and the channel to notify it;
//! - `.fnd_storage_config` (48 bytes, `meta.py --storage` writes it; layout [`StorageConfig`]): the
//!   journal's geometry on a blank partition (segment and mirror-slot sizes), the checkpoint policy
//!   (bytes / batches since the last checkpoint before `Durable.want_checkpoint`), the largest
//!   `SnapData` frame, and whether a blank partition may be formatted at all — the system's
//!   parameters, not the code's (M1_SPEC §13; a production image says `format_blank = 0`);
//! - `heap_base` / `heap_size` (`setvar`): the heap of the allocator;
//! - `fnd_down_base` / `fnd_up_base` / `fnd_ring_size` (`setvar`): the two fnd-log ring regions shared
//!   with the Guardian (`fnd_ring_size` is the region's size; the ring is 4 KiB less: the 64-byte header
//!   takes the first page's worth); this PD formats them (it runs first: higher priority), the Guardian attaches;
//! - channel `FND_GUARDIAN_CH` to the Guardian (the same number at both ends, meta.py).
//!
//! Console: `microkit_dbg_puts` (the debug kernel); silent on the release kernel.
#![no_std]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;

use uno_storage_pd::blk::{BlkQueue, StorageInfo};
use uno_storage_pd::client::{BlkClient, BlkPlatform, DataRegion};
use uno_storage_pd::pd::{Config, GuardianPlatform, State, StoragePd};
use uno_storage_pd::proto::Ring;
use uno_store_log::{BLOCK, FormatOptions};

// ---------------------------------------------------------------- the shim (fnd_storage_shim.c)
unsafe extern "C" {
    fn fnd_notify(ch: u32);
    fn fnd_dbg_puts(s: *const u8);
}

/// The channel to the Guardian PD; `foundation/nvme/meta.py` gives both ends this id.
pub const FND_GUARDIAN_CH: u32 = 7;

// ---------------------------------------------------------------- symbols the Microkit tool patches (setvar)
// Non-zero initialisers keep them in .data so there are bytes to patch.
#[unsafe(no_mangle)]
pub static mut heap_base: usize = 1;
#[unsafe(no_mangle)]
pub static mut heap_size: usize = 1;
#[unsafe(no_mangle)]
pub static mut fnd_down_base: usize = 1;
#[unsafe(no_mangle)]
pub static mut fnd_up_base: usize = 1;
#[unsafe(no_mangle)]
pub static mut fnd_ring_size: usize = 1;

fn sym(p: *const usize) -> usize {
    unsafe { ptr::read_volatile(p) }
}

// ---------------------------------------------------------------- sdfgen's blk client config (sddf/blk/config.h)
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RegionResource {
    pub vaddr: usize,
    pub size: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BlkConnectionResource {
    pub storage_info: RegionResource,
    pub req_queue: RegionResource,
    pub resp_queue: RegionResource,
    pub num_buffers: u16,
    pub id: u8,
    _pad: [u8; 5],
}

/// `blk_client_config_t`: 80 bytes, `.blk_client_config`, written by the build (objcopy) from sdfgen's data file.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BlkClientConfig {
    pub magic: [u8; 5],
    _pad: [u8; 3],
    pub virt: BlkConnectionResource,
    pub data: RegionResource,
}
const _: () = assert!(core::mem::size_of::<BlkClientConfig>() == 80);
const _: () = assert!(core::mem::offset_of!(BlkClientConfig, virt) == 8);
const _: () = assert!(core::mem::offset_of!(BlkClientConfig, data) == 64);

const SDDF_BLK_MAGIC: [u8; 5] = [b's', b'D', b'D', b'F', 0x2];

// A non-zero initialiser: the section must have bytes (PROGBITS) for objcopy --update-section to replace.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".blk_client_config")]
pub static mut blk_client_config: BlkClientConfig = BlkClientConfig {
    magic: [1; 5],
    _pad: [0; 3],
    virt: BlkConnectionResource {
        storage_info: RegionResource { vaddr: 1, size: 1 },
        req_queue: RegionResource { vaddr: 1, size: 1 },
        resp_queue: RegionResource { vaddr: 1, size: 1 },
        num_buffers: 1,
        id: 1,
        _pad: [0; 5],
    },
    data: RegionResource { vaddr: 1, size: 1 },
};

/// `.fnd_storage_config`: what `foundation/nvme/meta.py write_storage_config()` packs (`<12sIIIQQB7x`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct StorageConfig {
    pub magic: [u8; 12],
    /// Segment size in blocks on a blank partition (M1_SPEC: 16384 = 64 MiB on real disks).
    pub seg_blocks: u32,
    /// Tail-mirror slot in blocks: caps one write batch.
    pub mirror_blocks: u32,
    /// Largest `SnapData` frame in bytes.
    pub snap_chunk: u32,
    /// Ask the Guardian for a checkpoint after this many bytes / batches since the last one.
    pub ckpt_bytes: u64,
    pub ckpt_batches: u64,
    /// 1: a blank partition (both superblock blocks zero) is formatted on first boot; 0: never —
    /// an unformatted or damaged partition is a failed journal (`Error` on `Hello`).
    pub format_blank: u8,
    pub _pad: [u8; 7],
}
const _: () = assert!(core::mem::size_of::<StorageConfig>() == 48);
const FND_STORAGE_MAGIC: [u8; 12] = *b"FNDSTORCFG01";

#[unsafe(no_mangle)]
#[unsafe(link_section = ".fnd_storage_config")]
pub static mut fnd_storage_config: StorageConfig =
    StorageConfig { magic: [1; 12], seg_blocks: 1, mirror_blocks: 1, snap_chunk: 1, ckpt_bytes: 1, ckpt_batches: 1, format_blank: 1, _pad: [1; 7] };

/// The built-in values when the section was not written (the foundation/nvme stand's defaults: 256 KiB
/// segments and 64 KiB mirror slots for a 14 MiB test partition, a checkpoint after 4 MiB or 10 000
/// batches). The cell system's image always writes the section: 16 MiB segments and the M1_SPEC mirror
/// slot of 513 blocks (`cell-system/Makefile` `SPARK_FND_*`).
const BUILTIN_STORAGE_CONFIG: StorageConfig =
    StorageConfig { magic: FND_STORAGE_MAGIC, seg_blocks: 64, mirror_blocks: 16, snap_chunk: 64 << 10, ckpt_bytes: 4 << 20, ckpt_batches: 10_000, format_blank: 1, _pad: [0; 7] };

// ---------------------------------------------------------------- console
fn puts(s: &str) {
    let mut buf = [0u8; 160];
    for chunk in s.as_bytes().chunks(buf.len() - 1) {
        buf[..chunk.len()].copy_from_slice(chunk);
        buf[chunk.len()] = 0;
        unsafe { fnd_dbg_puts(buf.as_ptr()) };
    }
}

struct Out;
impl core::fmt::Write for Out {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        puts(s);
        Ok(())
    }
}

macro_rules! log {
    ($($t:tt)*) => {{
        use core::fmt::Write;
        let _ = write!(Out, "STORAGE|FND: ");
        let _ = writeln!(Out, $($t)*);
    }};
}

// ---------------------------------------------------------------- heap (dlmalloc over the heap region)
struct Sbrk;
struct BrkState {
    next: usize,
    end: usize,
}
struct SyncCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}
static BRK: SyncCell<BrkState> = SyncCell(UnsafeCell::new(BrkState { next: 0, end: 0 }));

unsafe impl dlmalloc::Allocator for Sbrk {
    fn alloc(&self, size: usize) -> (*mut u8, usize, u32) {
        let st = unsafe { &mut *BRK.0.get() };
        if st.next == 0 {
            st.next = sym(&raw const heap_base);
            st.end = st.next + sym(&raw const heap_size);
        }
        let size = (size + 0xfff) & !0xfff;
        if st.next + size > st.end {
            return (ptr::null_mut(), 0, 0);
        }
        let p = st.next;
        st.next += size;
        (p as *mut u8, size, 0)
    }
    fn remap(&self, _: *mut u8, _: usize, _: usize, _: bool) -> *mut u8 {
        ptr::null_mut()
    }
    fn free_part(&self, _: *mut u8, _: usize, _: usize) -> bool {
        false
    }
    fn free(&self, _: *mut u8, _: usize) -> bool {
        false
    }
    fn can_release_part(&self, _: u32) -> bool {
        false
    }
    fn allocates_zeros(&self) -> bool {
        true // Microkit zero-initialises memory regions; nothing is handed back
    }
    fn page_size(&self) -> usize {
        0x1000
    }
}

struct Heap(UnsafeCell<dlmalloc::Dlmalloc<Sbrk>>);
unsafe impl Sync for Heap {}
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { (*self.0.get()).malloc(l.size(), l.align()) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        unsafe { (*self.0.get()).calloc(l.size(), l.align()) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { (*self.0.get()).free(p, l.size(), l.align()) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        unsafe { (*self.0.get()).realloc(p, l.size(), l.align(), new) }
    }
}
#[global_allocator]
static HEAP: Heap = Heap(UnsafeCell::new(dlmalloc::Dlmalloc::new_with_allocator(Sbrk)));

/// Heap pages taken so far (never handed back). Checkpoints and the replay are streamed between the
/// disk and the fnd-log rings, so the heap does not grow with the snapshot (a system parameter:
/// `meta.py --storage-heap-mib`).
fn heap_used_kib() -> usize {
    let st = unsafe { &*BRK.0.get() };
    if st.next == 0 { 0 } else { (st.next - sym(&raw const heap_base)) >> 10 }
}

// ---------------------------------------------------------------- the platforms
/// `blk_virt`'s side: notify it over its channel; a synchronous wait spins - the driver and the
/// virtualiser run at higher priority and preempt this PD as soon as their interrupt or
/// notification arrives, so the response appears in the queue while we spin.
struct Sel4Blk {
    virt_ch: u32,
}
impl BlkPlatform for Sel4Blk {
    fn notify(&mut self) {
        unsafe { fnd_notify(self.virt_ch) }
    }
    fn wait(&mut self) {
        for _ in 0..64 {
            core::hint::spin_loop();
        }
    }
}

struct Sel4Guardian;
impl GuardianPlatform for Sel4Guardian {
    fn notify_guardian(&mut self) {
        unsafe { fnd_notify(FND_GUARDIAN_CH) }
    }
}

type Pd = StoragePd<Sel4Blk, Sel4Guardian>;
static PD: SyncCell<Option<Pd>> = SyncCell(UnsafeCell::new(None));

/// The journal's geometry on a blank partition, from the system's `.fnd_storage_config` (M1_SPEC
/// §13: 64 MiB segments on real disks; the stand's 14 MiB test partition gets 256 KiB ones).
///
/// The disk uuid seeds every record's CRC and FORMAT.md counts on it being unguessable to a client
/// (a record planted inside a payload must not verify): 16 bytes of RDRAND (review 11.11, LOW-9;
/// it was 8 bytes of the TSC). A word RDRAND keeps refusing falls back to the TSC mixed in, and so
/// does a CPU without RDRAND at all: the instruction is #UD there (a QEMU TCG model without
/// `+rdrand` — the foundation/nvme stand faulted this PD with UserException on it, runs 112/113,
/// 11.11), so CPUID is asked first.
fn format_options(sc: &StorageConfig) -> FormatOptions {
    let rdrand = has_rdrand();
    if !rdrand {
        log!("no RDRAND on this CPU (CPUID.1:ECX.30): the disk uuid comes from the TSC — guessable, not for production");
    }
    let mut disk_uuid = [0u8; 16];
    for (i, w) in disk_uuid.chunks_mut(8).enumerate() {
        let mut v: u64 = 0;
        // SAFETY: RDRAND only when CPUID says the CPU has it (else #UD); a 0 return means "retry", never a fault.
        let ok = rdrand && (0..1000).any(|_| unsafe { core::arch::x86_64::_rdrand64_step(&mut v) } == 1);
        if !ok {
            v = unsafe { core::arch::x86_64::_rdtsc() }.rotate_left(17 * i as u32 + 7) ^ 0x9e37_79b9_7f4a_7c15;
        }
        w.copy_from_slice(&v.to_le_bytes());
    }
    FormatOptions { disk_uuid, node_uuid: *b"FNDSTORE-NODE---", seg_blocks: sc.seg_blocks, mirror_blocks: sc.mirror_blocks }
}

/// CPUID leaf 1, ECX bit 30: the CPU executes RDRAND (without it the instruction is #UD).
fn has_rdrand() -> bool {
    #[allow(unused_unsafe)]
    // SAFETY: CPUID leaf 1 exists on every x86_64.
    let l1 = unsafe { core::arch::x86_64::__cpuid(1) };
    l1.ecx & (1 << 30) != 0
}

/// The section if it was written, else the built-ins (logged either way).
fn storage_config() -> StorageConfig {
    let sc = unsafe { ptr::read_volatile(&raw const fnd_storage_config) };
    let (sc, from) = if sc.magic == FND_STORAGE_MAGIC { (sc, "system") } else { (BUILTIN_STORAGE_CONFIG, "built-in: no .fnd_storage_config") };
    log!("config ({}): segments {} KiB, mirror slots {} KiB, checkpoint after {} KiB or {} batches, snapshot frames {} KiB, blank partition: {}",
         from, (sc.seg_blocks as u64 * BLOCK as u64) >> 10, (sc.mirror_blocks as u64 * BLOCK as u64) >> 10, sc.ckpt_bytes >> 10,
         sc.ckpt_batches, sc.snap_chunk >> 10, if sc.format_blank != 0 { "format" } else { "never format" });
    sc
}

// ---------------------------------------------------------------- entry points
#[unsafe(no_mangle)]
pub extern "C" fn init() {
    let cfg = unsafe { ptr::read_volatile(&raw const blk_client_config) };
    if cfg.magic != SDDF_BLK_MAGIC {
        log!("no sDDF blk client config in .blk_client_config (meta.py/nvme.mk write it): not starting");
        return;
    }
    let (down_base, up_base, region) = (sym(&raw const fnd_down_base), sym(&raw const fnd_up_base), sym(&raw const fnd_ring_size));
    if down_base <= 1 || up_base <= 1 || region <= 0x1000 {
        log!("fnd-log rings not mapped (fnd_down_base/fnd_up_base/fnd_ring_size): not starting");
        return;
    }
    let ring = region - 0x1000; // the header lives in the first page; Ring::init wants a power of two
    if !ring.is_power_of_two() || ring < 4096 {
        log!("fnd-log ring region of {} bytes: the ring ({}) must be a power of two >= 4 KiB plus one page", region, ring);
        return;
    }
    log!("blk client: virt channel {}, {} buffers, data region {} KiB, heap {} MiB, fnd-log rings {} KiB each",
         cfg.virt.id, cfg.virt.num_buffers, cfg.data.size >> 10, sym(&raw const heap_size) >> 20, ring >> 10);
    // The disk: wait for blk_virt to publish it (it does so once the driver's Identify is done).
    let info = loop {
        if let Some(i) = unsafe { StorageInfo::load(cfg.virt.storage_info.vaddr as *const StorageInfo) } {
            break i;
        }
        core::hint::spin_loop();
    };
    log!("partition ready: {} blocks of {} ({} MiB), sector {}", info.capacity, BLOCK, (info.capacity * BLOCK as u64) >> 20, info.sector_size);
    // SAFETY: the regions come from the system description (sdfgen), mapped for the PD's lifetime.
    let (queue, region, down, up) = unsafe {
        let q = BlkQueue::new(cfg.virt.req_queue.vaddr as *mut u8, cfg.virt.resp_queue.vaddr as *mut u8, cfg.virt.num_buffers as u32);
        let r = DataRegion::new(cfg.data.vaddr as *mut u8, cfg.data.size as usize);
        let down = Ring::init(down_base as *mut u8, ring as u32);
        let up = Ring::init(up_base as *mut u8, ring as u32);
        (q, r, down, up)
    };
    let client = BlkClient::new(queue, region, info.capacity, Sel4Blk { virt_ch: cfg.virt.id as u32 });
    let sc = storage_config();
    let pd_cfg = Config {
        format_blank: if sc.format_blank != 0 { Some(format_options(&sc)) } else { None },
        ckpt_bytes: sc.ckpt_bytes,
        ckpt_batches: sc.ckpt_batches,
        snap_chunk: sc.snap_chunk as usize,
    };
    let pd = StoragePd::init(client, down, up, Sel4Guardian, pd_cfg);
    match pd.state() {
        State::Failed => log!("journal did not open (recovery failed): the Guardian gets an Error frame on Hello"),
        // The batches are counted by the replay after Hello; the disk's own record LSNs are known now.
        // The geometry the journal has (the superblock's: a formatted partition keeps the one it was made
        // with, whatever the config says now) and so the largest batch (a 1 MiB KV value needs
        // the M1_SPEC mirror slot, 2 MiB).
        _ => {
            let (g, max_batch) = pd.log().map(|l| (Some(l.log().geometry()), l.max_batch())).unwrap_or((None, 0));
            let (segs, seg_kib, mir_kib) = g.map(|g| (g.seg_count, g.seg_bytes() >> 10, (g.mirror_blocks as u64 * BLOCK as u64) >> 10)).unwrap_or((0, 0, 0));
            // What open read: the walk by record headers, the chosen snapshot read once to check it.
            if let Some(r) = pd.log().map(|l| *l.log().recovery()) {
                log!("journal recovery: {} records, {} MiB walked, snapshot checked {} MiB, checkpoint {:?}, fell back {}, mirror repaired {}, headers repaired {}",
                     r.records, r.bytes >> 20, r.snapshot_checked >> 20, r.checkpoint, r.fell_back, r.mirror_repaired, r.headers_repaired);
            }
            log!("journal open: {} segments of {} KiB, mirror slots {} KiB, largest batch {} bytes (the rings' frame: {}); last record {}, durable {}; waiting for the Guardian's Hello (replay is read then)",
                 segs, seg_kib, mir_kib, max_batch, (ring / 2).saturating_sub(uno_storage_pd::proto::READ_BATCH_FRAME),
                 pd.log().map(|l| l.log().last_lsn()).unwrap_or(0), pd.log().map(|l| l.log().durable_lsn()).unwrap_or(0))
        }
    }
    unsafe { *PD.0.get() = Some(pd) };
    notified(FND_GUARDIAN_CH);
}

#[unsafe(no_mangle)]
pub extern "C" fn notified(ch: u32) {
    if let Some(pd) = unsafe { &mut *PD.0.get() } {
        pd.notified(ch);
        if let Some(b) = pd.take_replay_report() {
            log!("replay sent: {} MiB of it read ahead while the Guardian worked", (b * BLOCK as u64) >> 20);
        }
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    use core::fmt::Write;
    let _ = writeln!(Out, "STORAGE|FND: PANIC (heap used {} KiB of {} KiB) {info}", heap_used_kib(), sym(&raw const heap_size) >> 10);
    loop {
        core::hint::spin_loop();
    }
}
