// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Data mode (docs/DATA_LINK.md §5): in a cell-system image (`gen_system.py guardian=1`, built with
//! `SPARK_GUARDIAN=1`) the broker PD maps a ring pair into this PD, and this PD is the guardian of
//! the node's spaces on the Spark data link instead of the stand's workload: `uno-guardian-link`'s
//! [`DataLoop`] over the rings, the guardian with its store in memory, journaled to the Storage PD
//! when its fnd-log rings are mapped too — which the cell-system image does not do yet (stage 2 of
//! §5: the sDDF blk blocks of `foundation/nvme/meta.py`); until then every write is lost when the
//! PD restarts, and the console says so at start.
//!
//! Symbols the system description sets: `bk_from_broker_base` / `bk_to_broker_base` (the two ring
//! regions, `RING_HDR` + [`RING_CAP`] each — the broker's `BK_RING_CAP`), `tsc_info_base` (x86: the
//! bootinfo TSC frequency, for the guardian's clock). Channel [`BROKER_CH`] to the broker.
//!
//! The clock (§5.2 (4)): the TSC is the monotonic clock (timers); wall time is TSC + an offset
//! learned from the gateway's `x-uno-now` header on every request — until the first one the
//! guardian answers `503 no_clock` (no boot-relative `at` in the journal, no expiry judged against
//! nothing). An RTC would need an IO-port capability from the engine; the gateway's clock is the
//! same trust as its vouching.
//!
//! The copy (§5.2 (2)): `.fnd_repl_config` ([`ReplConfig`], written into guardian.elf by
//! `cell-system/scripts/replcfg.py` from a key file that is never in git) turns on
//! `uno-guardian-link`'s copy — every journal batch also goes to the copy keeper through the
//! gateway (`K_REPL` tunnel), the `Hello` claims `caps=repl`, and under `strict` an answer waits
//! for the keeper's ACK. It needs the Storage PD (a copy of a store that is lost at every restart
//! would be a copy of nothing): without fnd-log rings the section is ignored and the console says
//! so. Handshake randomness is RDRAND. Time-driven steps of the copy (pings, the retry after a
//! break, the deadline of a held answer) run on the next notification from the broker (the
//! broker's data line wakes this PD every 500 ms while a session is up).
//!
//! The policy module (§5.2 (3), feature `policy`): `uno-policy` compiled ahead of time for this
//! target (`uno-policy-aot`) is embedded page-aligned in `.rodata` (`FND_POLICY_CWASM` at build)
//! and run in place by Wasmtime's no_std runtime (`uno_guardian_link::wasm`); `.fnd_policy_config`
//! ([`PolicyConfig`], `cell-system/scripts/policycfg.py`) carries the tickets' root public key and
//! the limits. With it, Biscuit tickets are verified on the node and Cedar decides (`NodePolicy`;
//! the `Hello` claims `caps=tickets`); without it, or when it does not start and the image allows
//! that, vouch tickets only — fail closed. Randomness is RDRAND; the module's clock is the TSC
//! (no wall clock yet: the expiry of a ticket is judged by the guardian's `now_s` — §5.2 (4)).

use core::ptr;

use alloc::sync::Arc;

use uno_guardian_core::store::MemStore;
use uno_guardian_core::engine::HistoryBudget;
use uno_guardian_core::{Clock, Config, Guardian, JournalSink, Limits, NoSink, Store};
#[cfg(feature = "policy")]
use uno_guardian_core::{RowRules, TicketCache};
use uno_guardian_link::clock::{Learned, WallFollow};
use uno_guardian_link::repl::{Copy, CopyConfig, EngineConfig, NodeKey, Overflow, ReplSink, Status, Unheaded};
#[cfg(feature = "policy")]
use uno_guardian_link::NodePolicy;
#[cfg(feature = "policy")]
use uno_guardian_link::wasm::{Host, Options as WasmOptions, Platform, WasmPolicy, check_artifact};
use uno_guardian_link::{DataLoop, DeferredOps, NoRunner, OpPort, Service, Stats, VouchPolicy};
use uno_storage_pd::link::{GuardianLink, LinkSink};
use uno_storage_pd::proto::Ring;

use crate::{Sel4Pump, Sink, SyncCell, fnd_down_base, fnd_notify, fnd_ring_size, fnd_up_base, sym};

// ---------------------------------------------------------------- setvar symbols (non-zero: bytes to patch)
#[unsafe(no_mangle)]
pub static mut bk_from_broker_base: usize = 1;
#[unsafe(no_mangle)]
pub static mut bk_to_broker_base: usize = 1;
#[unsafe(no_mangle)]
pub static mut tsc_info_base: usize = 1;
/// The node's time page: the manager's clock — the RTC at boot — read-only here.
#[unsafe(no_mangle)]
pub static mut clock_page_base: usize = 1;
#[unsafe(no_mangle)]
pub static mut bk_from_manager_base: usize = 1;
#[unsafe(no_mangle)]
pub static mut bk_to_manager_base: usize = 1;

/// The channel to the broker PD (`GD_CH` 3 on its side; gen_system.py gives us 1).
pub const BROKER_CH: u32 = 1;
/// The channel to the manager PD (59 on its side; gen_system.py gives us 2): the rings the ops'
/// jobs go out on and the cells' answers come back (DATA_LINK.md §5.2 (6), `uno_guardian_link::port`).
pub const MANAGER_CH: u32 = 2;
/// Ring capacity: `BK_RING_CAP` in `cell-system/broker/broker.c`, `BK_RING - RING_HDR` in gen_system.py.
pub const RING_CAP: usize = 2 << 20;

/// x86_64: the TSC, scaled by the frequency Microkit prefills (header {id, len} + u32 MHz), as the
/// monotonic clock; wall time = TSC + an offset learned from the gateway's `x-uno-now` on every
/// request (§5.2 (4)). Until it is learned, `wall_known` is false and the guardian answers `503
/// no_clock` — a node must not write a boot-relative `at` into the journal or judge a ticket's
/// expiry against nothing. Drift (≤ 5 s) is followed; a larger step either way is taken only
/// after 10 agreeing readings in a row (`uno_guardian_link::clock`), said on the console.
pub struct TscClock {
    hz: u64,
}

/// The offset from the gateway's time, shared by every TscClock (one PD, one time); the rule is
/// `uno_guardian_link::clock` (tested on the host).
static WALL: WallFollow = WallFollow::new();

impl TscClock {
    fn new() -> TscClock {
        let b = sym(&raw const tsc_info_base);
        let mhz = if b > 1 { (unsafe { ptr::read_volatile((b + 16) as *const u32) }) as u64 } else { 0 };
        // no bootinfo: a clock that still moves (1 GHz assumed) beats one stuck at zero
        TscClock { hz: if mhz == 0 { 1_000 } else { mhz } * 1_000_000 }
    }

    /// Nanoseconds since boot.
    #[cfg(feature = "policy")]
    fn now_ns(&self) -> u64 {
        let t = unsafe { core::arch::x86_64::_rdtsc() };
        (t / self.hz) * 1_000_000_000 + (t % self.hz) * 1_000_000_000 / self.hz
    }
}

/// Milliseconds since boot (the TSC), for the guardian's own console lines.
pub(crate) fn mono_ms() -> u64 {
    TscClock::new().tsc_ms()
}

/// When the last heartbeat line went out (`notified`), ms since boot.
static BEAT_MS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
const BEAT_EVERY_MS: u64 = 60_000;

impl TscClock {
    fn tsc_ms(&self) -> u64 {
        let t = unsafe { core::arch::x86_64::_rdtsc() };
        t / (self.hz / 1000)
    }

    /// `ticks` of the TSC in milliseconds.
    fn ticks_ms(&self, ticks: u64) -> u64 {
        ticks / (self.hz / 1000).max(1)
    }

    /// Until the first reading: the node's time page (the manager's clock, the RTC at boot), so
    /// the guardian knows the time before the gateway sends any.
    fn from_page(&self) {
        if WALL.known() {
            return;
        }
        let b = sym(&raw const clock_page_base);
        if b <= 1 {
            return;
        }
        if let Some((off, src)) = unsafe { uno_clock::page::Page::at(b) }.read() {
            let t = self.tsc_ms();
            if WALL.learn(t, t + off) == Learned::First {
                log!("clock: wall time from the node's clock ({}): unix {} ms", if src == uno_clock::page::SRC_RTC { "the RTC" } else { "the gateway's, via the manager" }, t + off);
            }
        }
    }
}

/// Said once: the guardian follows the node's clock now that the time servers set it.
static ON_ROUGHTIME: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

impl TscClock {
    /// Roughtime clock: when the manager's clock is the time servers'
    /// (signed, agreed, never back more than half a second), the page's offset is the guardian's
    /// time too — the gateway's readings, which the manager checks against the servers, do not
    /// move it here on their own (they still keep the old rule's clock current, the fallback).
    fn page_roughtime(&self) -> Option<u64> {
        let b = sym(&raw const clock_page_base);
        if b <= 1 {
            return None;
        }
        let (off, src) = unsafe { uno_clock::page::Page::at(b) }.read()?;
        if src != uno_clock::page::SRC_ROUGHTIME {
            return None;
        }
        if !ON_ROUGHTIME.swap(true, core::sync::atomic::Ordering::Relaxed) {
            log!("clock: following the node's clock, set by the time servers (Roughtime): unix {} ms", self.tsc_ms() + off);
        }
        Some(off)
    }
}

impl Clock for TscClock {
    fn now_ms(&self) -> u64 {
        if let Some(off) = self.page_roughtime() {
            return self.tsc_ms() + off;
        }
        self.from_page();
        WALL.now(self.tsc_ms())
    }
    fn mono_ms(&self) -> u64 {
        self.tsc_ms()
    }
    fn wall_known(&self) -> bool {
        if self.page_roughtime().is_some() {
            return true;
        }
        self.from_page();
        WALL.known()
    }
    fn learn_unix_ms(&self, unix_ms: u64) {
        // followed by the old rule even while the page is the servers' (then not what `now_ms`
        // says): should the manager fall back to the gateway's rule, this clock is current
        let t = self.tsc_ms();
        match WALL.learn(t, unix_ms) {
            Learned::First => log!("clock: wall time learned from the gateway: unix {unix_ms} ms ({} s after boot)", t / 1000),
            Learned::Drift => {}
            Learned::Refused { step_ms, first: true } => {
                log!("clock: the gateway's time is {} s {} ours; not taken alone ({} agreeing readings in a row would be; said once)", step_ms.unsigned_abs() / 1000, if step_ms < 0 { "behind" } else { "ahead of" }, uno_guardian_link::clock::AGREE_N)
            }
            Learned::Refused { .. } => {}
            Learned::Followed { step_ms } => log!("clock: following the gateway, step {}{} s", if step_ms < 0 { "-" } else { "+" }, step_ms.unsigned_abs() / 1000),
        }
    }
}

/// The node's policy: with the module, Biscuit + Cedar behind the core's caches; without, vouch only.
#[cfg(feature = "policy")]
type NodePol = TicketCache<RowRules<NodePolicy<WasmPolicy>>>;
#[cfg(not(feature = "policy"))]
type NodePol = VouchPolicy;

type Loop<S> = DataLoop<MemStore<S>, Arc<DeferredOps>, NoRunner, TscClock, NodePol>;

enum Running {
    /// No Storage PD in the image: the store lives in this PD's heap only.
    InMemory(Loop<NoSink>),
    /// Journaled to the Storage PD over fnd-log (replayed at start). A checkpoint written while a
    /// copy was configured is read without its chain head (review 11.11, MEDIUM-2).
    Journaled(Loop<Unheaded<Sink>>),
    /// Journaled, and copied to the keeper through the gateway.
    Copied(Loop<ReplSink<Sink>>, Arc<Copy>),
}

struct State {
    run: Running,
    /// The rings to the manager, if the image has them.
    port: Option<OpPort>,
    /// What the console was last told, so that it hears of a change only.
    said: (Option<u64>, Stats),
    said_copy: Option<Status>,
    said_port: bool,
    /// Stored records refused as over the read bounds (`Guardian::unreadable`) the console heard of.
    said_unreadable: u64,
}

/// The loop, whichever store it runs over.
macro_rules! with_loop {
    ($run:expr, |$l:ident| $body:expr) => {
        match $run {
            Running::InMemory($l) => $body,
            Running::Journaled($l) => $body,
            Running::Copied($l, _) => $body,
        }
    };
}

// ---------------------------------------------------------------- .fnd_repl_config

/// `.fnd_repl_config`: what `cell-system/scripts/replcfg.py` packs (`<12sIIII32s32s32s64sIII56x`,
/// 256 bytes). Secrets (the link key, the node's signing seed) live only here and in the key file.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ReplConfig {
    pub magic: [u8; 12],
    /// bit 0: strict (an answer waits for the keeper's ACK; `503 copy_unavailable` otherwise).
    pub flags: u32,
    /// How long an answer may wait for the copy.
    pub timeout_ms: u32,
    /// The window: entries and MiB not yet acknowledged that the node holds (then: strict refuses,
    /// degrade drops the oldest for a re-seed later).
    pub window_entries: u32,
    pub window_mib: u32,
    pub psk: [u8; 32],
    pub node_seed: [u8; 32],
    pub keeper_pub: [u8; 32],
    /// NUL-padded.
    pub stream: [u8; 64],
    pub read_timeout_ms: u32,
    pub backoff_max_ms: u32,
    pub seed_timeout_ms: u32,
    pub _pad: [u8; 56],
}
const _: () = assert!(core::mem::size_of::<ReplConfig>() == 256);
const FND_REPL_MAGIC: [u8; 12] = *b"FNDREPLCFG01";
pub const REPL_STRICT: u32 = 1;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".fnd_repl_config")]
pub static mut fnd_repl_config: ReplConfig = ReplConfig {
    magic: [1; 12], flags: 1, timeout_ms: 1, window_entries: 1, window_mib: 1, psk: [1; 32], node_seed: [1; 32], keeper_pub: [1; 32], stream: [1; 64], read_timeout_ms: 1, backoff_max_ms: 1, seed_timeout_ms: 1, _pad: [1; 56],
};

/// The copy's configuration, if the section was written. `Err`: written, but unusable.
fn repl_config() -> Result<Option<(CopyConfig, alloc::string::String)>, alloc::string::String> {
    // SAFETY: a static the loader filled; read once at start.
    let c = unsafe { ptr::read_volatile(&raw const fnd_repl_config) };
    if c.magic != FND_REPL_MAGIC {
        return Ok(None);
    }
    let n = c.stream.iter().position(|&b| b == 0).unwrap_or(c.stream.len());
    let stream = core::str::from_utf8(&c.stream[..n]).map_err(|_| "stream: not UTF-8")?;
    if !uno_guardian_link::repl::valid_stream(stream) {
        return Err(alloc::format!("stream {stream:?}: lower-case letters, digits, '-', '_', '.'; up to 64"));
    }
    if c.psk == [0; 32] || c.node_seed == [0; 32] || c.keeper_pub == [0; 32] {
        return Err("a zero key".into());
    }
    let strict = c.flags & REPL_STRICT != 0;
    let mut engine = EngineConfig::new(c.psk, NodeKey::from_seed(&c.node_seed), c.keeper_pub, stream);
    if c.window_entries > 0 {
        engine.window.max_entries = c.window_entries as usize;
    }
    if c.window_mib > 0 {
        engine.window.max_bytes = (c.window_mib as usize) << 20;
    }
    if !strict {
        engine.window.overflow = Overflow::Detach;
    }
    if c.read_timeout_ms > 0 {
        engine.read_timeout_ms = c.read_timeout_ms as u64;
    }
    if c.backoff_max_ms > 0 {
        engine.backoff_max_ms = c.backoff_max_ms as u64;
    }
    if c.seed_timeout_ms > 0 {
        engine.seed_timeout_ms = c.seed_timeout_ms as u64;
    }
    let what = alloc::format!("stream {stream}, {}, window {} entries / {} MiB, answers wait {} ms", if strict { "strict" } else { "degrade" }, engine.window.max_entries, engine.window.max_bytes >> 20, c.timeout_ms);
    Ok(Some((CopyConfig { engine, strict, timeout_ms: c.timeout_ms.max(1) as u64, random: rdrand32 }, what)))
}

/// Fills `out` from RDRAND (every x86_64 the node runs on has it; netcheck.py's QEMU CPU too).
/// `false`: the CPU has no RDRAND (CPUID.1:ECX.30 clear: the instruction would be #UD, e.g. a QEMU
/// TCG model without `+rdrand`), or the instruction kept saying "retry" (never on working silicon)
/// — nothing was written.
fn rdrand_fill(out: &mut [u8]) -> bool {
    #[allow(unused_unsafe)]
    // SAFETY: CPUID leaf 1 exists on every x86_64.
    if unsafe { core::arch::x86_64::__cpuid(1) }.ecx & (1 << 30) == 0 {
        return false;
    }
    for chunk in out.chunks_mut(8) {
        let mut v: u64 = 0;
        let mut tries = 0u32;
        // SAFETY: RDRAND; a 0 return means "retry" (the instruction's own underflow), never a fault.
        while unsafe { core::arch::x86_64::_rdrand64_step(&mut v) } == 0 {
            tries += 1;
            if tries > 1000 {
                return false;
            }
        }
        let n = chunk.len();
        chunk.copy_from_slice(&v.to_le_bytes()[..n]);
    }
    true
}

/// 32 bytes for the copy's handshake.
fn rdrand32() -> [u8; 32] {
    let mut out = [0u8; 32];
    if !rdrand_fill(&mut out) {
        // Not random; the handshake rejects only all-zero bytes, and this never happens on
        // working silicon — said on the console so that it is not silent.
        puts("GUARDIAN|FND: RDRAND failed 1000 times: mixing the TSC into the handshake's ephemeral key\n");
        let v = unsafe { core::arch::x86_64::_rdtsc() }.rotate_left(17) | 1;
        out[..8].copy_from_slice(&v.to_le_bytes());
    }
    out
}

// ---------------------------------------------------------------- .fnd_policy_config and the module

/// `.fnd_policy_config`: what `cell-system/scripts/policycfg.py` packs (`<12sIII64s40x`, 128 bytes).
/// The root key is public; nothing here is secret.
#[cfg(feature = "policy")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PolicyConfig {
    pub magic: [u8; 12],
    /// bit 0: required — the PD does not start if the module does not (else: vouch only, said).
    pub flags: u32,
    /// Instances kept for spaces (0: the host's default).
    pub max_spaces: u32,
    /// Linear memory one instance may grow to, MiB (0: the host's default).
    pub max_memory_mib: u32,
    /// The tickets' root public key, hex, NUL-padded (`FND_ROOT_PUBKEY`).
    pub root_hex: [u8; 64],
    pub _pad: [u8; 40],
}
#[cfg(feature = "policy")]
const _: () = assert!(core::mem::size_of::<PolicyConfig>() == 128);
#[cfg(feature = "policy")]
const FND_POLICY_MAGIC: [u8; 12] = *b"FNDPOLICYCF1";
#[cfg(feature = "policy")]
pub const POLICY_REQUIRED: u32 = 1;

#[cfg(feature = "policy")]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".fnd_policy_config")]
pub static mut fnd_policy_config: PolicyConfig = PolicyConfig { magic: [1; 12], flags: 1, max_spaces: 1, max_memory_mib: 1, root_hex: [1; 64], _pad: [1; 40] };

#[cfg(feature = "policy")]
mod module {
    use super::*;
    use alloc::string::String;

    #[repr(C, align(4096))]
    struct Aligned<T: ?Sized>(T);
    /// The AOT artifact, page-aligned in .rodata — the PD's read+execute segment: run in place.
    static CWASM: &Aligned<[u8]> = &Aligned(*include_bytes!(env!("FND_POLICY_CWASM")));

    /// What the module gets from this machine: RDRAND, the TSC, the console.
    pub struct Sel4 {
        clock: TscClock,
    }

    impl Platform for Sel4 {
        fn random(&self, out: &mut [u8]) -> bool {
            rdrand_fill(out)
        }
        fn unix_ns(&self) -> u64 {
            // Wall time once the gateway has told it (§5.2 (4)); 0 before — the guardian refuses
            // requests until then, so the module is never asked about an expiry with no clock.
            if self.clock.wall_known() { self.clock.now_ms() * 1_000_000 } else { 0 }
        }
        fn mono_ns(&self) -> u64 {
            self.clock.now_ns()
        }
        fn print(&self, s: &str) {
            puts("GUARDIAN|FND: ");
            puts(s);
            if !s.ends_with('\n') {
                puts("\n");
            }
        }
    }

    /// The module started from `.fnd_policy_config`, or why not (`required`: the PD must not run
    /// without it).
    /// `.1`: what the console says; `.2`: the heap the module's instances may take at most
    /// ((spaces + 1) × the memory of one: the tickets' instance besides the spaces').
    pub fn start() -> Result<(WasmPolicy, String, u64), (String, bool)> {
        // SAFETY: a static the loader filled; read once at start.
        let c = unsafe { ptr::read_volatile(&raw const fnd_policy_config) };
        if c.magic != FND_POLICY_MAGIC {
            return Err((".fnd_policy_config is not set (no root key)".into(), false));
        }
        let required = c.flags & POLICY_REQUIRED != 0;
        let n = c.root_hex.iter().position(|&b| b == 0).unwrap_or(c.root_hex.len());
        let Ok(root) = core::str::from_utf8(&c.root_hex[..n]) else { return Err(("root key: not UTF-8".into(), required)) };
        let mut opts = WasmOptions::default();
        if c.max_spaces > 0 {
            opts.max_spaces = c.max_spaces as usize;
        }
        if c.max_memory_mib > 0 {
            opts.max_memory = (c.max_memory_mib as usize) << 20;
        }
        let art: &'static [u8] = &CWASM.0;
        check_artifact(art).map_err(|e| (alloc::format!("artifact: {e}"), required))?;
        // SAFETY: the artifact uno-policy-aot made for this target, in .rodata (rx) for the PD's life; checked just above.
        let host = unsafe { Host::from_premapped(art, root, opts.clone(), Sel4 { clock: TscClock::new() }) }.map_err(|e| (e, required))?;
        let what = alloc::format!("module {} KiB in place, root key {}…, {} spaces × {} MiB, fuel {}M a call{}", art.len() >> 10, &root[..root.len().min(8)], opts.max_spaces, opts.max_memory >> 20, opts.fuel / 1_000_000, if required { ", required" } else { "" });
        let reserve = (opts.max_spaces as u64 + 1) * opts.max_memory as u64;
        Ok((host.policy(), what, reserve))
    }
}

/// The node's policy for this run: `(policy, user tickets are verified here, what the console
/// says, the heap its module may take)`. `Err`: the image requires the module and it did not start.
#[cfg(feature = "policy")]
fn node_policy(vouch: VouchPolicy) -> Result<(NodePol, bool, alloc::string::String, u64), alloc::string::String> {
    match module::start() {
        Ok((p, what, reserve)) => Ok((TicketCache::new(RowRules::new(NodePolicy::new(p, vouch))), true, what, reserve)),
        Err((e, true)) => Err(e),
        Err((e, false)) => Ok((TicketCache::new(RowRules::new(NodePolicy::vouch_only(vouch))), false, alloc::format!("not started: {e}; vouch tickets only (fail closed)"), 0)),
    }
}

#[cfg(not(feature = "policy"))]
fn node_policy(vouch: VouchPolicy) -> Result<(NodePol, bool, alloc::string::String, u64), alloc::string::String> {
    Ok((vouch, false, "no policy module in this image: vouch tickets only (fail closed)".into(), 0))
}

/// The heap a node keeps besides its view, beyond the policy module and the copy's window: the
/// outbox to the broker ([`uno_guardian_link::OUTBOX_MAX`]) and what requests in flight build
/// (a request and its answer of up to 1 MiB each, their JSON, a scan's page, parts gathered).
/// docs/M6_LITE.md «The node's ceiling».
const TRANSIENT_RESERVE: u64 = 16 << 20;

/// What a re-seed of the keeper takes while the view goes to it from the journal (review 11.11,
/// HIGH-1 (d)): the piece read back (up to 1 MiB) and what the engine has sealed of it and the
/// tunnel has not taken yet (under two pieces, and one being sealed). docs/M6_LITE.md.
const SEED_STREAM_RESERVE: u64 = 4 << 20;

/// The node's ceiling on its data (review 11.11, HIGH-1): from the PD's heap less what is not the
/// view (`policy`: the module's instances; `window`: the copy's window, `None` without a copy)
/// and from the journal's ring. With a copy a re-seed reads the view back from the journal piece
/// by piece ([`SEED_STREAM_RESERVE`]); only over a journal that cannot (`seed_held`) is the seed a
/// second copy of the view in the heap, counted against the ceiling.
fn node_limits(policy: u64, window: Option<u64>, seed_held: bool, journal: u64) -> Limits {
    let heap = sym(&raw const crate::heap_size) as u64;
    let seed = if window.is_some() && !seed_held { SEED_STREAM_RESERVE } else { 0 };
    let reserve = policy + window.unwrap_or(0) + seed + uno_guardian_link::OUTBOX_MAX as u64 + TRANSIENT_RESERVE;
    Limits::for_node(heap, reserve, window.is_some() && seed_held, journal)
}

/// The key of this run's vouch tickets: RDRAND, never written anywhere. `None`: RDRAND
/// kept failing — the TSC fallback of [`rdrand32`] is no secret, and a guessable key would let
/// anyone on the data link mint a vouch, so the PD does not start. A draw that looks like a
/// broken RDRAND is not taken either: some AMD parts answer all ones with success, so a key with
/// an 8-byte word of all zeros or all ones, or a word repeated, is drawn again, a few times.
fn vouch_key() -> Option<VouchPolicy> {
    (0..VOUCH_KEY_TRIES).find_map(|_| {
        let mut key = [0u8; 32];
        (rdrand_fill(&mut key) && plausible_key(&key)).then(|| VouchPolicy::new(key))
    })
}

const VOUCH_KEY_TRIES: usize = 4;

/// No word 0 or `u64::MAX`, no word twice: what a working RDRAND never gives in practice.
fn plausible_key(key: &[u8; 32]) -> bool {
    let w: [u64; 4] = core::array::from_fn(|i| u64::from_le_bytes(key[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8])));
    w.iter().all(|&x| x != 0 && x != u64::MAX) && (0..4).all(|i| (i + 1..4).all(|j| w[i] != w[j]))
}

/// `SPARK_GUARDIAN_HISTORY_BUDGET` of the build (docs/DATA_MEMORY.md §5): the history budget in
/// bytes, `n/d` of the room for the view or MiB; unset — the node's default, 1/8 (a design
/// decision); `0`/`off` — the windows in entries only, as in earlier versions. A bad value
/// fails the build.
const HISTORY_BUDGET: HistoryBudget = match HistoryBudget::of_build(option_env!("SPARK_GUARDIAN_HISTORY_BUDGET")) {
    Ok(b) => b,
    Err(_) => panic!("SPARK_GUARDIAN_HISTORY_BUDGET: want n/d (a share of the room for the view, e.g. 1/8), MiB, or 0/off"),
};

/// `SPARK_GUARDIAN_HISTORY_KV` of the build: the window of a KV space in entries (0: the shared
/// window). `None` (unset or empty): by the guardian's heap,
/// [`uno_guardian_core::engine::history_kv_for_heap`] — 16 under 1 GiB, 64 from 1 GiB on.
const HISTORY_KV: Option<u64> = match option_env!("SPARK_GUARDIAN_HISTORY_KV") {
    None => None,
    Some(s) => {
        let b = s.as_bytes();
        if b.len() > 9 {
            panic!("SPARK_GUARDIAN_HISTORY_KV: want entries, 0..=999999999");
        }
        let (mut i, mut n) = (0, 0u64);
        while i < b.len() {
            if !b[i].is_ascii_digit() {
                panic!("SPARK_GUARDIAN_HISTORY_KV: want entries, 0..=999999999");
            }
            n = n * 10 + (b[i] - b'0') as u64;
            i += 1;
        }
        if b.is_empty() { None } else { Some(n) }
    }
};

/// The guardian's configuration: the node's defaults for its heap (`heap`) and the room the
/// ceiling leaves the view (`room`, 0: no ceiling — no share) with the build's history knobs over
/// them ([`Config::for_build`]; the budget off and the KV window unset — the node as before 11.11).
fn node_config(heap: u64, room: u64) -> Config {
    Config::for_build(HISTORY_BUDGET, HISTORY_KV, heap, room)
}

static STATE: SyncCell<Option<State>> = SyncCell(UnsafeCell::new(None));
use core::cell::UnsafeCell;

fn service<S: uno_guardian_core::JournalSink>(store: MemStore<S>, policy: NodePol, user_tickets: bool, ops: Arc<DeferredOps>, vouch: VouchPolicy) -> Service<MemStore<S>, Arc<DeferredOps>, NoRunner, TscClock, NodePol> {
    if let Some(f) = store.fill().filter(|f| f.limits != Limits::default()) {
        let l = f.limits;
        log!("store: the node's data ceiling: view {} KiB of heap (keys at {} B each over their bytes{}), snapshot {} KiB (a quarter of the journal); now {} keys, {} KiB — {}‰; past it writes that grow the data are refused (507 storage_full), reads go on",
             l.heap >> 10, uno_guardian_core::KEY_COST, if l.seed_copy { ", the copy's seed counted" } else { "" }, l.snapshot >> 10, f.now.keys, f.now.bytes >> 10, f.permille());
    }
    let room = store.fill().map_or(0, |f| f.limits.heap);
    let heap = sym(&raw const crate::heap_size) as u64;
    let g = Guardian::new(store, ops, NoRunner, TscClock::new(), policy, node_config(heap, room));
    if g.config.history_bytes > 0 {
        log!("store: history budget {} KiB ({:?} of the view's {} KiB) shared by all spaces, KV ones included, at least {} entries a space ({} a KV space); windows {} entries a space, {} a KV space ({} MiB heap)",
             g.config.history_bytes >> 10, HISTORY_BUDGET, room >> 10, g.config.history_min, g.config.history_kv_min, g.config.history, g.config.history_kv, heap >> 20);
    } else {
        log!("store: no history budget ({:?}): windows {} entries a space, {} a KV space ({} MiB heap)", HISTORY_BUDGET, g.config.history, g.config.history_kv, heap >> 20);
    }
    // History beyond the window (docs/M6_LITE.md) of spaces no request will trim: written before
    // the window existed, or quiet since.
    let t0 = mono_ms();
    let compacted = g.compact_all(256);
    log!("store: compaction of every space {} ms", mono_ms().saturating_sub(t0));
    match compacted {
        Ok((0, _)) => {}
        Ok((spaces, moved)) => log!("store: {moved} journal entries beyond the window ({} a space: {spaces} spaces share {}) moved out", g.window(), g.config.history_total),
        // A space that cannot be compacted keeps its history; the node starts all the same.
        Err(e) => log!("store: compaction incomplete ({}): {}; the node runs", e.code, e.message),
    }
    // What the compaction wrote is on the disk before the first request (and, with a copy, only
    // then handed to it: MEDIUM-4).
    if let Err(e) = g.store.sync(g.store.watermark()) {
        log!("store: the compaction's batches are not on the disk: {e}");
    }
    if user_tickets { Service::with_user_tickets(g, vouch) } else { Service::new(g, vouch) }
}

/// The Storage PD's link, if the image has its rings: attached (the Storage formats them first; it
/// has the higher priority) and opened.
fn storage_link() -> Option<Result<Sink, alloc::string::String>> {
    let (down_base, up_base, region) = (sym(&raw const fnd_down_base), sym(&raw const fnd_up_base), sym(&raw const fnd_ring_size));
    if down_base <= 1 || up_base <= 1 || region <= 0x1000 {
        return None;
    }
    let (down, up) = loop {
        // SAFETY: regions from the system description, mapped for the PD's lifetime
        match unsafe { (Ring::attach(down_base as *mut u8), Ring::attach(up_base as *mut u8)) } {
            (Some(d), Some(u)) => break (d, u),
            _ => core::hint::spin_loop(),
        }
    };
    Some(LinkSink::open(GuardianLink::new(down, up), Sel4Pump).map_err(|e| e.0))
}

/// The view's rebuild at start, timed (K4 [KVM] spent ~19 s here on 1.3 GiB and the
/// console could not tell the Storage PD's reads from the guardian's own work).
struct Started {
    ms: u64,
    pump: u64,
}

impl Started {
    fn now() -> Started {
        Started { ms: mono_ms(), pump: crate::PUMP_TICKS.load(core::sync::atomic::Ordering::Relaxed) }
    }

    fn say<S: uno_guardian_core::JournalSink>(&self, store: &MemStore<S>, batches: usize) {
        let all = mono_ms().saturating_sub(self.ms);
        let wait = TscClock::new().ticks_ms(crate::PUMP_TICKS.load(core::sync::atomic::Ordering::Relaxed).wrapping_sub(self.pump)).min(all);
        log!("store: view rebuilt in {all} ms, {} ms after boot ({} keys, the snapshot and {batches} batches): {wait} ms waiting for the Storage PD (its reads, the rings), {} ms the guardian's own (frames, decode, the view); heap {} KiB",
             self.ms + all, store.len(), all - wait, crate::heap_used_kib());
    }
}

/// The journaled store, with the copy when `.fnd_repl_config` says so: `(loop, replayed batches)`.
///
/// # Safety
/// `from` / `to`: the broker's ring regions (see [`DataLoop::new`]).
unsafe fn journaled(sink: Sink, from: *mut u8, to: *mut u8, policy: NodePol, policy_heap: u64, user_tickets: bool, ops: Arc<DeferredOps>, vouch: VouchPolicy) -> Result<(Running, usize), alloc::string::String> {
    let copy = match repl_config() {
        Ok(None) => None,
        Ok(Some((cfg, what))) => {
            log!("copy: {what} (keys from .fnd_repl_config)");
            let window = cfg.engine.window.max_bytes as u64;
            Some((Copy::new(cfg), window))
        }
        Err(e) => return Err(alloc::format!(".fnd_repl_config: {e}")),
    };
    let started = Started::now();
    let Some((copy, window)) = copy else {
        let (mut store, n) = MemStore::with_sink(Unheaded(sink)).map_err(|e| e.0)?;
        started.say(&store, n);
        store.set_limits(node_limits(policy_heap, None, false, store.sink().journal_bytes()));
        // SAFETY: the caller's contract
        return Ok((Running::Journaled(unsafe { DataLoop::new(from, to, RING_CAP, service(store, policy, user_tickets, ops, vouch)) }), n));
    };
    let (mut store, n) = MemStore::with_sink(ReplSink::new(sink, copy.clone())).map_err(|e| e.0)?;
    started.say(&store, n);
    let seed_held = !store.sink().reads_snapshots();
    store.set_limits(node_limits(policy_heap, Some(window), seed_held, store.sink().journal_bytes()));
    match copy.start() {
        Ok((last, head)) => log!("copy: chain at lsn {last}, head {:02x}{:02x}{:02x}{:02x}…; the keeper is reached through the gateway once the data link is up", head[0], head[1], head[2], head[3]),
        Err(e) => return Err(alloc::format!("copy: {e}")),
    }
    if copy.new_chain() {
        // The journal's checkpoint had no chain head (written before the copy, or while it was
        // off): a new chain begins here, and its head goes to the disk now — a keeper behind it
        // is re-seeded (MEDIUM-2).
        match store.checkpoint() {
            Ok(_) => log!("copy: a new chain (the journal's checkpoint had no head): checkpointed with its head; a keeper with an older history is re-seeded, one at this very lsn with another history is a fork for the operator"),
            Err(e) if copy.strict() => return Err(alloc::format!("copy (strict): a new chain could not be checkpointed: {e}")),
            Err(e) => log!("copy (degrade): a new chain could not be checkpointed ({e}); the copy goes on, a restart before the next checkpoint begins it again alike"),
        }
    }
    // SAFETY: the caller's contract
    let mut l = unsafe { DataLoop::new(from, to, RING_CAP, service(store, policy, user_tickets, ops, vouch)) };
    l.attach_copy(copy.clone());
    Ok((Running::Copied(l, copy), n))
}

/// Starts the data mode if the broker's rings are mapped. `false`: this is not a cell-system
/// image, the stand's workload runs instead.
pub fn start() -> bool {
    let (from, to) = (sym(&raw const bk_from_broker_base), sym(&raw const bk_to_broker_base));
    if from <= 1 || to <= 1 {
        return false;
    }
    let Some(vouch) = vouch_key() else {
        log!("vouch key: RDRAND failed, or gave a stuck value ({VOUCH_KEY_TRIES} draws): not starting — a guessable key would let anyone on the data link vouch for any account");
        puts("FND-GUARD: FAIL vouch key\n");
        return true;
    };
    let (policy, user_tickets, what, policy_heap) = match node_policy(vouch) {
        Ok(p) => p,
        Err(e) => {
            log!("policy module: {e}: not starting — this image requires the module (a node that cannot verify tickets must not answer)");
            puts("FND-GUARD: FAIL policy module\n");
            return true;
        }
    };
    log!("policy: {what}");
    // Custom ops run in the manager's cells over the gm_* rings, if the image has them (§5.2 (6)).
    let ops = Arc::new(DeferredOps::new());
    let (gm_from, gm_to) = (sym(&raw const bk_from_manager_base), sym(&raw const bk_to_manager_base));
    let port = if gm_from > 1 && gm_to > 1 {
        // SAFETY: ring regions from the system description, RING_HDR + RING_CAP each, mapped rw for the PD's lifetime
        let p = unsafe { OpPort::new(gm_from as *mut u8, gm_to as *mut u8, RING_CAP, ops.clone(), rdrand32) };
        log!("ops: rings to the manager mapped; a custom op runs in a cell of its deploy {:#x} (fnd-oprun: cpu {} ms, wall {} ms, {} MiB; a request waits {} s for it)",
             uno_guardian_link::OPRUN_DEPLOY, p.limits.cpu_us / 1000, p.limits.wall_us / 1000, p.limits.mem_bytes >> 20, uno_guardian_link::OP_TIMEOUT_MS / 1000);
        Some(p)
    } else {
        ops.set_offline();
        log!("ops: no rings to the manager in this image: a custom op answers 503 unavailable (built-in ops work)");
        None
    };
    // SAFETY (all three): ring regions from the system description, RING_HDR + RING_CAP each, mapped rw for the PD's lifetime
    let mut run = match storage_link() {
        Some(Ok(sink)) => match unsafe { journaled(sink, from as *mut u8, to as *mut u8, policy, policy_heap, user_tickets, ops.clone(), vouch) } {
            Ok((run, replayed)) => {
                log!("data link: journal replayed ({replayed} batches) from the Storage PD");
                run
            }
            Err(e) => {
                log!("data link: storage: {e}: not starting — a guardian without its journal (or, strict, without its copy) would break what the node promises");
                puts("FND-GUARD: FAIL storage did not open\n");
                return true;
            }
        },
        Some(Err(e)) => {
            log!("data link: storage: {e}: not starting — a guardian without its journal would lose every write at the next restart");
            puts("FND-GUARD: FAIL storage did not open\n");
            return true;
        }
        None => {
            if matches!(repl_config(), Ok(Some(_))) {
                log!("data link: .fnd_repl_config is set but there is no Storage PD in this image: no copy (a copy of a store lost at every restart is a copy of nothing)");
            }
            log!("data link: no Storage PD in this image: the store is in memory only, lost at a restart (DATA_LINK.md §5, stage 2)");
            // The heap's ceiling as with a disk (no journal: no snapshot bound) — without it a client that
            // writes on runs this PD out of memory (a panic) instead of getting 507 storage_full
            // (docs/HW_STAGE_B_SPLIT.md: the node without a disk).
            let mut store = MemStore::new();
            store.set_limits(node_limits(policy_heap, None, false, 0));
            Running::InMemory(unsafe { DataLoop::new(from as *mut u8, to as *mut u8, RING_CAP, service(store, policy, user_tickets, ops.clone(), vouch)) })
        }
    };
    if port.is_some() {
        with_loop!(&mut run, |l| l.attach_ops(ops.clone()));
    }
    unsafe { *STATE.0.get() = Some(State { run, port, said: (None, Stats::default()), said_copy: None, said_port: false, said_unreadable: 0 }) };
    log!("data link: rings to the broker mapped ({} MiB each), heap {} MiB; waiting for the gateway's session; no wall clock until its first request (x-uno-now)",
         RING_CAP >> 20, sym(&raw const crate::heap_size) >> 20);
    notified(BROKER_CH);
    true
}

/// A notification from the broker (messages on the ring, or room on it) or from the manager (a
/// cell's answer, a space call, room). Either way the broker's ring is polled (that is where the
/// ops' deadlines are judged) and the manager's rings pumped.
pub fn notified(ch: u32) {
    if ch != BROKER_CH && ch != MANAGER_CH {
        return;
    }
    let Some(st) = (unsafe { (*STATE.0.get()).as_mut() }) else { return };
    let (mut notify, now, copy) = match &mut st.run {
        Running::InMemory(l) => (l.poll(), (l.session(), l.stats), None),
        Running::Journaled(l) => (l.poll(), (l.session(), l.stats), None),
        Running::Copied(l, c) => (l.poll(), (l.session(), l.stats), Some(c.clone())),
    };
    if let Some(port) = st.port.as_mut() {
        let (manager, broker) = with_loop!(&mut st.run, |l| port.pump(l));
        notify |= broker;
        if manager {
            unsafe { fnd_notify(MANAGER_CH) };
        }
        if port.broken && !st.said_port {
            st.said_port = true;
            log!("ops: the manager's rings are broken (a position that cannot be): no more custom ops until a restart ({} jobs out, {} results, {} bad messages so far)", port.stats.jobs_out, port.stats.results, port.stats.bad_msgs);
            puts("FND-GUARD: FAIL ops rings\n");
        }
    }
    if notify {
        unsafe { fnd_notify(BROKER_CH) };
    }
    for line in with_loop!(&st.run, |l| l.service.take_audit()) {
        log!("{line}");
    }
    let unreadable = with_loop!(&mut st.run, |l| l.service.guardian.unreadable());
    if unreadable != st.said_unreadable {
        st.said_unreadable = unreadable;
        log!("store: {unreadable} reads of stored records over the bounds so far (written before them, or damaged): answered 500 store_unreadable, not read");
    }
    if let Some(c) = copy {
        let status = c.status();
        if status != st.said_copy {
            let s = now.1;
            match &status {
                Some(Status::Synced) => log!("copy: synced with the keeper at lsn {} (ours {}; {} connections, {} answers waited, {} refused so far; catch-ups {} ({} without a point in the journal), {} batches read back, {} not found; {} seeds; {} pieces of seeds read back from the journal, {} seeds started over)",
                                             c.acked(), c.last(), s.repl_conns, s.copy_waits, s.copy_unavailable, s.repl_anchors, s.repl_anchor_none, s.repl_reads, s.repl_read_misses, c.with_engine(|e| e.seeds()).unwrap_or(0), s.seed_pieces, s.seed_restarts),
                Some(Status::Connecting) => log!("copy: not connected (keeper at lsn {}, ours {}; {} connections so far)", c.acked(), c.last(), s.repl_conns),
                Some(Status::Failed(e)) => {
                    log!("copy: FAILED, final: {e}");
                    puts("FND-GUARD: FAIL copy\n");
                }
                None => {}
            }
            st.said_copy = status;
        }
    }
    // Keeper declared away (why: a late ACK — for which lsn, after how long — or the
    // tunnel closed) and back and caught up (how long away, refused meanwhile): a line each, at
    // most a pair every 10 s, a flapping keeper counted (`uno_guardian_link::copy_notes`).
    for line in with_loop!(&mut st.run, |l| l.take_copy_notes()) {
        log!("{line}");
    }
    // Periodic liveness: a line a minute while notifications come (the broker ticks every 500 ms in a session). The line
    // stopping while the broker's go on = the guardian is stuck inside a call (a journal wait: see Sel4Pump).
    let t = mono_ms();
    if t.saturating_sub(BEAT_MS.load(core::sync::atomic::Ordering::Relaxed)) >= BEAT_EVERY_MS {
        BEAT_MS.store(t, core::sync::atomic::Ordering::Relaxed);
        let s = now.1;
        let fill = with_loop!(&st.run, |l| l.service.guardian.store.fill()).map(|f| f.permille());
        log!("heartbeat {} s: session {:?}, {} requests, {} sessions, {} link downs, {} broker restarts, {} bad messages, {} answers waited for the copy, {} not held for a keeper away, {} held back for the broker, heap {} KiB, data at {}‰ of the ceiling",
             t / 1000, now.0, s.requests, s.sessions, s.link_downs, s.broker_restarts, s.bad_msgs, s.copy_waits, s.copy_unheld, s.held_back, crate::heap_used_kib(), fill.unwrap_or(0));
    }
    let (was_session, was) = st.said;
    if now.0 != was_session || now.1.broker_restarts != was.broker_restarts || now.1.link_downs != was.link_downs {
        let s = now.1;
        match now.0 {
            Some(id) => log!("data link: session {id} ({} sessions, {} link downs, {} broker restarts; {} requests, {} repl closed, {} copy connections, {} bad messages so far)",
                             s.sessions, s.link_downs, s.broker_restarts, s.requests, s.repl_closed, s.repl_conns, s.bad_msgs),
            None => log!("data link: no session ({} sessions, {} link downs, {} broker restarts so far)", s.sessions, s.link_downs, s.broker_restarts),
        }
        st.said = now;
    }
}

use crate::puts;
