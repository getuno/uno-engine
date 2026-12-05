// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Test support: a model of the kernel-object backend, and a small harness around the manager.
//!
//! The model backend does what seL4 would do as far as the manager can tell, and on top of that
//! records every breach of the contract of `Backend` in `violations` — above all the one that
//! matters for isolation: **a chunk is never given to anyone while somebody still holds it**, i.e.
//! memory changes hands only through a revoke.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use uno_ctl::shared::{ReqWindow, RspWindow, REQ_WORDS, RSP_WORDS};
use uno_ctl::testkit::Rng;
use uno_ctl::*;
use vm_model::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Op {
    ArenaGrant,
    VmCreate,
    VcpuConfigure,
    VmRun,
    VmPause,
    RamMap,
    ChunkRevoke,
    VmmCommand,
    VcpuPark,
    RamWriteProtect,
    RamShare,
    RamUnshare,
    RamCow,
    RamMakeWritable,
    ForkState,
    RamPopulate,
}

pub const ALL_OPS: [Op; 9] = [
    Op::ArenaGrant,
    Op::VmCreate,
    Op::VcpuConfigure,
    Op::VmRun,
    Op::VmPause,
    Op::RamMap,
    Op::ChunkRevoke,
    Op::VmmCommand,
    Op::VcpuPark,
];

/// The operations of a fork (F1).
pub const FORK_OPS: [Op; 6] =
    [Op::RamWriteProtect, Op::RamShare, Op::RamUnshare, Op::RamCow, Op::RamMakeWritable, Op::ForkState];

#[derive(Default, Debug)]
pub struct MockVm {
    pub spec: Option<VmSpec>,
    pub arena: BTreeSet<Chunk>,
    pub ram: BTreeMap<u32, Chunk>,
    /// Guest-physical chunks mapped read-only (F1).
    pub ro: BTreeSet<u32>,
    /// (5.1) Guest-physical chunks backed but not in the guest's page tables.
    pub deferred: BTreeSet<u32>,
    /// (5.1) `ram_populate` calls that mapped a chunk for the guest.
    pub populated: u32,
    /// The slot whose state `vm_fork_state` gave this VM.
    pub forked_from: Option<Slot>,
    /// (5.1 step 5) The VM its RAM was shared from by `ram_share` (the source of a fork at its
    /// moment: a held child starts later, when the source may have copied or be gone).
    pub shared_from: Option<Slot>,
    pub running: bool,
    pub killed: bool,
    /// vCPUs that hold a budget: vcpu -> (core, budget_us, period_us)
    pub vcpus: BTreeMap<u16, (u16, u32, u32)>,
    /// vCPUs whose budget was taken away (`vcpu_park`) and not given back since.
    pub parked: BTreeSet<u16>,
    pub cmds: Vec<VmmCmd>,
    pub consumed_us: u64,
}

#[derive(Default)]
pub struct Mock {
    pub vms: BTreeMap<Slot, MockVm>,
    /// Chunks somebody holds: granted or mapped and not revoked since.
    pub held: BTreeMap<Chunk, Slot>,
    /// (F1) Chunks several VMs map read-only, and which. A chunk is in `held` or here, never both.
    pub shared: BTreeMap<Chunk, BTreeSet<Slot>>,
    /// What `fork_supported()` says.
    pub fork: bool,
    /// (5.1 step 5) What `fork_window_chunks()` says: `Some(n)`, a fork through a state window.
    pub fork_window: Option<u32>,
    /// (5.1 step 5, CLONE_IDENTITY §6.4) What `fork_identity()` says: the child's VMM hands its MAC and
    /// IPv4 to the guest agent after `ForkRestore` and reports `IdentityDone`.
    pub fork_ident: bool,
    /// (5.1 step 5) A broken backend for the mutant test: write protection and shared mappings
    /// leave the chunk writable (and the contract check of `ram_share` looks away), so only the
    /// guests' data can tell.
    pub mutant_rw: bool,
    /// (5.1 step 5) What each chunk holds, as far as the tests' guests wrote it ([`Mock::guest_write`]).
    pub data: BTreeMap<Chunk, u64>,
    pub cows: u64,
    pub adoptions: u64,
    pub violations: Vec<String>,
    pub signals: u64,
    pub revokes: u64,
    pub kills: u64,
    pub calls: u64,
    /// Fail the n-th next call of an operation (1 = the very next one).
    pub fail_at: BTreeMap<Op, u32>,
    /// Fail any call with probability `chaos.1 / 10_000`.
    pub chaos: Option<(Rng, u64)>,
    /// What `features()` says (`world()` sets every known feature but PCI passthrough: no devices).
    pub features: u64,
    /// PCI devices the node can give to VMs, and which slot the backend gave each to (from
    /// `vm_create` to `vm_forget`).
    pub devs: BTreeSet<u16>,
    pub dev_owner: BTreeMap<u16, Slot>,
    /// R3: ring windows the "service VM" still holds (`ring_held`).
    pub rings_held: BTreeSet<u32>,
    /// What the IOMMU "logged", read by `iommu_event`.
    pub iommu_log: VecDeque<IommuEvent>,
    /// What `mem_plug()` says (B3: virtio-mem).
    pub plug: bool,
    /// (5.1) What `ram_lazy()` says for every VM.
    pub lazy_ok: bool,
    /// What `boot_ram_limit()` says for every image.
    pub boot_limit: Option<u32>,
    /// (C5.1) What `snap_window_chunks()` says for every VM: `Some(0)` (the default when `None`
    /// here) keeps the old behaviour, no window.
    pub snap_need: Option<Option<u32>>,
    /// (C5.1) Window chunks made frames and not revoked since; where each is mapped (slot, index, write).
    pub snap_frames: BTreeSet<Chunk>,
    pub snap_mapped: BTreeMap<Chunk, (Slot, u32, bool)>,
    /// (R5) A "service VM" takes snapshot files (`snap_svm`); the slots its guest holds; what is
    /// mapped at each (slot, index): (chunk, writable); the header of each slot.
    pub snap_svm_on: bool,
    pub snap_svm_held: BTreeSet<u32>,
    pub snap_svm_mapped: BTreeMap<(u32, u32), (Chunk, bool)>,
    pub snap_boards: BTreeMap<u32, SnapBoard>,
}

impl Mock {
    fn fails(&mut self, op: Op) -> bool {
        self.calls += 1;
        if let Some(n) = self.fail_at.get_mut(&op) {
            *n -= 1;
            if *n == 0 {
                self.fail_at.remove(&op);
                return true;
            }
        }
        match &mut self.chaos {
            Some((rng, per_10k)) => rng.chance(*per_10k, 10_000),
            None => false,
        }
    }

    fn breach(&mut self, what: String) {
        if self.violations.len() < 20 {
            self.violations.push(what);
        }
    }

    /// The VM must exist and not have been killed.
    fn alive(&mut self, slot: Slot, what: &str) -> bool {
        match self.vms.get(&slot).map(|vm| (vm.spec.is_some(), vm.killed)) {
            Some((true, false)) => true,
            Some((_, true)) => {
                self.breach(format!("{what} on killed VM in slot {slot}"));
                false
            }
            _ => {
                self.breach(format!("{what} on a VM that was not created, slot {slot}"));
                false
            }
        }
    }

    fn take(&mut self, slot: Slot, chunk: Chunk, what: &str) -> bool {
        if self.snap_frames.contains(&chunk) {
            self.breach(format!("{what}: chunk {chunk} given to slot {slot} while a snapshot window holds it"));
            return false;
        }
        if let Some(holders) = self.shared.get(&chunk) {
            let holders = holders.clone();
            self.breach(format!("{what}: chunk {chunk} given to slot {slot} while slots {holders:?} share it (no revoke)"));
            return false;
        }
        if let Some(holder) = self.held.get(&chunk) {
            let holder = *holder;
            self.breach(format!(
                "{what}: chunk {chunk} given to slot {slot} while slot {holder} still holds it (no revoke)"
            ));
            return false;
        }
        self.held.insert(chunk, slot);
        true
    }
}

const E_INJECTED: BackendError = BackendError(0xBAD);

impl Mock {
    /// (5.1 step 5) A guest (or its VMM) writes `value` into its RAM at `gpa`: `Err(())` where the
    /// chunk is read-only — the write faults and the VMM asks the manager for a copy
    /// (`vmm_mem_cow`), then writes again. An unbacked chunk: nothing to write, `Err(())` too.
    pub fn guest_write(&mut self, slot: Slot, gpa: u32, value: u64) -> Result<(), ()> {
        let vm = self.vms.get(&slot).ok_or(())?;
        let chunk = *vm.ram.get(&gpa).ok_or(())?;
        if vm.ro.contains(&gpa) {
            return Err(());
        }
        self.data.insert(chunk, value);
        Ok(())
    }

    /// What the guest in `slot` reads at `gpa` (0: never written).
    pub fn guest_read(&self, slot: Slot, gpa: u32) -> Option<u64> {
        let chunk = self.vms.get(&slot)?.ram.get(&gpa)?;
        Some(self.data.get(chunk).copied().unwrap_or(0))
    }

    /// Sum of the budgets the vCPUs of a VM hold, per period (a VM is never above its quota).
    pub fn budget_sum(&self, slot: Slot) -> u64 {
        self.vms.get(&slot).map_or(0, |vm| vm.vcpus.values().map(|(_, b, _)| u64::from(*b)).sum())
    }
}

impl Backend for Mock {
    fn features(&self) -> u64 {
        self.features
    }

    fn mem_plug(&self) -> bool {
        self.plug
    }

    fn boot_ram_limit(&self, _boot_arg: u64) -> Option<u32> {
        self.boot_limit
    }

    fn vcpu_park(&mut self, slot: Slot, vcpu: u16) -> Result<(), BackendError> {
        if self.fails(Op::VcpuPark) {
            return Err(E_INJECTED);
        }
        if !self.alive(slot, "vcpu_park") {
            return Ok(());
        }
        let vm = self.vms.get_mut(&slot).unwrap();
        if vcpu == 0 || vm.vcpus.remove(&vcpu).is_none() {
            self.breach(format!("vcpu_park of vCPU {vcpu} that has no budget, slot {slot}"));
            return Ok(());
        }
        vm.parked.insert(vcpu);
        Ok(())
    }

    fn arena_grant(&mut self, slot: Slot, chunk: Chunk) -> Result<(), BackendError> {
        if self.fails(Op::ArenaGrant) {
            return Err(E_INJECTED);
        }
        if self.vms.get(&slot).is_some_and(|vm| vm.spec.is_some()) {
            self.breach(format!("arena_grant after vm_create, slot {slot}"));
        }
        if self.take(slot, chunk, "arena_grant") {
            self.vms.entry(slot).or_default().arena.insert(chunk);
        }
        Ok(())
    }

    fn vm_create(&mut self, slot: Slot, spec: &VmSpec) -> Result<(), BackendError> {
        if self.fails(Op::VmCreate) {
            return Err(E_INJECTED);
        }
        if let Some(dev) = spec.pci_dev {
            if !self.devs.contains(&dev) {
                self.breach(format!("vm_create with device {dev:#x} the node does not have, slot {slot}"));
            }
            if let Some(other) = self.dev_owner.insert(dev, slot) {
                self.breach(format!("device {dev:#x} given to slot {slot} while slot {other} still has it"));
            }
        }
        let vm = self.vms.entry(slot).or_default();
        let (in_use, no_arena) = (vm.spec.is_some() || vm.killed, vm.arena.is_empty());
        if in_use {
            self.breach(format!("vm_create on a slot that is in use: {slot}"));
            return Ok(());
        }
        vm.spec = Some(*spec);
        if no_arena {
            self.breach(format!("vm_create without an arena, slot {slot}"));
        }
        Ok(())
    }

    fn vcpu_configure(
        &mut self,
        slot: Slot,
        vcpu: u16,
        core: u16,
        budget_us: u32,
        period_us: u32,
    ) -> Result<(), BackendError> {
        if self.fails(Op::VcpuConfigure) {
            return Err(E_INJECTED);
        }
        if !self.alive(slot, "vcpu_configure") {
            return Ok(());
        }
        let possible = self.vms[&slot].spec.unwrap().vcpu_possible;
        if vcpu >= possible || budget_us < BUDGET_MIN_US || budget_us > period_us {
            self.breach(format!("vcpu_configure({slot}, vcpu {vcpu}, {budget_us}/{period_us}) out of range"));
        }
        let vm = self.vms.get_mut(&slot).unwrap();
        vm.vcpus.insert(vcpu, (core, budget_us, period_us));
        vm.parked.remove(&vcpu);
        Ok(())
    }

    fn vm_run(&mut self, slot: Slot) -> Result<(), BackendError> {
        if self.fails(Op::VmRun) {
            return Err(E_INJECTED);
        }
        if self.alive(slot, "vm_run") {
            self.vms.get_mut(&slot).unwrap().running = true;
        }
        Ok(())
    }

    fn vm_pause(&mut self, slot: Slot) -> Result<(), BackendError> {
        if self.fails(Op::VmPause) {
            return Err(E_INJECTED);
        }
        if self.alive(slot, "vm_pause") {
            self.vms.get_mut(&slot).unwrap().running = false;
        }
        Ok(())
    }

    fn vm_kill(&mut self, slot: Slot) {
        self.kills += 1;
        let vm = self.vms.entry(slot).or_default();
        vm.killed = true;
        vm.running = false;
    }

    fn ram_map(&mut self, slot: Slot, gpa_chunk: u32, chunk: Chunk) -> Result<(), BackendError> {
        if self.fails(Op::RamMap) {
            return Err(E_INJECTED);
        }
        if !self.alive(slot, "ram_map") {
            return Ok(());
        }
        let spec = self.vms[&slot].spec.unwrap();
        if gpa_chunk >= spec.mem_possible_chunks {
            self.breach(format!("ram_map outside the RAM span: slot {slot}, gpa chunk {gpa_chunk}"));
        }
        if self.vms[&slot].ram.contains_key(&gpa_chunk) {
            self.breach(format!("ram_map over an existing mapping: slot {slot}, gpa chunk {gpa_chunk}"));
            return Ok(());
        }
        if self.take(slot, chunk, "ram_map") {
            self.vms.get_mut(&slot).unwrap().ram.insert(gpa_chunk, chunk);
        }
        Ok(())
    }

    fn ram_lookup(&self, slot: Slot, gpa_chunk: u32) -> Option<Chunk> {
        self.vms.get(&slot)?.ram.get(&gpa_chunk).copied()
    }

    fn ram_lazy(&self, _slot: Slot) -> bool {
        self.lazy_ok
    }

    fn ram_map_deferred(&mut self, slot: Slot, gpa_chunk: u32, chunk: Chunk) -> Result<(), BackendError> {
        if !self.lazy_ok {
            self.breach(format!("ram_map_deferred on a backend that does not defer: slot {slot}, gpa chunk {gpa_chunk}"));
        }
        self.ram_map(slot, gpa_chunk, chunk)?;
        if let Some(vm) = self.vms.get_mut(&slot) {
            if vm.ram.get(&gpa_chunk) == Some(&chunk) {
                vm.deferred.insert(gpa_chunk);
            }
        }
        Ok(())
    }

    fn ram_deferred(&self, slot: Slot, gpa_chunk: u32) -> bool {
        self.vms.get(&slot).is_some_and(|vm| vm.deferred.contains(&gpa_chunk))
    }

    fn ram_populate(&mut self, slot: Slot, gpa_chunk: u32) -> Result<(), BackendError> {
        if self.fails(Op::RamPopulate) {
            return Err(E_INJECTED);
        }
        if !self.alive(slot, "ram_populate") {
            return Ok(());
        }
        let vm = self.vms.get_mut(&slot).unwrap();
        if !vm.deferred.remove(&gpa_chunk) {
            // the invariant of 5.1: a chunk reaches the guest's page tables once
            self.breach(format!("ram_populate of a chunk that is not deferred: slot {slot}, gpa chunk {gpa_chunk}"));
            return Ok(());
        }
        vm.populated += 1;
        Ok(())
    }

    fn chunk_revoke(&mut self, slot: Slot, chunk: Chunk) -> Result<(), BackendError> {
        if self.fails(Op::ChunkRevoke) {
            return Err(E_INJECTED);
        }
        self.revokes += 1;
        self.data.remove(&chunk);
        if self.snap_frames.remove(&chunk) {
            // the revoke takes the window's mapping with it
            self.snap_mapped.remove(&chunk);
            if let Some(k) = self.snap_svm_mapped.iter().find(|(_, m)| m.0 == chunk).map(|(k, _)| *k) {
                self.breach(format!("chunk {chunk} revoked while the service VM maps it at {k:?} (no sink put back)"));
            }
            if usize::from(slot) < MAX_VMS {
                self.breach(format!("slot {slot} revokes chunk {chunk} of a snapshot window"));
            }
            return Ok(());
        }
        if let Some(holders) = self.shared.remove(&chunk) {
            if !holders.is_empty() {
                self.breach(format!("slot {slot} revokes shared chunk {chunk} that slots {holders:?} still map"));
            }
            // a revoke takes every mapping derived from the chunk with it
            for vm in self.vms.values_mut() {
                vm.ram.retain(|_, c| *c != chunk);
            }
            return Ok(());
        }
        match self.held.get(&chunk) {
            Some(holder) if *holder != slot => {
                let holder = *holder;
                self.breach(format!("slot {slot} revokes chunk {chunk} held by slot {holder}"));
                return Ok(());
            }
            // A chunk the backend never got hold of (a failed grant or map): revoke is a no-op.
            None => return Ok(()),
            Some(_) => {}
        }
        self.held.remove(&chunk);
        if let Some(vm) = self.vms.get_mut(&slot) {
            if vm.arena.remove(&chunk) && !vm.killed {
                self.violations.push(format!("metadata chunk {chunk} revoked under a VM that was not killed, slot {slot}"));
            } else {
                let gone: Vec<u32> = vm.ram.iter().filter(|(_, c)| **c == chunk).map(|(g, _)| *g).collect();
                for g in gone {
                    vm.ram.remove(&g);
                    vm.deferred.remove(&g);
                }
            }
        }
        Ok(())
    }

    fn vm_forget(&mut self, slot: Slot) {
        if let Some((chunk, _)) = self.snap_mapped.iter().find(|(_, m)| m.0 == slot) {
            let chunk = *chunk;
            self.breach(format!("vm_forget while snapshot window chunk {chunk} is mapped into slot {slot}"));
        }
        if let Some((chunk, _)) = self.held.iter().find(|(_, s)| **s == slot) {
            let chunk = *chunk;
            self.breach(format!("vm_forget while slot {slot} still holds chunk {chunk}"));
        }
        if let Some((chunk, _)) = self.shared.iter().find(|(_, s)| s.contains(&slot)) {
            let chunk = *chunk;
            self.breach(format!("vm_forget while slot {slot} still maps shared chunk {chunk}"));
        }
        match self.vms.remove(&slot) {
            Some(vm) if !vm.killed => self.breach(format!("vm_forget of a VM that was not killed, slot {slot}")),
            _ => {}
        }
        self.dev_owner.retain(|_, s| *s != slot);
    }

    fn vmm_command(&mut self, slot: Slot, cmd: VmmCmd) -> Result<(), BackendError> {
        if self.fails(Op::VmmCommand) {
            return Err(E_INJECTED);
        }
        if !self.alive(slot, "vmm_command") {
            return Ok(());
        }
        let window = |m: &Mock, write: bool| m.snap_mapped.values().any(|(s, _, wr)| *s == slot && *wr == write);
        match cmd {
            VmmCmd::ForkSave { .. } => {
                // the source's VMM saves its state with the guest stopped, into a window of its own
                if self.vms[&slot].running {
                    self.breach(format!("ForkSave while the source in slot {slot} runs"));
                }
                if !window(self, true) || self.fork_window.is_none() {
                    self.breach(format!("ForkSave with no state window mapped writable into slot {slot}"));
                }
            }
            VmmCmd::ForkRestore { .. } => {
                if self.vms[&slot].running || !window(self, false) {
                    self.breach(format!("ForkRestore of slot {slot}: running, or no state window read-only in it"));
                }
                let vm = &self.vms[&slot];
                // the child starts over the source's RAM: all of it there, read-only, shared at the
                // fork's moment (held till its RESUME, the child may by now be the chunks' last holder:
                // the source copied on write or is gone)
                let src = vm.shared_from;
                let ok = !vm.ram.is_empty()
                    && vm.ram.iter().all(|(g, c)| (self.mutant_rw || vm.ro.contains(g)) && self.shared.get(c).is_some_and(|hs| hs.contains(&slot)));
                let bad = !ok || src.is_none();
                if bad {
                    self.breach(format!("ForkRestore of slot {slot} before its RAM is shared read-only"));
                }
                if let (Some(src), Some(vm)) = (src, self.vms.get_mut(&slot)) {
                    vm.forked_from = Some(src);
                }
            }
            _ => {}
        }
        self.vms.get_mut(&slot).unwrap().cmds.push(cmd);
        Ok(())
    }

    fn cpu_consumed_us(&mut self, slot: Slot) -> u64 {
        self.vms.get(&slot).map_or(0, |vm| vm.consumed_us)
    }

    fn signal_events(&mut self) {
        self.signals += 1;
    }

    fn fork_supported(&self) -> bool {
        self.fork
    }

    fn ram_next(&self, slot: Slot, from: u32) -> Option<(u32, Chunk)> {
        self.vms.get(&slot)?.ram.range(from..).next().map(|(g, c)| (*g, *c))
    }

    fn ram_write_protect(&mut self, slot: Slot, gpa_chunk: u32) -> Result<(), BackendError> {
        if self.fails(Op::RamWriteProtect) {
            return Err(E_INJECTED);
        }
        if !self.alive(slot, "ram_write_protect") {
            return Ok(());
        }
        let vm = self.vms.get_mut(&slot).unwrap();
        if !vm.ram.contains_key(&gpa_chunk) {
            self.breach(format!("ram_write_protect of an unmapped chunk: slot {slot}, gpa chunk {gpa_chunk}"));
            return Ok(());
        }
        if !self.mutant_rw {
            vm.ro.insert(gpa_chunk);
        }
        Ok(())
    }

    fn ram_share(&mut self, slot: Slot, gpa_chunk: u32, chunk: Chunk) -> Result<(), BackendError> {
        if self.fails(Op::RamShare) {
            return Err(E_INJECTED);
        }
        if !self.alive(slot, "ram_share") {
            return Ok(());
        }
        if self.vms[&slot].ram.contains_key(&gpa_chunk) {
            self.breach(format!("ram_share over an existing mapping: slot {slot}, gpa chunk {gpa_chunk}"));
            return Ok(());
        }
        let mut holders = match (self.held.get(&chunk), self.shared.get(&chunk)) {
            (Some(h), None) => BTreeSet::from([*h]),
            (None, Some(hs)) => hs.clone(),
            _ => {
                self.breach(format!("ram_share of chunk {chunk} nobody holds, slot {slot}"));
                return Ok(());
            }
        };
        let tenant = self.vms[&slot].spec.unwrap().tenant;
        for h in holders.clone() {
            let other = &self.vms[&h];
            let foreign = other.spec.map(|s| s.tenant) != Some(tenant);
            // the property copy on write rests on: every other mapping of the chunk is read-only
            let writable = other.ram.iter().any(|(g, c)| *c == chunk && !other.ro.contains(g));
            if foreign {
                self.breach(format!("chunk {chunk} shared across accounts: slot {slot} and slot {h}"));
            }
            if writable && !self.mutant_rw {
                self.breach(format!("chunk {chunk} shared with slot {slot} while slot {h} can write it"));
            }
        }
        let from = holders.iter().find(|h| **h != slot).copied();
        holders.insert(slot);
        self.held.remove(&chunk);
        self.shared.insert(chunk, holders);
        let vm = self.vms.get_mut(&slot).unwrap();
        if vm.shared_from.is_none() {
            vm.shared_from = from;
        }
        vm.ram.insert(gpa_chunk, chunk);
        if !self.mutant_rw {
            vm.ro.insert(gpa_chunk);
        }
        Ok(())
    }

    fn ram_unshare(&mut self, slot: Slot, gpa_chunk: u32) -> Result<(), BackendError> {
        if self.fails(Op::RamUnshare) {
            return Err(E_INJECTED);
        }
        // on a killed VM too: that is how DESTROY lets go of shared chunks
        let Some(chunk) = self.vms.get(&slot).and_then(|vm| vm.ram.get(&gpa_chunk).copied()) else {
            self.breach(format!("ram_unshare of an unmapped chunk: slot {slot}, gpa chunk {gpa_chunk}"));
            return Ok(());
        };
        // the sole holder of a chunk whose fork fell through lets go of it the same way
        let sole = self.held.get(&chunk) == Some(&slot);
        if sole {
            self.held.remove(&chunk);
        } else if !self.shared.get_mut(&chunk).is_some_and(|hs| hs.remove(&slot)) {
            self.breach(format!("ram_unshare of chunk {chunk} slot {slot} does not share"));
            return Ok(());
        }
        let vm = self.vms.get_mut(&slot).unwrap();
        vm.ram.remove(&gpa_chunk);
        vm.ro.remove(&gpa_chunk);
        Ok(())
    }

    fn ram_cow(&mut self, slot: Slot, gpa_chunk: u32, old: Chunk, new: Chunk) -> Result<(), BackendError> {
        if self.fails(Op::RamCow) {
            return Err(E_INJECTED);
        }
        if !self.alive(slot, "ram_cow") {
            return Ok(());
        }
        if self.vms[&slot].ram.get(&gpa_chunk) != Some(&old) || !self.shared.get(&old).is_some_and(|hs| hs.contains(&slot)) {
            self.breach(format!("ram_cow of chunk {old} slot {slot} does not share at gpa chunk {gpa_chunk}"));
            return Ok(());
        }
        if self.shared.get(&old).is_some_and(|hs| hs.len() < 2) {
            self.breach(format!("ram_cow of chunk {old} nobody else maps: a copy for nothing, slot {slot}"));
        }
        if !self.take(slot, new, "ram_cow") {
            return Ok(());
        }
        self.shared.get_mut(&old).unwrap().remove(&slot);
        // the copy: what the chunk held
        if let Some(d) = self.data.get(&old).copied() {
            self.data.insert(new, d);
        }
        let vm = self.vms.get_mut(&slot).unwrap();
        vm.ram.insert(gpa_chunk, new);
        vm.ro.remove(&gpa_chunk);
        self.cows += 1;
        Ok(())
    }

    fn ram_make_writable(&mut self, slot: Slot, gpa_chunk: u32) -> Result<(), BackendError> {
        if self.fails(Op::RamMakeWritable) {
            return Err(E_INJECTED);
        }
        if !self.alive(slot, "ram_make_writable") {
            return Ok(());
        }
        let vm = &self.vms[&slot];
        let Some(chunk) = vm.ram.get(&gpa_chunk).copied() else {
            self.breach(format!("ram_make_writable of an unmapped chunk: slot {slot}, gpa chunk {gpa_chunk}"));
            return Ok(());
        };
        if let Some(hs) = self.shared.get(&chunk) {
            if hs.len() != 1 || !hs.contains(&slot) {
                let hs = hs.clone();
                self.breach(format!("write access to chunk {chunk} for slot {slot} while slots {hs:?} map it"));
                return Ok(());
            }
            self.shared.remove(&chunk);
            self.held.insert(chunk, slot);
        }
        self.vms.get_mut(&slot).unwrap().ro.remove(&gpa_chunk);
        self.adoptions += 1;
        Ok(())
    }

    fn vm_fork_state(&mut self, src: Slot, child: Slot, spec: &VmSpec) -> Result<(), BackendError> {
        if self.fails(Op::ForkState) {
            return Err(E_INJECTED);
        }
        if !self.alive(src, "vm_fork_state") || !self.alive(child, "vm_fork_state") {
            return Ok(());
        }
        if self.vms[&src].running {
            self.breach(format!("vm_fork_state while the source in slot {src} runs"));
        }
        // (the source's ceiling may have moved since its CREATE: SET_MEM_MAX does not reach the spec)
        let (s, c) = (self.vms[&src].spec.unwrap(), self.vms[&child].spec.unwrap());
        if c != *spec || s.tenant != c.tenant || s.mem_possible_chunks != c.mem_possible_chunks || s.vcpu_possible != c.vcpu_possible {
            self.breach(format!("vm_fork_state: the child in slot {child} is not the source's shape"));
        }
        // a writable mapping left in the source would let it write into what the child sees
        let src_vm = &self.vms[&src];
        if src_vm.ram.keys().any(|g| !src_vm.ro.contains(g)) {
            self.breach(format!("vm_fork_state while the source in slot {src} can still write some RAM"));
        }
        self.vms.get_mut(&child).unwrap().forked_from = Some(src);
        Ok(())
    }

    fn snap_window_chunks(&self, _slot: Slot) -> Option<u32> {
        self.snap_need.unwrap_or(Some(0))
    }

    fn fork_window_chunks(&self, _src: Slot) -> Option<u32> {
        self.fork_window
    }

    fn fork_identity(&self, _child: Slot) -> bool {
        self.fork_ident
    }

    fn snap_chunk_init(&mut self, chunk: Chunk) -> Result<(), BackendError> {
        if self.held.contains_key(&chunk) || self.shared.contains_key(&chunk) || !self.snap_frames.insert(chunk) {
            self.breach(format!("snap_chunk_init: chunk {chunk} is somebody's"));
        }
        Ok(())
    }

    fn snap_window_map(&mut self, slot: Slot, index: u32, chunk: Chunk, write: bool, _handle: u64) -> Result<(), BackendError> {
        if self.fails(Op::VmmCommand) {
            return Err(E_INJECTED);
        }
        if !self.snap_frames.contains(&chunk) {
            self.breach(format!("snap_window_map: chunk {chunk} is not a window frame"));
        }
        if let Some(m) = self.snap_mapped.get(&chunk) {
            let m = *m;
            self.breach(format!("snap_window_map: chunk {chunk} into slot {slot} while mapped {m:?}"));
        }
        if self.alive(slot, "snap_window_map") {
            self.snap_mapped.insert(chunk, (slot, index, write));
        }
        Ok(())
    }

    fn snap_window_unmap(&mut self, chunk: Chunk) -> Result<(), BackendError> {
        self.snap_mapped.remove(&chunk);
        Ok(())
    }

    fn snap_svm(&self) -> bool {
        self.snap_svm_on
    }

    fn snap_svm_held(&self, w: u32) -> bool {
        self.snap_svm_held.contains(&w)
    }

    fn snap_svm_map(&mut self, w: u32, index: u32, chunk: Chunk, write: bool) -> Result<(), BackendError> {
        if self.fails(Op::VmmCommand) {
            return Err(E_INJECTED);
        }
        if !self.snap_svm_on || w as usize >= MAX_SNAPS {
            self.breach(format!("snap_svm_map: slot {w} with no service VM or out of range"));
        }
        if !self.snap_frames.contains(&chunk) {
            self.breach(format!("snap_svm_map: chunk {chunk} is not a window frame"));
        }
        if self.snap_boards.contains_key(&w) {
            self.breach(format!("snap_svm_map: slot {w} index {index} while its header is published"));
        }
        if let Some(m) = self.snap_svm_mapped.insert((w, index), (chunk, write)) {
            self.breach(format!("snap_svm_map: slot {w} index {index} already has {m:?}"));
        }
        Ok(())
    }

    fn snap_svm_unmap(&mut self, w: u32, index: u32, chunk: Chunk) {
        if self.snap_boards.contains_key(&w) {
            self.breach(format!("snap_svm_unmap: slot {w} index {index} while its header is published"));
        }
        if let Some((c, _)) = self.snap_svm_mapped.remove(&(w, index)) {
            if c != chunk {
                self.breach(format!("snap_svm_unmap: slot {w} index {index} had chunk {c}, not {chunk}"));
            }
        }
    }

    fn snap_svm_board(&mut self, w: u32, board: Option<SnapBoard>) {
        match board {
            Some(b) => {
                let n = self.snap_svm_mapped.range((w, 0)..(w + 1, 0)).count() as u32;
                if n != b.chunks || b.gen == 0 {
                    self.breach(format!("snap_svm_board: slot {w} says {} chunks (gen {}), {n} are mapped", b.chunks, b.gen));
                }
                self.snap_boards.insert(w, b);
            }
            None => {
                self.snap_boards.remove(&w);
            }
        }
    }

    fn dev_assignable(&self, bdf: u16) -> bool {
        self.devs.contains(&bdf)
    }

    fn ring_held(&self, ring: u32) -> bool {
        self.rings_held.contains(&ring)
    }

    fn iommu_event(&mut self) -> Option<IommuEvent> {
        self.iommu_log.pop_front()
    }
}

pub const GIB: u64 = 1 << 30;
/// Chunks per GiB.
pub const CPG: u32 = 512;

/// A `CREATE` payload with defaults: cold boot, one full core per vCPU, rings `3*n .. 3*n+1`.
pub fn create_spec(n: u32, mem_chunks: u32, vcpus: u16) -> Create {
    Create {
        tenant: 1,
        mem_max_bytes: u64::from(mem_chunks) * CHUNK_BYTES,
        mem_possible_bytes: u64::from(mem_chunks) * CHUNK_BYTES,
        budget: Budget { quota_us: 100_000 * u32::from(vcpus), period_us: 100_000 },
        vcpu_online: vcpus,
        vcpu_possible: vcpus,
        boot_mode: BootMode::Boot,
        disk_ring: 3 * n,
        net_ring: 3 * n + 1,
        disk2_ring: RING_NONE,
        boot_arg: 0x1000 + u64::from(n),
        guest_mac: [2, 0, 0, 0, (n >> 8) as u8, n as u8],
        guest_ip4: [10, 30, (n >> 8) as u8, n as u8],
        pci_dev: 0,
        console_ring: 0,
        cpu_profile: 0,
        wall_clock_ns: 0,
    }
}

/// The manager over a model backend, plus a clock and a request counter.
pub struct World<'a> {
    pub m: Manager<'a, Mock>,
    pub now: u64,
    pub seq: u32,
    /// Microseconds the clock advances per control request.
    pub step_us: u64,
}

pub fn world(cfg: Config) -> World<'static> {
    let n = cfg.pool_chunks as usize;
    let owner: &'static mut [u16] = Box::leak(vec![0u16; n].into_boxed_slice());
    let free: &'static mut [u32] = Box::leak(vec![0u32; n].into_boxed_slice());
    world_in(cfg, owner, free)
}

/// The same world over caller-owned pool storage (`owner`/`free` of `cfg.pool_chunks` zeroed
/// entries): nothing leaks, so a fuzzer can build one per input (manager/fuzz).
pub fn world_in<'a>(cfg: Config, owner: &'a mut [u16], free: &'a mut [u32]) -> World<'a> {
    let pool = Pool::new(owner, free).expect("pool storage");
    let m = Manager::new(cfg, Mock { features: FEATURES_KNOWN & !FEATURE_PCI_PASSTHROUGH, ..Mock::default() }, pool).expect("config");
    World { m, now: 1_000, seq: 0, step_us: 100 }
}

/// A world whose pool and backend can fork (F1).
pub fn world_fork(cfg: Config) -> World<'static> {
    let n = cfg.pool_chunks as usize;
    let owner: &'static mut [u16] = Box::leak(vec![0u16; n].into_boxed_slice());
    let free: &'static mut [u32] = Box::leak(vec![0u32; n].into_boxed_slice());
    let refs: &'static mut [u8] = Box::leak(vec![0u8; n].into_boxed_slice());
    let pool = Pool::with_shares(owner, free, refs).expect("pool storage");
    let mock = Mock { features: FEATURES_KNOWN & !FEATURE_PCI_PASSTHROUGH, fork: true, ..Mock::default() };
    let m = Manager::new(cfg, mock, pool).expect("config");
    World { m, now: 1_000, seq: 0, step_us: 100 }
}

impl World<'_> {
    /// Send raw bytes on a channel the way the service VM does, expect a reply, and take the
    /// reply through the wire encoding as the client would see it.
    pub fn send_raw(&mut self, ch: usize, raw: &[u8; REQ_SIZE]) -> Outcome {
        self.now += self.step_us;
        self.m.handle_raw(ch, self.now, raw)
    }

    pub fn call_on(&mut self, ch: usize, hdr_vm: u64, incarnation: u64, cmd: Command) -> Response {
        self.seq = self.seq.wrapping_add(1);
        let req = Request { hdr: Header { ver_minor: VERSION_MINOR, seq: self.seq, vm_id: hdr_vm, incarnation }, cmd };
        match self.send_raw(ch, &req.encode()) {
            Outcome::Reply(rsp) => {
                let wire = rsp.encode();
                let seen = Response::decode(&wire).expect("the manager's response decodes");
                assert_eq!(seen, rsp, "response survives the wire");
                assert_eq!(seen.seq, self.seq);
                assert_eq!(seen.opcode, cmd.opcode().wire());
                seen
            }
            other => panic!("no reply to {cmd:?}: {other:?}"),
        }
    }

    pub fn call(&mut self, vm_id: u64, cmd: Command) -> Response {
        self.call_on(0, vm_id, 0, cmd)
    }

    /// `call`, expecting success.
    pub fn ok(&mut self, vm_id: u64, cmd: Command) -> Response {
        let rsp = self.call(vm_id, cmd);
        assert_eq!(rsp.status, Status::Ok, "{cmd:?} on VM {vm_id}: detail {}", rsp.detail);
        rsp
    }

    /// `call`, expecting this error.
    pub fn err(&mut self, vm_id: u64, cmd: Command, status: Status) -> Response {
        let rsp = self.call(vm_id, cmd);
        assert_eq!(rsp.status, status, "{cmd:?} on VM {vm_id}");
        assert_eq!(rsp.body, Body::None);
        rsp
    }

    pub fn slot(&self, vm_id: u64) -> Slot {
        self.m.slot_of(vm_id).unwrap_or_else(|| panic!("no VM {vm_id}"))
    }

    pub fn state(&self, vm_id: u64) -> Option<VmState> {
        self.m.vm_state(vm_id)
    }

    pub fn vm_stats(&mut self, vm_id: u64) -> VmStats {
        match self.ok(vm_id, Command::Stats).body {
            Body::VmStats(s) => s,
            other => panic!("not VM stats: {other:?}"),
        }
    }

    pub fn node_stats(&mut self) -> NodeStats {
        match self.ok(0, Command::Stats).body {
            Body::NodeStats(s) => s,
            other => panic!("not node stats: {other:?}"),
        }
    }

    /// Node statistics over a given channel (when channel 0 is the one being flooded).
    pub fn node_stats_on(&mut self, ch: usize) -> NodeStats {
        match self.call_on(ch, 0, 0, Command::Stats).body {
            Body::NodeStats(s) => s,
            other => panic!("not node stats: {other:?}"),
        }
    }

    /// Fetch every pending event.
    pub fn events(&mut self) -> Vec<EventRecord> {
        let mut all = vec![];
        loop {
            let rsp = self.ok(0, Command::Event);
            let Body::Events(page) = rsp.body else { panic!("not events") };
            all.extend_from_slice(page.as_slice());
            if !rsp.more {
                assert_eq!(rsp.events_pending, 0, "no MORE, yet events are said to be pending");
                return all;
            }
            // bounded: every round with MORE brings a full page, and the queue is finite
            assert_eq!(page.count as usize, EVENT_MAX, "MORE with a page that is not full");
            assert!(all.len() <= 10 * MAX_VMS + 1, "more events than the queue can hold");
        }
    }

    /// Run the background reclaim to completion; returns the number of ticks it took.
    pub fn drain(&mut self) -> u32 {
        let mut ticks = 1;
        while self.m.tick(self.now) {
            ticks += 1;
            assert!(ticks < 1_000_000, "reclaim does not terminate");
        }
        ticks
    }

    /// The manager's invariants hold and the backend saw no contract breach.
    pub fn check(&mut self) {
        if let Err(why) = self.m.check_invariants() {
            panic!("invariant broken: {why}");
        }
        assert!(self.m.backend().violations.is_empty(), "backend contract: {:#?}", self.m.backend().violations);
    }

    /// Back `n` guest-physical chunks of a VM, starting at `first`.
    pub fn touch(&mut self, vm_id: u64, first: u32, n: u32) {
        let slot = self.slot(vm_id);
        for gpa in first..first + n {
            self.now += 1;
            assert_eq!(self.m.vmm_mem_request(slot, self.now, gpa), Ok(()), "VM {vm_id} gpa chunk {gpa}");
        }
    }

    pub fn report(&mut self, vm_id: u64, report: VmmReport) -> Result<(), VmmDeny> {
        let slot = self.slot(vm_id);
        self.now += 1;
        self.m.vmm_report(slot, self.now, report)
    }
}

/// A request slot in "shared memory" that counts how often it is read.
pub struct CountingPage {
    pub words: [std::cell::Cell<u64>; REQ_WORDS],
    pub loads: std::cell::Cell<u64>,
}

impl CountingPage {
    pub fn new() -> Self {
        CountingPage { words: std::array::from_fn(|_| std::cell::Cell::new(0)), loads: std::cell::Cell::new(0) }
    }

    pub fn write(&self, raw: &[u8; REQ_SIZE]) {
        for (i, chunk) in raw.chunks_exact(8).enumerate() {
            self.words[i].set(u64::from_ne_bytes(chunk.try_into().unwrap()));
        }
    }
}

impl ReqWindow for CountingPage {
    fn load(&self, word: usize) -> u64 {
        self.loads.set(self.loads.get() + 1);
        self.words[word].get()
    }
}

/// A response slot in "shared memory".
pub struct RspPage {
    pub words: [std::cell::Cell<u64>; RSP_WORDS],
    pub stores: std::cell::Cell<u64>,
}

impl RspPage {
    pub fn new() -> Self {
        RspPage { words: std::array::from_fn(|_| std::cell::Cell::new(0)), stores: std::cell::Cell::new(0) }
    }

    pub fn read(&self) -> [u8; RSP_SIZE] {
        let mut out = [0u8; RSP_SIZE];
        for (i, chunk) in out.chunks_exact_mut(8).enumerate() {
            chunk.copy_from_slice(&self.words[i].get().to_ne_bytes());
        }
        out
    }
}

impl RspWindow for RspPage {
    fn store(&self, word: usize, value: u64) {
        self.stores.set(self.stores.get() + 1);
        self.words[word].set(value);
    }
}
