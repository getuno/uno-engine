// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Thin wrappers over the seL4 invocations the manager uses. Capabilities are plain CPtrs; every
//! wrapper returns the raw `seL4_Error` so it can travel in `vm_model::BackendError`.
//!
//! CSpace of the manager (Microkit + Spark's cells patch): a 64-slot root CNode whose slot 0 holds
//! the usual Microkit CNode (so small CPtrs work as in any PD) and whose slot `m_root` holds the
//! manager's big CNode **M** behind a guard, so that `m_root << 58 | i` is slot `i` of M and
//! `m_root << 58` (index 0, the self capability) names M itself as the root of Retype and CNode_*
//! invocations.
use sel4::sys;

pub type Cptr = u64;
pub type KResult<T = ()> = Result<T, u32>;

#[derive(Clone, Copy)]
pub struct Kern {
    /// Root-CNode slot of the big CNode M.
    pub m_root: u64,
    /// log2 of the number of slots of M.
    pub m_bits: u8,
}

/// CPtr of a capability that sits directly in a root-CNode slot (untyped, ASID pool, ...).
pub const fn root_cptr(root_slot: u64) -> Cptr {
    root_slot << 58
}

fn with<R>(f: impl FnOnce(&mut sys::seL4_IPCBuffer) -> R) -> R {
    sel4::with_ipc_buffer_mut(|b| f(b.inner_mut()))
}

fn ck(e: sys::seL4_Error::Type) -> KResult {
    if e as u32 == 0 {
        Ok(())
    } else {
        Err(e as u32)
    }
}

pub fn rights(read: bool, write: bool, grant_reply: bool) -> sys::seL4_CapRights {
    sel4::CapRights::new(grant_reply, false, read, write).into_inner()
}

impl Kern {
    /// CPtr of slot `slot` of M.
    pub const fn cptr(&self, slot: u32) -> Cptr {
        (self.m_root << 58) | slot as u64
    }

    /// CPtr of M itself.
    pub const fn m(&self) -> Cptr {
        self.m_root << 58
    }

    /// Retype from the untyped `ut` into slots `dest .. dest + count` of M.
    pub fn retype(&self, ut: Cptr, ty: u32, api_size_bits: u8, dest: u32, count: u32) -> KResult {
        ck(with(|b| {
            b.seL4_Untyped_Retype(ut, ty as _, api_size_bits as _, self.m(), 0, 0, dest as _, count as _)
        }))
    }

    pub fn revoke(&self, slot: u32) -> KResult {
        ck(with(|b| b.seL4_CNode_Revoke(self.m(), slot as _, self.m_bits as _)))
    }

    pub fn delete(&self, slot: u32) -> KResult {
        ck(with(|b| b.seL4_CNode_Delete(self.m(), slot as _, self.m_bits as _)))
    }

    /// Copy slot `src` of M to slot `dest` of M with reduced rights.
    pub fn copy(&self, dest: u32, src: u32, r: sys::seL4_CapRights) -> KResult {
        ck(with(|b| {
            b.seL4_CNode_Copy(self.m(), dest as _, self.m_bits as _, self.m(), src as _, self.m_bits as _, r)
        }))
    }

    /// Mint slot `src` of M into slot `dest` of M (badge for endpoints, guard for CNodes).
    pub fn mint(&self, dest: u32, src: u32, r: sys::seL4_CapRights, badge: u64) -> KResult {
        ck(with(|b| {
            b.seL4_CNode_Mint(self.m(), dest as _, self.m_bits as _, self.m(), src as _, self.m_bits as _, r, badge)
        }))
    }

    /// Mint slot `src` of M into slot `index` of the CNode whose capability is in slot `cnode` of
    /// M (a cell's CNode of 2^`bits` slots, guard 0).
    pub fn mint_into(&self, cnode: u32, bits: u8, index: u32, src: u32, r: sys::seL4_CapRights, badge: u64) -> KResult {
        ck(with(|b| {
            b.seL4_CNode_Mint(self.cptr(cnode), index as _, bits as _, self.m(), src as _, self.m_bits as _, r, badge)
        }))
    }

    /// Delete slot `index` of the CNode whose capability is in slot `cnode` of M (2^`bits` slots, guard 0).
    pub fn delete_in(&self, cnode: u32, bits: u8, index: u32) -> KResult {
        ck(with(|b| b.seL4_CNode_Delete(self.cptr(cnode), index as _, bits as _)))
    }

    /// Same, without changing badge or guard.
    pub fn copy_into(&self, cnode: u32, bits: u8, index: u32, src: u32, r: sys::seL4_CapRights) -> KResult {
        ck(with(|b| {
            b.seL4_CNode_Copy(self.cptr(cnode), index as _, bits as _, self.m(), src as _, self.m_bits as _, r)
        }))
    }
}

// ---- x86 address spaces --------------------------------------------------------------------

pub fn asid_assign(pool: Cptr, vspace: Cptr) -> KResult {
    ck(with(|b| b.seL4_X86_ASIDPool_Assign(pool, vspace)))
}

const ATTR: sys::seL4_X86_VMAttributes::Type = sys::seL4_X86_VMAttributes::seL4_X86_Default_VMAttributes;
const EPT_ATTR: sys::seL4_X86_EPT_VMAttributes::Type =
    sys::seL4_X86_EPT_VMAttributes::seL4_X86_EPT_Default_VMAttributes;

pub fn pdpt_map(pdpt: Cptr, vspace: Cptr, vaddr: u64) -> KResult {
    ck(with(|b| b.seL4_X86_PDPT_Map(pdpt, vspace, vaddr, ATTR)))
}

pub fn pd_map(pd: Cptr, vspace: Cptr, vaddr: u64) -> KResult {
    ck(with(|b| b.seL4_X86_PageDirectory_Map(pd, vspace, vaddr, ATTR)))
}

pub fn pt_map(pt: Cptr, vspace: Cptr, vaddr: u64) -> KResult {
    ck(with(|b| b.seL4_X86_PageTable_Map(pt, vspace, vaddr, ATTR)))
}

pub fn page_map(frame: Cptr, vspace: Cptr, vaddr: u64, write: bool) -> KResult {
    ck(with(|b| b.seL4_X86_Page_Map(frame, vspace, vaddr, rights(true, write, false), ATTR)))
}

pub fn page_unmap(frame: Cptr) -> KResult {
    ck(with(|b| b.seL4_X86_Page_Unmap(frame)))
}

pub fn ept_pdpt_map(pdpt: Cptr, ept: Cptr, gpa: u64) -> KResult {
    ck(with(|b| b.seL4_X86_EPTPDPT_Map(pdpt, ept, gpa, EPT_ATTR)))
}

pub fn ept_pd_map(pd: Cptr, ept: Cptr, gpa: u64) -> KResult {
    ck(with(|b| b.seL4_X86_EPTPD_Map(pd, ept, gpa, EPT_ATTR)))
}

pub fn ept_page_map(frame: Cptr, ept: Cptr, gpa: u64, write: bool) -> KResult {
    ck(with(|b| b.seL4_X86_Page_MapEPT(frame, ept, gpa, rights(true, write, false), EPT_ATTR)))
}

/// A 4 KiB page of device memory (a BAR) into a VSpace, uncached.
pub fn page_map_device(frame: Cptr, vspace: Cptr, vaddr: u64) -> KResult {
    ck(with(|b| {
        b.seL4_X86_Page_Map(frame, vspace, vaddr, rights(true, true, false), sys::seL4_X86_VMAttributes::seL4_X86_CacheDisabled)
    }))
}

pub fn ept_pt_map(pt: Cptr, ept: Cptr, gpa: u64) -> KResult {
    ck(with(|b| b.seL4_X86_EPTPT_Map(pt, ept, gpa, EPT_ATTR)))
}

/// A 4 KiB page of device memory (a BAR) into a guest's nested page tables, uncached.
pub fn ept_page_map_device(frame: Cptr, ept: Cptr, gpa: u64) -> KResult {
    ck(with(|b| {
        b.seL4_X86_Page_MapEPT(
            frame,
            ept,
            gpa,
            rights(true, true, false),
            sys::seL4_X86_EPT_VMAttributes::seL4_X86_EPT_Uncached_VMAttributes,
        )
    }))
}

// ---- PCI devices: IOMMU (AMD-Vi), MSI, configuration space --------------------------------------

pub fn iopt_map(table: Cptr, iospace: Cptr, ioaddr: u64) -> KResult {
    ck(with(|b| b.seL4_X86_IOPageTable_Map(table, iospace, ioaddr)))
}

pub fn page_map_io(frame: Cptr, iospace: Cptr, ioaddr: u64) -> KResult {
    ck(with(|b| b.seL4_X86_Page_MapIO(frame, iospace, rights(true, true, false), ioaddr)))
}

/// The next record of the IOMMU event log (`seL4_X86_IOSpace_GetEvent` on the master IOSpace):
/// (status, lo, hi); status bit 0 = a record is returned. Kernels with the AMD-Vi backend, or VT-d with
/// interrupt remapping (vtx/0015).
#[cfg(any(feature = "amd-vi", feature = "vt-d"))]
pub fn iospace_get_event(master: Cptr) -> KResult<(u64, u64, u64)> {
    let r = with(|b| b.seL4_X86_IOSpace_GetEvent(master));
    ck(r.error as _)?;
    Ok((r.status, r.lo, r.hi))
}

/// Without AMD-Vi or VT-d (the M1 stand's kernel) there is no event log to read.
#[cfg(not(any(feature = "amd-vi", feature = "vt-d")))]
pub fn iospace_get_event(_master: Cptr) -> KResult<(u64, u64, u64)> {
    Err(3) // seL4_IllegalOperation
}

/// MSI handler for (bus, dev, func, handle) with IRQ number `irq` into slot `index` of the CNode
/// `root` (`depth` bits). With AMD-Vi the kernel also enables the remapping entry (device, vector).
pub fn irq_get_msi(irq_control: Cptr, root: Cptr, index: u32, depth: u8, bdf: u16, handle: u64, irq: u64) -> KResult {
    let (bus, dev, func) = (u64::from(bdf >> 8), u64::from((bdf >> 3) & 0x1f), u64::from(bdf & 7));
    ck(with(|b| b.seL4_IRQControl_GetMSI(irq_control, root, index as _, depth, bus, dev, func, handle, irq)))
}

pub fn irq_set_notification(handler: Cptr, ntfn: Cptr) -> KResult {
    ck(with(|b| b.seL4_IRQHandler_SetNotification(handler, ntfn)))
}

pub fn ioport_in32(port_cap: Cptr, port: u16) -> KResult<u32> {
    let r = with(|b| b.seL4_X86_IOPort_In32(port_cap, port));
    ck(r.error as _)?;
    Ok(r.result)
}

pub fn ioport_out32(port_cap: Cptr, port: u16, v: u32) -> KResult {
    ck(with(|b| b.seL4_X86_IOPort_Out32(port_cap, u64::from(port), u64::from(v))))
}

pub fn ioport_in16(port_cap: Cptr, port: u16) -> KResult<u16> {
    let r = with(|b| b.seL4_X86_IOPort_In16(port_cap, port));
    ck(r.error as _)?;
    Ok(r.result)
}

pub fn ioport_out16(port_cap: Cptr, port: u16, v: u16) -> KResult {
    ck(with(|b| b.seL4_X86_IOPort_Out16(port_cap, u64::from(port), u64::from(v))))
}

pub fn ioport_in8(port_cap: Cptr, port: u16) -> KResult<u8> {
    let r = with(|b| b.seL4_X86_IOPort_In8(port_cap, port));
    ck(r.error as _)?;
    Ok(r.result)
}

pub fn ioport_out8(port_cap: Cptr, port: u16, v: u8) -> KResult {
    ck(with(|b| b.seL4_X86_IOPort_Out8(port_cap, u64::from(port), u64::from(v))))
}

/// Mint from any CNode (`src_root`, `src_index`, `src_depth`) into slot `dest` of M.
impl Kern {
    pub fn mint_from(&self, dest: u32, src_root: Cptr, src_index: u64, src_depth: u8, badge: u64) -> KResult {
        ck(with(|b| {
            b.seL4_CNode_Mint(self.m(), dest as _, self.m_bits as _, src_root, src_index as _, src_depth, rights(true, true, true), badge)
        }))
    }
}

// ---- threads -------------------------------------------------------------------------------

pub fn tcb_set_space(tcb: Cptr, fault_ep: Cptr, cspace: Cptr, vspace: Cptr) -> KResult {
    ck(with(|b| b.seL4_TCB_SetSpace(tcb, fault_ep, cspace, 0, vspace, 0)))
}

pub fn tcb_set_ipc_buffer(tcb: Cptr, vaddr: u64, frame: Cptr) -> KResult {
    ck(with(|b| b.seL4_TCB_SetIPCBuffer(tcb, vaddr, frame)))
}

pub fn tcb_set_sched_params(tcb: Cptr, authority: Cptr, mcp: u64, prio: u64, sc: Cptr, fault_ep: Cptr) -> KResult {
    ck(with(|b| b.seL4_TCB_SetSchedParams(tcb, authority, mcp, prio, sc, fault_ep)))
}

pub fn tcb_bind_notification(tcb: Cptr, ntfn: Cptr) -> KResult {
    ck(with(|b| b.seL4_TCB_BindNotification(tcb, ntfn)))
}

pub fn tcb_set_ept_root(tcb: Cptr, ept: Cptr) -> KResult {
    ck(with(|b| b.seL4_TCB_SetEPTRoot(tcb, ept)))
}

pub fn vcpu_set_tcb(vcpu: Cptr, tcb: Cptr) -> KResult {
    ck(with(|b| b.seL4_X86_VCPU_SetTCB(vcpu, tcb)))
}

/// Set the instruction and stack pointers (and the first C argument) of a stopped thread.
pub fn tcb_start_regs(tcb: Cptr, rip: u64, rsp: u64, arg0: u64) -> KResult {
    let mut regs = sys::seL4_UserContext::default();
    regs.rip = rip;
    regs.rsp = rsp;
    regs.rdi = arg0;
    regs.rflags = 0x202;
    let n = (core::mem::size_of::<sys::seL4_UserContext>() / 8) as u64;
    ck(with(|b| b.seL4_TCB_WriteRegisters(tcb, 0, 0, n as _, &regs)))
}

pub fn tcb_resume(tcb: Cptr) -> KResult {
    ck(with(|b| b.seL4_TCB_Resume(tcb)))
}

pub fn tcb_suspend(tcb: Cptr) -> KResult {
    ck(with(|b| b.seL4_TCB_Suspend(tcb)))
}

pub fn sched_configure(sched_control: Cptr, sc: Cptr, budget_us: u64, period_us: u64, badge: u64) -> KResult {
    ck(with(|b| b.seL4_SchedControl_ConfigureFlags(sched_control, sc, budget_us, period_us, 0, badge, 0)))
}

/// Give a configured scheduling context to a thread that has none.
pub fn sc_bind(sc: Cptr, tcb: Cptr) -> KResult {
    ck(with(|b| b.seL4_SchedContext_Bind(sc, tcb)))
}

/// Take a scheduling context away from its thread: the thread keeps its state (blocked or
/// runnable) but gets no CPU time until a scheduling context is bound again.
pub fn sc_unbind(sc: Cptr) -> KResult {
    ck(with(|b| b.seL4_SchedContext_Unbind(sc)))
}

/// The instruction pointer of a thread (0 for one that was never started).
pub fn tcb_rip(tcb: Cptr) -> KResult<u64> {
    let mut regs = sys::seL4_UserContext::default();
    ck(with(|b| b.seL4_TCB_ReadRegisters(tcb, 0, 0, 1, &mut regs)))?;
    Ok(regs.rip)
}

/// CPU time consumed through the scheduling context since the last call, microseconds.
pub fn sched_consumed(sc: Cptr) -> KResult<u64> {
    let r = with(|b| b.seL4_SchedContext_Consumed(sc));
    ck(r.error as _)?;
    Ok(r.consumed)
}

// ---- IPC -----------------------------------------------------------------------------------

pub fn signal(ntfn: Cptr) {
    with(|b| b.seL4_Signal(ntfn));
}

/// `seL4_Call` with up to four message words; returns the reply label and its first word.
pub fn call(ep: Cptr, label: u64, mrs: &[u64]) -> (u64, u64) {
    with(|b| {
        for (i, w) in mrs.iter().enumerate().take(4) {
            b.msg[i] = *w;
        }
        let info = sys::seL4_MessageInfo::new(label, 0, 0, mrs.len().min(4) as u64);
        let out = b.seL4_Call(ep, info);
        (out.get_label(), b.msg[0])
    })
}

/// One received message: a notification (`badge` = channel bits), a fault or a call.
#[derive(Clone, Copy, Debug)]
pub struct Msg {
    pub badge: u64,
    pub label: u64,
    pub len: u64,
    pub mr: [u64; 4],
}

fn msg_of(b: &sys::seL4_IPCBuffer, info: sys::seL4_MessageInfo, badge: u64) -> Msg {
    // words beyond the message length are whatever was in the registers: never pass them on
    let len = info.get_length();
    let mut mr = [0; 4];
    for (i, w) in mr.iter_mut().enumerate() {
        if (i as u64) < len {
            *w = b.msg[i];
        }
    }
    Msg { badge, label: info.get_label(), len, mr }
}

/// Block on the endpoint (and the bound notification); `reply` is the reply object that a call
/// or a fault binds to.
pub fn recv(ep: Cptr, reply: Cptr) -> Msg {
    with(|b| {
        let (info, badge) = b.seL4_Recv(ep, reply);
        msg_of(b, info, badge)
    })
}

/// Answer the call the reply object is bound to. Never blocks.
pub fn reply(reply: Cptr, label: u64, mrs: &[u64]) {
    with(|b| {
        for (i, w) in mrs.iter().enumerate().take(4) {
            b.msg[i] = *w;
        }
        b.seL4_Send(reply, sys::seL4_MessageInfo::new(label, 0, 0, mrs.len().min(4) as u64));
    })
}

/// Debug kernels: the kernel's capability type tag of a CPtr (0: no capability there).
#[sel4::sel4_cfg(DEBUG_BUILD)]
pub fn cap_identify(cptr: Cptr) -> u32 {
    sys::seL4_DebugCapIdentify(cptr)
}

#[sel4::sel4_cfg(not(DEBUG_BUILD))]
pub fn cap_identify(_cptr: Cptr) -> u32 {
    u32::MAX
}

pub fn rdtsc() -> u64 {
    // SAFETY: RDTSC has no preconditions in user mode on this kernel configuration.
    unsafe { core::arch::x86_64::_rdtsc() }
}
