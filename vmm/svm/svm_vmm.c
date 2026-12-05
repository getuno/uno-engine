/*
 * Copyright 2025, UNSW
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * uno-vmm 2.2: the VMM of the service VM (docs/UNO_CTL_DRIVER.md), derived from v5/client_vmm.c
 * (libvmm d2e3716 examples/virtio_pci) without virtio and sDDF queues.
 *
 * R1 of gap 2.3 (docs/RING_CONTRACT_1110.md): a cell of the VM manager, not a static Microkit PD.
 * The manager builds it at start from this image (manager/sys/images.S, IMAGE_SVM; linked with
 * manager/sys/cell.ld like the VMM cells, its .cell_config filled in by the manager), gives it its
 * RAM at once (cell_config.ram_max at cell_config.ram_hva, guest-physical 0) and serves its timer
 * channel (CELL_CH_TIMER, the sDDF timer protocol, as for every VMM cell).
 *
 * What it adds is the uno-ctl device (svm/uctl_dev.h): the guest finds an ACPI device UNOC0001 whose
 * memory resource is
 *   page 0  the uno-ctl request page, page 1 the response page -- mapped into the VM by the manager
 *           straight from its two window frames (RW / RO); this VMM never maps or reads them:
 *           whatever the guest writes there is the manager's business (UNO_CTL.md §1);
 *   page 2  registers, trapped here: a write of the doorbell is a VMM_OP_UCTL_RING call to the
 *           manager (CELL_CH_MANAGER); the manager's signal (CELL_CH_CMD) becomes an edge interrupt
 *           on GSI UCTL_DEV_GSI, with ISR bit 0 set until the guest reads it.
 * Writes of the guest to the response page (read-only in the nested page tables) are dropped and
 * counted; the guest goes on.
 *
 * R2 of gap 2.3 (docs/RING_CONTRACT_1110.md §2-§3): the ring windows of the VMs and their doorbells.
 *   windows  window w (0..UCTL_RING_WINDOWS-1) at UCTL_RING_GPA + w * UCTL_RING_WINDOW, mapped into the
 *            guest by the manager while the VM that has it exists. This VMM never maps or reads them; it
 *            only catches the guest's accesses to an unmapped window (a stale one after DESTROY): reads
 *            give 0, writes are dropped, so the service VM survives the race with DESTROY.
 *   cell -> guest  a cell of a window in group g = w % UCTL_RING_GROUPS signals channel
 *            CELL_CH_RING_GROUP + g: bit g in UCTL_REG_RING_GROUPS, ISR bit 1, an edge on the same GSI.
 *   guest -> cell  the guest writes w to UCTL_REG_RING_BELL: seL4_NBSend on the notification capability the
 *            manager keeps for window w in this VMM's CSpace (cell.h, CELL_RING_CAP_ROOT). A window without
 *            a VM has an empty slot; a non-blocking send to it fails without a fault (the guest is not
 *            trusted with the window number, a blocking send there would kill this VMM).
 *
 * R5 of gap 2.3 (docs/RING_CONTRACT_1110.md §4): the snapshot slots. Slot w's chunks at UCTL_SNAP_GPA +
 *   w * UCTL_SNAP_STRIDE are mapped by the manager (a snapshot window, or its sink frame); faults there are
 *   handled as in the ring range. Page 3 of the device holds the slots' headers (guest RO, writes dropped
 *   here). The guest holds slot w as window UCTL_RING_WINDOWS + w and answers with UCTL_REG_SNAP_DONE: a
 *   VMM_OP_SNAP_FILE call to the manager (slot, generation, ok).
 *
 * The guest's console: COM1, enough of a 16550 for earlyprintk; lines go to the seL4 debug console.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <libvmm/arch/x86_64/guest_time.h>
#if !defined(CONFIG_X86_SVM)
#include <libvmm/arch/x86_64/vmcs.h> /* LIBVMM_VMX_HLT_EXIT: libvmm m1v/0001 (gap 1.1) */
#endif
#include <libvmm/arch/x86_64/tsc.h> /* LIBVMM_TSC_SET_HOST_HZ: v13/patches/libvmm/0011 */
#include <libvmm/arch/x86_64/cmos.h>
#include <libvmm/arch/x86_64/ioports.h>
#include <libvmm/arch/x86_64/fault.h>
#include <libvmm/arch/x86_64/instruction.h>
#if defined(SVM_RING_RETRY)
#include <libvmm/arch/x86_64/snapshot.h> /* svm_npf_hook: the D1/V13 libvmm (M1_V13=1); VT-x: vmx_ept_hook */
#endif
#include <sddf/timer/client.h>
#include <sddf/util/printf.h>

#include "uctl_dev.h"
#include "cell.h"

/* Gap 1.1 (docs/M1_VTX.md): also on Intel VT-x (board x86_64_generic_vtx, the libvmm tree of
 * scripts/m1/prepare-libvmm-vtx.sh): the ring hook is vmx_ept_hook; the guest's HLT exits and the VCPU
 * sleeps as on SVM (libvmm m1v/0001), or the service VM, above the VM cells' priority, would keep the
 * core whenever it is idle. */
#if !defined(CONFIG_X86_SVM) && !defined(CONFIG_VTX)
#error "uno-vmm service VMM: needs a seL4 kernel with KernelX86SVM or KernelX86VTX"
#endif

#if defined(CELL_QEMU_TCG)
/* as manager/sys/cell_vmm.c: under QEMU TCG the first 8254 ticks come late */
#define GUEST_CMDLINE_TCG " no_timer_check"
#else
#define GUEST_CMDLINE_TCG ""
#endif
#define GUEST_CMDLINE "earlyprintk=serial,ttyS0,115200 keep_bootcon loglevel=5 tsc=nowatchdog" GUEST_CMDLINE_TCG

/* Matches the DSDT (svm/svm_dsdt.dsl) */
#define PCI_MMIO_APERATURE_GPA 0x40000000
#define PCI_MMIO_APERATURE_SIZE 0x80000
#define COM1_PORT 0x3f8

/* written by the manager when it builds the cell (manager/sel4/mgr/src/backend/svm_cell.rs) */
__attribute__((section(".cell_config"), used)) volatile struct cell_config cell_config;

extern char _guest_kernel_image[];
extern char _guest_kernel_image_end[];
extern char _guest_dsdt_aml[];
extern char _guest_dsdt_aml_end[];
extern char _guest_initrd_image[];
extern char _guest_initrd_image_end[];

/* R2: guest -> cell doorbell capabilities (manager/sys/cell.h): slot w of the CNode in slot
 * CELL_RING_CAP_ROOT of the root CNode (a 6-bit root: the top 6 bits of the cptr) */
#define RING_CAP(w) (((seL4_CPtr)CELL_RING_CAP_ROOT << 58) | (seL4_CPtr)(w))
/* the size of the ring range: in 64 bits (1024 * 4 MiB = 4 GiB does not fit an int) */
#define RING_RANGE ((uint64_t)UCTL_RING_WINDOWS * UCTL_RING_WINDOW)
#define SNAP_RANGE ((uint64_t)UCTL_SNAP_SLOTS * UCTL_SNAP_STRIDE)
_Static_assert(UCTL_RING_GPA + RING_RANGE <= UCTL_SNAP_GPA, "the snapshot slots overlap the ring windows");
_Static_assert(UCTL_SNAP_BOARD_OFF == UCTL_DEV_RSP_OFF + 2 * UCTL_DEV_PAGE, "the headers follow the registers");
_Static_assert(UCTL_RING_BOARD_OFF == UCTL_SNAP_BOARD_OFF + UCTL_DEV_PAGE, "the ring board follows the headers");
_Static_assert(UCTL_RING_BOARD_OFF + UCTL_DEV_PAGE == UCTL_DEV_SIZE, "the ring board is the last page");
_Static_assert(UCTL_RING_WINDOWS * UCTL_RING_BOARD_WORD <= UCTL_DEV_PAGE, "the ring board fits its page");
_Static_assert(UCTL_SNAP_SLOTS * UCTL_SNAP_HDR_SIZE <= UCTL_DEV_PAGE, "the headers fit their page");
_Static_assert(UCTL_RING_WINDOWS <= (1 << CELL_RING_CAP_BITS), "a window without a doorbell slot");
_Static_assert(CELL_CH_RING_GROUP + UCTL_RING_GROUPS <= 63, "ring groups must stay below bit 63 (protected calls)");
_Static_assert(UCTL_RING_GROUPS <= 32, "the group bitmap is a 32-bit register");

static linux_x86_setup_ret_t linux_setup;
static seL4_VCPUContext initial_regs;

/* ---- the uno-ctl device ---- */

static struct {
    uint32_t status;  /* UCTL_REG_STATUS */
    uint32_t isr;     /* UCTL_REG_ISR */
    uint32_t signals; /* manager -> guest */
    uint32_t rings;   /* guest -> manager */
    uint64_t rsp_writes;
    uint64_t bad_access;
    uint64_t masked; /* manager signals while the guest had the pin masked (no driver yet) */
    uint64_t ring_refused;
    /* R2 ring doorbells */
    uint32_t ring_groups;   /* UCTL_REG_RING_GROUPS: bit g = a cell of group g rang since the guest's last read */
    uint32_t ring_bells;    /* UCTL_REG_RING_BELLS: guest -> cell doorbells sent (in range) */
    uint32_t ring_calls;    /* UCTL_REG_RING_CALLS: cell -> guest doorbells seen */
    uint64_t ring_bad_bell; /* out-of-range window numbers written to UCTL_REG_RING_BELL */
    uint64_t ring_no_cell;  /* bells to a window whose slot is empty (debug kernels only: see uctl_ring_bell) */
    uint64_t ring_unmapped; /* guest accesses to a window the manager has not mapped */
    uint64_t ring_masked;   /* cell doorbells while the guest had the pin masked */
    /* R3 */
    uint64_t ring_retries;  /* nested page faults in the ring range retried (the manager swapping a mapping) */
    uint64_t ring_bad_hold; /* out-of-range windows written to UCTL_REG_RING_HOLD/FREE */
    uint64_t board_writes;  /* R5, F-SINK: writes to the headers' page, the ring board (read-only, dropped) */
    uint64_t snap_bad;      /* R5: malformed words written to UCTL_REG_SNAP_DONE */
    uint64_t snap_refused;  /* R5: answers the manager refused (stale generation, ...) */
    uint64_t snap_unmapped; /* R5: accesses to an unmapped snapshot slot */
    uint64_t ring_hold_refused;
} uctl;

static uint32_t uctl_reg_read(uint64_t off)
{
    switch (off) {
    case UCTL_REG_ID:
        return UCTL_DEV_ID;
    case UCTL_REG_VERSION:
        return UCTL_DEV_VERSION;
    case UCTL_REG_CHANNEL:
        return 0;
    case UCTL_REG_STATUS:
        return uctl.status;
    case UCTL_REG_ISR: {
        uint32_t v = uctl.isr;
        uctl.isr = 0;
        return v;
    }
    case UCTL_REG_SIGNALS:
        return uctl.signals;
    case UCTL_REG_RINGS:
        return uctl.rings;
    case UCTL_REG_RING_GROUPS: {
        uint32_t v = uctl.ring_groups;
        uctl.ring_groups = 0;
        return v;
    }
    case UCTL_REG_RING_BELLS:
        return uctl.ring_bells;
    case UCTL_REG_RING_CALLS:
        return uctl.ring_calls;
    default:
        return 0;
    }
}

/* R2: the guest rings window w's cell. The window number comes from the untrusted guest: anything out of
 * range is dropped, and a window without a VM (empty slot) must not fault this VMM, hence seL4_NBSend. */
static void uctl_ring_bell(uint64_t w)
{
    if (w >= UCTL_RING_WINDOWS) {
        if (uctl.ring_bad_bell++ == 0) {
            LOG_VMM("ring: the guest rang window %lu (out of range, ignored; counted from now on)\n", w);
        }
        return;
    }
    uctl.ring_bells++;
#if defined(CONFIG_DEBUG_BUILD)
    /* a debug kernel prints a line for every invocation of an empty slot: skip them here, so that a guest
     * ringing windows without a VM cannot flood the kernel console (release kernels print nothing) */
    if (seL4_DebugCapIdentify(RING_CAP(w)) == 0) {
        uctl.ring_no_cell++;
        return;
    }
#endif
    seL4_NBSend(RING_CAP(w), seL4_MessageInfo_new(0, 0, 0, 0));
}

/* R3: the guest's driver holds window w (first open of /dev/uno-ring<w>) or let go of it (the last user
 * gone): told to the manager, which gives a held window to no new VM (E_RING_BUSY). */
static void uctl_ring_hold(uint64_t w, bool held)
{
    if (w >= UCTL_RING_WINDOWS + UCTL_SNAP_SLOTS) {
        if (uctl.ring_bad_hold++ == 0) {
            LOG_VMM("ring: the guest %s window %lu (out of range, ignored; counted from now on)\n",
                    held ? "held" : "freed", w);
        }
        return;
    }
    microkit_mr_set(0, w);
    microkit_mr_set(1, held ? 1 : 0);
    microkit_msginfo r = microkit_ppcall(CELL_CH_MANAGER, microkit_msginfo_new(VMM_OP_RING_HOLD, 2));
    if (microkit_msginfo_get_label(r) != VMM_OK && uctl.ring_hold_refused++ == 0) {
        LOG_VMM_ERR("ring: the manager refused the hold of window %lu (%lu)\n", w, microkit_msginfo_get_label(r));
    }
}

/* R5: the guest's backend wrote slot w's file (save) or filled the slot from one (restore), or failed:
 * word = slot | ok << 7 | generation << 8 (uno_ring::snap_done_parts). Told to the manager, which checks the
 * generation against the slot's header; a malformed word goes nowhere. */
static void uctl_snap_done(uint32_t v)
{
    uint32_t slot = v & 0x7f, ok = (v >> 7) & 1, gen = v >> 8;
    if (slot >= UCTL_SNAP_SLOTS || gen == 0) {
        if (uctl.snap_bad++ == 0) {
            LOG_VMM("snap: the guest wrote 0x%x to SNAP_DONE (malformed, ignored; counted from now on)\n", v);
        }
        return;
    }
    microkit_mr_set(0, slot);
    microkit_mr_set(1, gen);
    microkit_mr_set(2, ok);
    microkit_msginfo r = microkit_ppcall(CELL_CH_MANAGER, microkit_msginfo_new(VMM_OP_SNAP_FILE, 3));
    if (microkit_msginfo_get_label(r) != VMM_OK && uctl.snap_refused++ == 0) {
        LOG_VMM("snap: the manager refused the answer for slot %u gen %u (%lu; counted from now on)\n", slot, gen,
                microkit_msginfo_get_label(r));
    }
}

static void uctl_reg_write(uint64_t off, uint64_t v)
{
    if (off == UCTL_REG_SNAP_DONE) {
        uctl_snap_done((uint32_t)v);
        return;
    }
    if (off == UCTL_REG_RING_BELL) {
        uctl_ring_bell((uint32_t)v);
    } else if (off == UCTL_REG_RING_HOLD || off == UCTL_REG_RING_FREE) {
        uctl_ring_hold((uint32_t)v, off == UCTL_REG_RING_HOLD);
    } else if (off == UCTL_REG_DOORBELL) {
        uctl.rings++;
        microkit_msginfo r = microkit_ppcall(CELL_CH_MANAGER, microkit_msginfo_new(VMM_OP_UCTL_RING, 0));
        if (microkit_msginfo_get_label(r) != VMM_OK && uctl.ring_refused++ == 0) {
            LOG_VMM_ERR("uno-ctl: the manager refused the doorbell (%lu)\n", microkit_msginfo_get_label(r));
        }
    }
    /* other registers are read-only: writes are ignored */
}

/* Faults in [response page, ring board]: offset from the start of the response page. */
static bool uctl_access(size_t vcpu_id, size_t offset, size_t qualification, decoded_instruction_ret_t decoded_ins,
                        seL4_VCPUContext *vctx, void *cookie)
{
    bool is_read = ept_fault_is_read(qualification);
    if (offset >= 2 * UCTL_DEV_PAGE) {
        /* R5: the headers' page and (F-SINK) the ring board after it are read-only for the guest (mapped by the
         * manager once the service VM runs); before that both read 0: no slot, no window has a VM */
        if (!is_read && uctl.board_writes++ == 0) {
            LOG_VMM("uno-ctl: the guest wrote to a board page at 0x%lx (dropped; counted from now on)\n",
                    (unsigned long)(UCTL_DEV_RSP_OFF + offset));
        }
        return is_read ? mem_read_set_data(decoded_ins, qualification, vctx, offset, 0) : true;
    }
    if (offset < UCTL_DEV_PAGE) {
        /* the response page is read-only for the guest: a write is dropped (reads do not fault) */
        if (!is_read) {
            if (uctl.rsp_writes++ == 0) {
                LOG_VMM("uno-ctl: the guest wrote to the response page (dropped; counted from now on)\n");
            }
        }
        return is_read ? mem_read_set_data(decoded_ins, qualification, vctx, offset, 0) : true;
    }
    uint64_t reg = offset - UCTL_DEV_PAGE;
    int width = mem_access_width_to_bytes(decoded_ins);
    if (width != 4 || (reg & 3)) {
        /* only aligned 32-bit accesses are registers; anything else reads 0 and writes nothing */
        if (uctl.bad_access++ == 0) {
            LOG_VMM("uno-ctl: %d-byte %s at register offset 0x%lx ignored\n", width, is_read ? "read" : "write", reg);
        }
        return is_read ? mem_read_set_data(decoded_ins, qualification, vctx, offset, 0) : true;
    }
    if (is_read) {
        return mem_read_set_data(decoded_ins, qualification, vctx, offset, uctl_reg_read(reg));
    }
    uint64_t data = 0;
    if (!mem_write_get_data(decoded_ins, qualification, vctx, &data)) {
        LOG_VMM_ERR("uno-ctl: cannot decode the guest's write\n");
        return false;
    }
    uctl_reg_write(reg, data);
    return true;
}

/* R3: every page of the ring range is always mapped in this guest: a VM's window, or (no VM there, before
 * the first CREATE and after DESTROY) the manager's sink frame, so that any access, rep movs and vector
 * moves too, just works. A nested page fault there means the manager is swapping the two (on another core):
 * the instruction is retried, never decoded. Only if the range stays unmapped (a manager without the sink)
 * does the access go to ring_access below, after RING_RETRY_MAX tries in a row. */
#if defined(SVM_RING_RETRY)
#define RING_RETRY_MAX 4096
static bool ring_npf(uint64_t gpa, uint64_t info1)
{
    static uint64_t last_gpa, row;
    (void)info1;
    if ((gpa < UCTL_RING_GPA || gpa - UCTL_RING_GPA >= RING_RANGE)
        && (gpa < UCTL_SNAP_GPA || gpa - UCTL_SNAP_GPA >= SNAP_RANGE)) {
        return false;
    }
    row = gpa == last_gpa ? row + 1 : 1;
    last_gpa = gpa;
    if (row > RING_RETRY_MAX) {
        row = 0;
        return false;
    }
    uctl.ring_retries++;
    return true;
}
#endif

/* R2: faults in the ring range that ring_npf gave up on = accesses to a window nobody mapped: read 0, drop
 * writes, go on. An access libvmm cannot decode (rep movs, vector moves) fails before it gets here and
 * stops this VMM: R3's sink is what keeps that from happening. */
static bool ring_access(size_t vcpu_id, size_t offset, size_t qualification, decoded_instruction_ret_t decoded_ins,
                        seL4_VCPUContext *vctx, void *cookie)
{
    bool is_read = ept_fault_is_read(qualification);
    if (uctl.ring_unmapped++ == 0) {
        LOG_VMM("ring: the guest %s window %lu (offset 0x%lx) that has no VM (read 0 / dropped; counted from now on)\n",
                is_read ? "read" : "wrote", offset / UCTL_RING_WINDOW, offset % UCTL_RING_WINDOW);
    }
    return is_read ? mem_read_set_data(decoded_ins, qualification, vctx, offset, 0) : true;
}

/* R5: the same for the snapshot slots (the manager maps the sink under every unused chunk) */
static bool snap_access(size_t vcpu_id, size_t offset, size_t qualification, decoded_instruction_ret_t decoded_ins,
                        seL4_VCPUContext *vctx, void *cookie)
{
    bool is_read = ept_fault_is_read(qualification);
    if (uctl.snap_unmapped++ == 0) {
        LOG_VMM("snap: the guest %s slot %lu (offset 0x%lx) that is not mapped (read 0 / dropped; counted from now on)\n",
                is_read ? "read" : "wrote", offset / UCTL_SNAP_STRIDE, offset % UCTL_SNAP_STRIDE);
    }
    return is_read ? mem_read_set_data(decoded_ins, qualification, vctx, offset, 0) : true;
}

/* R2: a cell of a window in group g rang (channel CELL_CH_RING_GROUP + g). Same GSI as the manager's signal,
 * told apart by ISR bit 1; while the pin is masked the state waits in RING_GROUPS/ISR, as for the manager. */
static void uctl_ring_call(unsigned int group)
{
    uctl.ring_calls++;
    uctl.ring_groups |= 1u << group;
    uctl.isr |= UCTL_ISR_RING;
    if (!virq_inject(X86_IOAPIC_IRQ_ROUTE(0, UCTL_DEV_GSI))) {
        if (uctl.ring_masked++ == 0) {
            LOG_VMM("ring: GSI %d is masked by the guest (no driver yet): doorbell of group %u kept in RING_GROUPS\n",
                    UCTL_DEV_GSI, group);
        }
    }
}

/* The manager signalled (a response is ready and/or ask for events, UNO_CTL.md §2). */
static void uctl_manager_signal(void)
{
    uctl.signals++;
    uctl.isr |= UCTL_ISR_SIGNAL;
    if (!(uctl.status & UCTL_STATUS_MGR_SEEN)) {
        uctl.status |= UCTL_STATUS_MGR_SEEN;
        LOG_VMM("uno-ctl: first signal from the manager\n");
    }
    if (!virq_inject(X86_IOAPIC_IRQ_ROUTE(0, UCTL_DEV_GSI))) {
        /* the pin is masked until the driver requests the interrupt (the manager signals once when it
         * starts listening, usually before the guest has booted): nothing is lost, STATUS and ISR keep it */
        if (uctl.masked++ == 0) {
            LOG_VMM("uno-ctl: GSI %d is masked by the guest (no driver yet): signal kept in ISR/STATUS\n",
                    UCTL_DEV_GSI);
        }
    }
}

static bool uctl_init(void)
{
    /* the manager says where it mapped the window (cell_config.arg: its guest page number) */
    if (cell_config.arg << 12 != UCTL_DEV_GPA) {
        LOG_VMM_ERR("the manager mapped the uno-ctl window at 0x%lx, this build has it at 0x%x\n", cell_config.arg << 12,
                    UCTL_DEV_GPA);
        return false;
    }
    if (!fault_register_ept_exception_handler(UCTL_DEV_GPA + UCTL_DEV_RSP_OFF, UCTL_DEV_SIZE - UCTL_DEV_RSP_OFF,
                                              uctl_access, NULL)) {
        LOG_VMM_ERR("uno-ctl: cannot register the register page\n");
        return false;
    }
    if (!fault_register_ept_exception_handler(UCTL_RING_GPA, RING_RANGE, ring_access, NULL)) {
        LOG_VMM_ERR("ring: cannot register the ring windows\n");
        return false;
    }
    if (!fault_register_ept_exception_handler(UCTL_SNAP_GPA, SNAP_RANGE, snap_access, NULL)) {
        LOG_VMM_ERR("snap: cannot register the snapshot slots\n");
        return false;
    }
#if defined(SVM_RING_RETRY)
#if defined(CONFIG_X86_SVM)
    if (svm_npf_hook) {
        LOG_VMM_ERR("ring: the nested page fault hook is taken\n");
        return false;
    }
    svm_npf_hook = ring_npf;
#else
    /* VT-x: the same hook on EPT violations; ring_npf does not look at the fault code */
    if (vmx_ept_hook) {
        LOG_VMM_ERR("ring: the EPT violation hook is taken\n");
        return false;
    }
    vmx_ept_hook = ring_npf;
#endif
#endif
    if (!virq_register(X86_IOAPIC_IRQ_ROUTE(0, UCTL_DEV_GSI), NULL, NULL)) {
        LOG_VMM_ERR("uno-ctl: cannot register GSI %d\n", UCTL_DEV_GSI);
        return false;
    }
    LOG_VMM("uno-ctl device: window at GPA 0x%x (request page RW, response page RO), registers at 0x%x, GSI %d; "
            "doorbell: a call to the manager, its signal: the command channel\n", UCTL_DEV_GPA,
            UCTL_DEV_GPA + UCTL_DEV_REG_OFF, UCTL_DEV_GSI);
    LOG_VMM("ring windows: %d x 0x%x at GPA 0x%lx (mapped by the manager per VM); doorbells: cells on channels "
            "%d..%d (groups, ISR bit 1, same GSI), the guest's by seL4_NBSend on CNode slot %d\n", UCTL_RING_WINDOWS,
            UCTL_RING_WINDOW, (uint64_t)UCTL_RING_GPA, CELL_CH_RING_GROUP, CELL_CH_RING_GROUP + UCTL_RING_GROUPS - 1,
            CELL_RING_CAP_ROOT);
    return true;
}

/* ---- console ---- */

static char line[240];
static size_t line_len;

#if defined(SVM_HW_SCREEN)
/* Gap 1.1 on hardware, stand 64 (make m1-hw M1HW_TESTS=64, docs/M1_HW.md): the stand's verdict lines go to
 * the manager, which prints them ("VM<slot>| ...") and draws them on the server's screen (manager/sys/mgr_hw.c;
 * the manager's cargo feature hw-screen lets the service VM's cell send VMM_OP_CONSOLE). The line goes in
 * calls of up to 24 bytes, then a newline; if the manager refuses one, the line is printed here as before. */
static bool console_to_manager(const char *s, size_t n)
{
    size_t total = n + 1; /* the line and its newline */
    for (size_t off = 0; off < total;) {
        size_t k = total - off > 24 ? 24 : total - off;
        uint64_t w[3] = { 0, 0, 0 };
        for (size_t j = 0; j < k; j++) {
            uint8_t b = off + j < n ? (uint8_t)s[off + j] : '\n';
            w[j / 8] |= (uint64_t)b << (8 * (j % 8));
        }
        microkit_mr_set(0, k);
        microkit_mr_set(1, w[0]);
        microkit_mr_set(2, w[1]);
        microkit_mr_set(3, w[2]);
        microkit_msginfo r = microkit_ppcall(CELL_CH_MANAGER, microkit_msginfo_new(VMM_OP_CONSOLE, 4));
        if (microkit_msginfo_get_label(r) != VMM_OK) {
            return off != 0; /* refused at once: printed here; half sent: the manager has the start of it */
        }
        off += k;
    }
    return true;
}

static bool hw_verdict_line(const char *s)
{
    for (; *s; s++) {
        if (s[0] == 'U' && s[1] == 'C' && s[2] == 'T' && s[3] == 'L' && s[4] == '|') {
            return true;
        }
    }
    return false;
}
#endif

static void console_putc(uint8_t c)
{
    if (c != '\n' && c != '\r') {
        line[line_len++] = c;
    }
    if (c == '\n' || line_len == sizeof(line) - 1) {
        line[line_len] = 0;
#if defined(SVM_HW_SCREEN)
        if (hw_verdict_line(line) && console_to_manager(line, line_len)) {
            line_len = 0;
            return;
        }
#endif
        microkit_dbg_puts(line);
        microkit_dbg_puts("\n");
        line_len = 0;
    }
}

static bool com1_access(size_t vcpu_id, uint16_t port_offset, size_t qualification, seL4_VCPUContext *vctx,
                        void *cookie)
{
    static uint8_t lcr;
    if (pio_fault_is_write(qualification)) {
        uint32_t v;
        pio_get_write_data(qualification, vctx, &v);
        if (port_offset == 0 && !(lcr & 0x80)) {
            console_putc(v & 0xff);
        } else if (port_offset == 3) {
            lcr = v;
        }
    } else {
        uint32_t v = 0;
        if (port_offset == 5) {
            v = 0x60;
        } else if (port_offset == 3) {
            v = lcr;
        }
        pio_emulate_read(qualification, vctx, v);
    }
    return true;
}

static bool guest_arch_init(void)
{
    arch_guest_init_t args = {
        .bsp = true,
        .timer_ch = CELL_CH_TIMER,
        .num_guest_ram_regions = 1,
        .guest_ram_regions = { (struct guest_ram_region) {
            .gpa_start = LOW_RAM_START_GPA, .size = cell_config.ram_max, .vmm_vaddr = (void *)cell_config.ram_hva },
        },
        .pci_init = (struct guest_pci_init) {
            .ecam_gpa = 0,
            .ecam_size = 0,
            .mmio_aperature_gpa = PCI_MMIO_APERATURE_GPA,
            .mmio_aperature_size = PCI_MMIO_APERATURE_SIZE,
        },
    };
#if defined(LIBVMM_TSC_SET_HOST_HZ)
    /* the manager's TSC rate (written after its calibration, before this VMM starts; 0: measured as before) */
    tsc_set_host_hz(cell_config.tsc_hz);
#endif
    if (!guest_init(args)) {
        LOG_VMM_ERR("Failed to initialise VMM\n");
        return false;
    }
#if defined(CMOS_WALL_CLOCK)
    /* uno-ctl 1.6 (docs/GUEST_TIME.md): the machine's RTC as the manager read it at start (0: it could not) */
    if (cell_config.wall_clock_ns) {
        cmos_set_wall_clock(cell_config.wall_clock_ns, cell_config.wall_clock_tsc, guest_time_tsc_hz());
        LOG_VMM("UNO_TIME RTC wall clock %lu s (Unix) from the machine's RTC\n", (unsigned long)(cell_config.wall_clock_ns / 1000000000ull));
    }
#endif
    size_t kernel_size = _guest_kernel_image_end - _guest_kernel_image;
    size_t initrd_size = _guest_initrd_image_end - _guest_initrd_image;
    size_t dsdt_aml_size = _guest_dsdt_aml_end - _guest_dsdt_aml;
    if (!kernel_size || !initrd_size || !dsdt_aml_size) {
        LOG_VMM_ERR("guest image missing (kernel %zu, initrd %zu, DSDT %zu bytes)\n", kernel_size, initrd_size,
                    dsdt_aml_size);
        return false;
    }
    if (!linux_setup_images((uintptr_t)_guest_kernel_image, kernel_size, (uintptr_t)_guest_initrd_image, initrd_size,
                            _guest_dsdt_aml, dsdt_aml_size, GUEST_CMDLINE, &initial_regs, &linux_setup)) {
        LOG_VMM_ERR("Failed to initialise guest images\n");
        return false;
    }
    return fault_register_pio_exception_handler(COM1_PORT, 8, com1_access, NULL);
}

static bool start(void)
{
    LOG_VMM("starting \"%s\": the service VM (%lu MiB), a cell of the VM manager and its uno-ctl client\n",
            microkit_name, cell_config.ram_max >> 20);
    if (cell_config.magic != CELL_MAGIC || cell_config.ram_max == 0) {
        LOG_VMM_ERR("no cell configuration\n");
        return false;
    }
    if (!guest_arch_init() || !uctl_init()) {
        LOG_VMM_ERR("Failed to initialise the guest\n");
        return false;
    }
    if (!guest_start_long_mode(linux_setup.kernel_entry_gpa, linux_setup.pml4_gpa, linux_setup.gdt_gpa,
                               linux_setup.gdt_limit, &initial_regs)) {
        LOG_VMM_ERR("Failed to start guest\n");
        return false;
    }
    LOG_VMM("%s is ready\n", microkit_name);
    return true;
}

static void report_failed(uint64_t why)
{
    microkit_mr_set(0, VMM_REPORT_VMM_FAILED);
    microkit_mr_set(1, why);
    microkit_ppcall(CELL_CH_MANAGER, microkit_msginfo_new(VMM_OP_REPORT, 2));
}

void init(void)
{
    if (!start()) {
        report_failed(0);
    }
}

#if !defined(CONFIG_X86_SVM) && !defined(LIBVMM_VMX_HLT_EXIT)
/* VT-x without HLT exits (as manager/sys/cell_vmm.c): guest timeouts use the VMX-preemption timer, a
 * notification on the timer channel is a leftover and is ignored. With them (libvmm m1v/0001, the
 * stand's tree) libvmm's guest_time_handle_notification() wakes a halted VCPU. */
static bool guest_time_handle_notification(microkit_channel ch)
{
    return ch == CELL_CH_TIMER;
}
#endif

void notified(microkit_channel ch)
{
    if (guest_time_handle_notification(ch)) {
        /* guest timeouts (LAPIC timer, HPET comparators) */
    } else if (ch == CELL_CH_CMD) {
        uctl_manager_signal();
    } else if (ch >= CELL_CH_RING_GROUP && ch < CELL_CH_RING_GROUP + UCTL_RING_GROUPS) {
        uctl_ring_call(ch - CELL_CH_RING_GROUP);
    } else {
        LOG_VMM_ERR("Unexpected channel, ch: 0x%x\n", ch);
    }
}

seL4_Bool fault(microkit_child child, microkit_msginfo msginfo, microkit_msginfo *reply_msginfo)
{
    if (fault_handle(child, msginfo)) {
        *reply_msginfo = microkit_msginfo_new(0, 0);
        return seL4_True;
    }
    report_failed(1);
    return seL4_False;
}
