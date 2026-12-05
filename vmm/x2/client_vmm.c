/*
 * Copyright 2025, UNSW
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * uno-vmm X2: VMM of a Linux guest with several VCPUs on AMD SVM or Intel VT-x, and VCPUs switched
 * on and off while the guest runs (docs/X2_SMP_DESIGN.md; VMX: docs/X2_VMX_SMP_REPORT.md). Derived
 * from v5/client_vmm.c (same devices and memory layout; the VCPU snapshot self-test of V5a is not
 * repeated here). On VMX the system is the X1 one (board x86_64_generic_vtx, our VT-x kernel) and
 * libvmm the X1 tree + x2/patches/libvmm + x2/patches/libvmm-vmx.
 *
 *  - X2_NUM_VCPUS VCPUs exist ("possible"; the system description x2/meta.py creates as many
 *    threads), the guest boots with X2_ONLINE_VCPUS of them (maxcpus= on its command line) and
 *    only those are allowed to start;
 *  - one VMM thread per VCPU (libvmm arch/x86_64/smp.h); the PD's own thread only serves the
 *    channels (devices, timer) and takes the VMM lock in notified();
 *  - "VMM state ports", the test stand's stand-in for the VM manager's SET_VCPUS command:
 *      0x5e0 write: print the VM-exit statistics and the state of every VCPU; 'T' / 'U': start / end
 *                   of a measurement window (kernel entries per guest timer tick, as in V5a:
 *                   scripts/x2/deadline-measure.sh)
 *      0x5e1 write: bit 7 = allow (1) / forbid (0) VCPU number [5:0]; read: started VCPUs
 *      0x5e2 write: "mark": print which VCPU thread took this VM exit and the TSC time since the
 *                   last 0x5e1 command (and when that VCPU got its SIPI and made its first exit)
 *      0x5e4..0x5e7 read: TSC frequency in kHz, for the guest's own time stamps
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <libvmm/arch/x86_64/guest_time.h>
#include <libvmm/arch/x86_64/ioports.h>
#include <libvmm/arch/x86_64/apic.h>
#include <libvmm/arch/x86_64/smp.h>
#include <libvmm/arch/x86_64/svm.h>
#include <libvmm/arch/x86_64/fault.h>
#include <libvmm/arch/x86_64/vcpu.h>
#include <sddf/serial/queue.h>
#include <sddf/serial/config.h>
#include <sddf/blk/queue.h>
#include <sddf/blk/config.h>
#include <sddf/network/queue.h>
#include <sddf/network/config.h>
#include <sddf/network/constants.h>
#include <sddf/timer/config.h>
#include <sddf/util/printf.h>

#if defined(CONFIG_X86_SVM)
#define X2_BACKEND "AMD SVM"
#define x2_exit_stats_print svm_exit_stats_print
#define x2_injected svm_injected
#elif defined(CONFIG_VTX)
#define X2_BACKEND "Intel VT-x"
#define x2_exit_stats_print vmx_exit_stats_print
#define x2_injected vmx_injected
#else
#error "uno-vmm X2 VMM: needs a seL4 kernel with KernelX86SVM (board x86_64_generic_svm) or KernelVTX (x86_64_generic_vtx)"
#endif

#ifdef NETWORK_HW_HAS_CHECKSUM
#define HAVE_CSUM_OFFLOAD (true)
#else
#define HAVE_CSUM_OFFLOAD (false)
#endif

/* Device slots and IOAPIC pins: must match v5/... DSDT (libvmm virtio_pci_dsdt.dsl) */
#define VIRTIO_CONSOLE_PCI_DEVICE_SLOT 3
#define VIRTIO_CONSOLE_PCI_IOAPIC_PIN 9
#define VIRTIO_NET_PCI_DEVICE_SLOT 4
#define VIRTIO_NET_PCI_IOAPIC_PIN 10
#define VIRTIO_BLK_PCI_DEVICE_SLOT 5
#define VIRTIO_BLK_PCI_IOAPIC_PIN 11

#ifndef X2_NUM_VCPUS
#define X2_NUM_VCPUS 4
#endif
#ifndef X2_ONLINE_VCPUS
#define X2_ONLINE_VCPUS X2_NUM_VCPUS
#endif
_Static_assert(X2_NUM_VCPUS >= 1 && X2_NUM_VCPUS <= GUEST_MAX_NUM_VCPUS, "X2_NUM_VCPUS");
_Static_assert(X2_ONLINE_VCPUS >= 1 && X2_ONLINE_VCPUS <= X2_NUM_VCPUS, "X2_ONLINE_VCPUS");

/* Least time between arming a local APIC timer and its interrupt, microseconds; 0 = exact.
 * The stand runs in QEMU TCG, where the guest's 1000 Hz tick on several VCPUs costs more than
 * the emulator can deliver (docs/X2_SMP_DESIGN.md, section 9). On hardware: 0. */
#ifndef X2_TICK_MIN_US
#define X2_TICK_MIN_US 0
#endif

#define X2_STR2(x) #x
#define X2_STR(x) X2_STR2(x)
#if defined(V5_EARLYCON)
/* tsc=reliable: all VCPUs see the same TSC (offset 0), so Linux may skip its 20 ms TSC warp test
 * at every CPU bring-up; that test alone would take most of a 50 ms hotplug budget. */
#define X2_GUEST_CMDLINE_BASE "earlyprintk=serial,ttyS0,115200 keep_bootcon console=hvc0 loglevel=8 tsc=reliable"
#else
#define X2_GUEST_CMDLINE_BASE "console=hvc0 loglevel=7 tsc=reliable"
#endif
/* All X2_NUM_VCPUS are in the MADT; Linux brings up maxcpus= of them and leaves the rest
 * offline, to be started later through /sys/devices/system/cpu/cpuN/online. */
/* debugging switches of the guest kernel (docs/SMP_MULTICORE_REPORT.md 6.1) */
#if defined(X2_NOKASLR)
/* guest RIPs can be looked up in /proc/kallsyms of another boot */
#define X2_GUEST_DBG1 " nokaslr"
#else
#define X2_GUEST_DBG1 ""
#endif
#if defined(X2_NOPTI)
#define X2_GUEST_DBG2 " nopti"
#else
#define X2_GUEST_DBG2 ""
#endif
#if defined(X2_NOPCID)
#define X2_GUEST_DBG3 " nopcid"
#else
#define X2_GUEST_DBG3 ""
#endif
#define X2_GUEST_CMDLINE X2_GUEST_CMDLINE_BASE X2_GUEST_DBG1 X2_GUEST_DBG2 X2_GUEST_DBG3 " maxcpus=" X2_STR(X2_ONLINE_VCPUS)
#define GUEST_RAM_SIZE 0x10000000
#define GUEST_RAM_HVA 0x20000000

/* Matches the DSDT */
#define PCI_MMIO_APERATURE_GPA 0x40000000
#define PCI_MMIO_APERATURE_SIZE 0x80000

#define X2_STATUS_PORT 0x5e0
#define X2_VCPU_CTL_PORT 0x5e1
#define X2_MARK_PORT 0x5e2
#define X2_TSC_KHZ_PORT 0x5e4
#define COM1_PORT 0x3f8

/* Data from sdfgen */
__attribute__((__section__(".serial_client_config"))) serial_client_config_t serial_config;
__attribute__((__section__(".blk_client_config"))) blk_client_config_t blk_config;
__attribute__((__section__(".net_client_config"))) net_client_config_t net_config;
__attribute__((__section__(".vmm_config"))) vmm_config_t vmm_config;
__attribute__((__section__(".timer_client_config"))) timer_client_config_t timer_config;

/* Guest images (package_guest_images.S) */
extern char _guest_kernel_image[];
extern char _guest_kernel_image_end[];
extern char _guest_dsdt_aml[];
extern char _guest_dsdt_aml_end[];
extern char _guest_initrd_image[];
extern char _guest_initrd_image_end[];

/* sDDF data */
serial_queue_handle_t serial_rx_queue;
serial_queue_handle_t serial_tx_queue;
blk_queue_handle_t blk_queue;
net_queue_handle_t net_rx_queue;
net_queue_handle_t net_tx_queue;

/* Bookkeeping structures for virtio devices */
struct virtio_console_device virtio_console;
struct virtio_blk_device virtio_blk;
struct virtio_net_device virtio_net;

static linux_x86_setup_ret_t linux_setup;
static seL4_VCPUContext initial_regs;

/* TSC at the last VCPU control command and what it was */
static uint64_t ctl_tsc;
static uint8_t ctl_cmd;

static uint64_t tsc_to_us(uint64_t tsc)
{
    return tsc * 1000 / (guest_time_tsc_hz() / 1000);
}

#if defined(SVM_DEADLINE)
/* x2/patches/libvmm/0003: kicks for a timeout that was not earlier than the deadline the VCPU had
 * entered with (weak: a libvmm without that patch, X2_LSKIP=x2/0003, has no counter) */
extern uint64_t svm_kicks_saved __attribute__((weak));
#endif

static void print_vcpus(void)
{
    for (size_t v = 0; v < x86_num_vcpus; v++) {
        struct x86_vcpu *c = &x86_vcpus[v];
        LOG_VMM("X2 VCPU %lu: %s%s%s, %lu SIPI starts, %lu VM exits on its thread, %lu kicks\n", v,
                c->allowed ? "allowed" : "forbidden", c->wait_sipi ? ", waiting for SIPI" : ", started",
                c->wait_sipi ? "" : (c->entry->is_on ? ", running" : ", halted"), c->starts, c->exits, c->kicks);
    }
#if defined(SVM_DEADLINE)
    if (&svm_kicks_saved) {
        LOG_VMM("X2 kicks left out: %lu (the VCPU had entered with an earlier deadline)\n", svm_kicks_saved);
    } else {
        LOG_VMM("X2 kicks left out: none (every timeout for a running VCPU kicks it)\n");
    }
#endif
}

#if defined(X2_DIAG_RIP) && defined(CONFIG_X86_SVM)
#if defined(X2_DIAG_INJ) || defined(X2_DIAG_GS) || defined(X2_DIAG_PGD)
#error "one X2_DIAG_* at a time"
#endif
/* Debug (-DX2_DIAG_RIP, docs/SMP_MULTICORE_REPORT.md 6.1): before a VMEnter that follows a notification
 * (no exit was handled since, so nothing should have moved the guest), the RIP passed in must be the RIP
 * in the VMCB. Prints the first mismatches with the last results of that VCPU. */
#define RIP_RING 12
static uint64_t rip_last_info[GUEST_MAX_NUM_VCPUS], rip_bad, rip_checked;
static struct { uint64_t info, reason, rip_out, vmcb_rip; } rip_ring[GUEST_MAX_NUM_VCPUS][RIP_RING];
static uint64_t rip_n[GUEST_MAX_NUM_VCPUS];

void vmm_vcpu_after_enter(size_t v, seL4_Word info, seL4_Word reason, seL4_Word rip_in)
{
    (void)rip_in;
    if (v >= GUEST_MAX_NUM_VCPUS) {
        return;
    }
    rip_last_info[v] = info;
    uint64_t k = rip_n[v]++ % RIP_RING;
    rip_ring[v][k].info = info;
    rip_ring[v][k].reason = reason;
    rip_ring[v][k].rip_out = x86_vcpus[v].entry->rip;
    rip_ring[v][k].vmcb_rip = info == SEL4_VMENTER_RESULT_FAULT ? 0 : svm_vmcb_read(SEL4_SVM_VMCB_RIP);
}

void vmm_vcpu_before_enter(size_t v)
{
    if (v >= GUEST_MAX_NUM_VCPUS || rip_last_info[v] == SEL4_VMENTER_RESULT_FAULT || !rip_n[v]) {
        return;
    }
    uint64_t vmcb_rip = svm_vmcb_read(SEL4_SVM_VMCB_RIP);
    rip_checked++;
    if (vmcb_rip == x86_vcpus[v].entry->rip || rip_bad++ >= 4) {
        return;
    }
    LOG_VMM("DIAG-RIP VCPU %lu: VMEnter after a notification with RIP 0x%lx, the VMCB has 0x%lx (%lu checked); last:\n", v,
            x86_vcpus[v].entry->rip, vmcb_rip, rip_checked);
    uint64_t first = rip_n[v] > RIP_RING ? rip_n[v] - RIP_RING : 0;
    for (uint64_t i = first; i < rip_n[v]; i++) {
        uint64_t k = i % RIP_RING;
        LOG_VMM("DIAG-RIP %lu #%lu %s reason 0x%lx rip out 0x%lx vmcb rip 0x%lx\n", v, i,
                rip_ring[v][k].info == SEL4_VMENTER_RESULT_FAULT ? "FAULT" : "NOTIF", rip_ring[v][k].reason,
                rip_ring[v][k].rip_out, rip_ring[v][k].vmcb_rip);
    }
}
#endif

#if defined(X2_DIAG_PGD) && defined(CONFIG_X86_SVM)
#if defined(X2_DIAG_INJ) || defined(X2_DIAG_GS)
#error "one X2_DIAG_* at a time"
#endif
/* Debug (-DX2_DIAG_PGD, docs/SMP_MULTICORE_REPORT.md 6.1): when a VCPU shuts down (triple fault), look at
 * the page table its CR3 points to: how many PML4 entries are present in the user and kernel halves, and
 * the walk of RIP. A freed and reused PGD (a stale CR3) looks different from a corrupted entry. */
static uint64_t pgd_gpa_ok(uint64_t gpa)
{
    return gpa < GUEST_RAM_SIZE - 8;
}

/* every VCPU: its TR / GDTR / IDTR bases, read every 64th VMEnter (and at a shutdown) */
static uint64_t pgd_tr[GUEST_MAX_NUM_VCPUS], pgd_gdtr[GUEST_MAX_NUM_VCPUS], pgd_idtr[GUEST_MAX_NUM_VCPUS];
static uint64_t pgd_cnt[GUEST_MAX_NUM_VCPUS];

static void pgd_sample(size_t v)
{
    pgd_tr[v] = svm_vmcb_read(SEL4_SVM_VMCB_SEG_BASE(SEL4_SVM_SEG_TR));
    pgd_gdtr[v] = svm_vmcb_read(SEL4_SVM_VMCB_SEG_BASE(SEL4_SVM_SEG_GDTR));
    pgd_idtr[v] = svm_vmcb_read(SEL4_SVM_VMCB_SEG_BASE(SEL4_SVM_SEG_IDTR));
}

void vmm_vcpu_after_enter(size_t v, seL4_Word info, seL4_Word reason, seL4_Word rip_in)
{
    (void)rip_in;
    if (v < GUEST_MAX_NUM_VCPUS && (pgd_cnt[v]++ & 63) == 0) {
        pgd_sample(v);
    }
    if (info != SEL4_VMENTER_RESULT_FAULT || reason != SEL4_SVM_EXIT_SHUTDOWN) {
        return;
    }
    pgd_sample(v);
    for (size_t i = 0; i < x86_num_vcpus && i < GUEST_MAX_NUM_VCPUS; i++) {
        LOG_VMM("DIAG-PGD VCPU %lu (sample %lu): TR base 0x%lx GDTR base 0x%lx IDTR base 0x%lx\n", i, pgd_cnt[i],
                pgd_tr[i], pgd_gdtr[i], pgd_idtr[i]);
    }
    LOG_VMM("DIAG-PGD VCPU %lu: CR2 0x%lx, TR selector 0x%lx, GS 0x%lx KGS 0x%lx, CR3 (full) 0x%lx\n", v,
            svm_vmcb_read(SEL4_SVM_VMCB_CR2), svm_vmcb_read(SEL4_SVM_VMCB_SEG_SELECTOR(SEL4_SVM_SEG_TR)),
            svm_vmcb_read(SEL4_SVM_VMCB_SEG_BASE(SEL4_SVM_SEG_GS)), svm_vmcb_read(SEL4_SVM_VMCB_KERNEL_GS_BASE),
            svm_vmcb_read(SEL4_SVM_VMCB_CR3));
    uint64_t cr3 = svm_vmcb_read(SEL4_SVM_VMCB_CR3) & 0x000ffffffffff000ul;
    uint64_t rip = x86_vcpus[v].entry->rip;
    if (!pgd_gpa_ok(cr3)) {
        LOG_VMM("DIAG-PGD VCPU %lu: CR3 0x%lx outside guest RAM\n", v, cr3);
        return;
    }
    uint64_t *pml4 = (uint64_t *)(GUEST_RAM_HVA + cr3);
    int user = 0, kern = 0;
    for (int i = 0; i < 512; i++) {
        if (pml4[i] & 1) {
            if (i < 256) {
                user++;
            } else {
                kern++;
            }
        }
    }
    LOG_VMM("DIAG-PGD VCPU %lu: CR3 0x%lx: %d user and %d kernel PML4 entries present; PML4[508] (cpu_entry_area) = 0x%lx, "
            "[511] = 0x%lx; walk of RIP 0x%lx:\n", v, cr3, user, kern, pml4[508], pml4[511], rip);
    uint64_t table = cr3;
    for (int level = 3; level >= 0; level--) {
        int idx = (rip >> (12 + 9 * level)) & 0x1ff;
        uint64_t e = ((uint64_t *)(GUEST_RAM_HVA + table))[idx];
        LOG_VMM("DIAG-PGD   level %d [%d] = 0x%lx\n", level + 1, idx, e);
        if (!(e & 1) || (level > 0 && (e & 0x80)) || !pgd_gpa_ok(e & 0x000ffffffffff000ul)) {
            break;
        }
        table = e & 0x000ffffffffff000ul;
    }
}
#endif

#if defined(X2_DIAG_INJ) && defined(CONFIG_X86_SVM)
/* Debug (-DX2_DIAG_INJ, docs/SMP_MULTICORE_REPORT.md 6.1): right before every VMEnter that injects an
 * external interrupt, read the guest's RFLAGS and interrupt shadow from the VMCB: the guest must be able
 * to take it (IF = 1, no shadow). Prints the first violations with the exits that led there. */
#define INJ_RING 16
struct inj_rec {
    uint64_t n, info, reason, rip;
};
static struct inj_rec inj_ring[GUEST_MAX_NUM_VCPUS][INJ_RING];
static uint64_t inj_n[GUEST_MAX_NUM_VCPUS], inj_bad;

void vmm_vcpu_after_enter(size_t v, seL4_Word info, seL4_Word reason, seL4_Word rip_in)
{
    if (v >= GUEST_MAX_NUM_VCPUS) {
        return;
    }
    struct inj_rec *r = &inj_ring[v][inj_n[v] % INJ_RING];
    r->n = inj_n[v]++;
    r->info = info;
    r->reason = reason;
    r->rip = x86_vcpus[v].entry->rip;
    (void)rip_in;
}

void vmm_vcpu_before_enter(size_t v)
{
    uint64_t ev = x86_vcpus[v].entry->irq_info;
    if (!(ev & SEL4_SVM_EVENT_VALID) || (ev & (7u << 8)) != SEL4_SVM_EVENT_TYPE_INTR || v >= GUEST_MAX_NUM_VCPUS) {
        return;
    }
    uint64_t rflags = svm_vmcb_read(SEL4_SVM_VMCB_RFLAGS);
    uint64_t shadow = svm_vmcb_read(SEL4_SVM_VMCB_INT_STATE) & 1;
    if ((rflags & BIT(9)) && !shadow) {
        return;
    }
    if (inj_bad++ >= 4) {
        return;
    }
    LOG_VMM("DIAG-INJ VCPU %lu: VMEnter injects vector 0x%lx at RIP 0x%lx with RFLAGS 0x%lx, shadow %lu; exits before:\n", v,
            ev & 0xff, x86_vcpus[v].entry->rip, rflags, shadow);
    uint64_t first = inj_n[v] > INJ_RING ? inj_n[v] - INJ_RING : 0;
    for (uint64_t i = first; i < inj_n[v]; i++) {
        struct inj_rec *q = &inj_ring[v][i % INJ_RING];
        LOG_VMM("DIAG-INJ %lu #%lu %s reason 0x%lx rip 0x%lx\n", v, q->n,
                q->info == SEL4_VMENTER_RESULT_FAULT ? "FAULT" : "NOTIF", q->reason, q->rip);
    }
}
#endif

#if defined(X2_DIAG_GS) && defined(CONFIG_X86_SVM)
/* Debug (-DX2_DIAG_GS, docs/SMP_MULTICORE_REPORT.md 6.1): after every VMEnter of every VCPU thread read
 * the guest's CPL, RIP, CR3, GS base and KERNEL_GS_BASE from the VMCB. Once Linux runs, exactly one of
 * GS base / KERNEL_GS_BASE is a kernel address (bit 63) at any time (swapgs swaps them). When both are
 * on the same side, print the last DIAG_RING records of that VCPU and stop checking it. */
#define DIAG_RING 24
struct diag_rec {
    uint64_t n, info, reason, rip_in, rip, cpl, cr3, gs, kgs, tsc;
};
static struct diag_rec diag_ring[GUEST_MAX_NUM_VCPUS][DIAG_RING];
static uint64_t diag_n[GUEST_MAX_NUM_VCPUS];
static bool diag_armed[GUEST_MAX_NUM_VCPUS], diag_done[GUEST_MAX_NUM_VCPUS];

void vmm_vcpu_after_enter(size_t v, seL4_Word info, seL4_Word reason, seL4_Word rip_in)
{
    if (v >= GUEST_MAX_NUM_VCPUS || diag_done[v]) {
        return;
    }
    struct diag_rec *r = &diag_ring[v][diag_n[v] % DIAG_RING];
    r->n = diag_n[v]++;
    r->info = info;
    r->reason = reason;
    r->rip_in = rip_in;
    r->rip = x86_vcpus[v].entry->rip;
    r->cpl = 0;
    r->cr3 = 0;
    r->gs = svm_vmcb_read(SEL4_SVM_VMCB_SEG_BASE(SEL4_SVM_SEG_GS));
    r->kgs = svm_vmcb_read(SEL4_SVM_VMCB_KERNEL_GS_BASE);
    r->tsc = guest_time_tsc_now();
    bool split = (r->gs >> 63) != (r->kgs >> 63);
    if (!diag_armed[v]) {
        diag_armed[v] = split;
        return;
    }
    if (split) {
        return;
    }
    diag_done[v] = true;
    r->cpl = svm_vmcb_read(SEL4_SVM_VMCB_CPL);
    r->cr3 = svm_vmcb_read(SEL4_SVM_VMCB_CR3);
    LOG_VMM("DIAG-GS VCPU %lu: GS base 0x%lx and KERNEL_GS_BASE 0x%lx on the same side at record %lu; last records:\n",
            v, r->gs, r->kgs, r->n);
    uint64_t first = diag_n[v] > DIAG_RING ? diag_n[v] - DIAG_RING : 0;
    for (uint64_t i = first; i < diag_n[v]; i++) {
        struct diag_rec *q = &diag_ring[v][i % DIAG_RING];
        LOG_VMM("DIAG-GS %lu #%lu %s reason 0x%lx rip_in 0x%lx rip 0x%lx cpl %lu cr3 0x%lx gs 0x%lx kgs 0x%lx tsc %lu\n", v,
                q->n, q->info == SEL4_VMENTER_RESULT_FAULT ? "FAULT" : "NOTIF", q->reason, q->rip_in, q->rip, q->cpl,
                q->cr3, q->gs, q->kgs, q->tsc);
    }
}
#endif

#if defined(X2_HEARTBEAT)
/* Debug (-DX2_HEARTBEAT): every ~2 s of TSC print where every VCPU is and what its local APIC
 * holds. Runs on whichever thread serviced the guest timeouts, with the VMM lock held. */
static void heartbeat(size_t cookie)
{
    for (size_t v = 0; v < x86_num_vcpus; v++) {
        struct x86_vcpu *c = &x86_vcpus[v];
        LOG_VMM("hb VCPU %lu: on %d wait_sipi %d exits %lu kicks %lu rip 0x%lx icpt 0x%lx ev 0x%lx | TPR 0x%x SVR 0x%x "
                "LVTT 0x%x ICNT 0x%x LDR 0x%x IRR", v, (int)c->entry->is_on, c->wait_sipi, c->exits, c->kicks,
                c->entry->rip, c->entry->prim_proc_ctl, c->entry->irq_info, lapic_read_reg_of(v, REG_LAPIC_TPR),
                lapic_read_reg_of(v, REG_LAPIC_SVR), lapic_read_reg_of(v, REG_LAPIC_TIMER),
                lapic_read_reg_of(v, REG_LAPIC_INIT_CNT), lapic_read_reg_of(v, REG_LAPIC_LDR));
        for (int i = 7; i >= 1; i--) {
            printf(" %08x", lapic_read_reg_of(v, REG_LAPIC_IRR_0 + i * 0x10));
        }
        printf(" ISR");
        for (int i = 7; i >= 1; i--) {
            printf(" %08x", lapic_read_reg_of(v, REG_LAPIC_ISR_0 + i * 0x10));
        }
        printf("\n");
    }
    x2_exit_stats_print();
#if !defined(CONFIG_X86_SVM)
    LOG_VMM("hb timer driver: %lu arms, %lu notifications; heartbeat on the thread of VCPU %u\n", vmx_driver_arms,
            vmx_timer_ntfns, vmm_vcpu_self());
#endif
#if defined(DEBUG_SMP_RING)
    extern void vmm_smp_ring_print(size_t v);
    for (size_t v = 0; v < x86_num_vcpus; v++) {
        vmm_smp_ring_print(v);
    }
#endif
#if defined(CONFIG_DEBUG_BUILD) && defined(X2_HEARTBEAT_SCHED)
    seL4_DebugDumpScheduler();
#endif
    guest_time_request_timeout(2 * guest_time_tsc_hz(), heartbeat, 0);
}
#endif

/* Measurement window (test hook, as v5/client_vmm.c): counters at its start ('T') and end ('U');
 * scripts compute the differences. Guest timer ticks are the injected interrupts of vector 0xec
 * (Linux's local APIC timer) on all VCPUs; notifications: those of the timer channel. */
static uint64_t timer_ntfns;
#if defined(CONFIG_X86_SVM)
extern uint64_t svm_injected[256];
#endif
#if defined(SVM_DEADLINE)
extern uint64_t svm_deadline_exits, svm_driver_arms;
#endif
static void tick_window(bool begin)
{
    uint64_t dl_exits = 0, arms = 0;
#if defined(SVM_DEADLINE)
    dl_exits = svm_deadline_exits;
    arms = svm_driver_arms;
#elif !defined(CONFIG_X86_SVM)
    /* VMX: every running VCPU has its own preemption timer ("deadline mode" 2) */
    arms = vmx_driver_arms;
#endif
    LOG_VMM("TICK_WINDOW %s tsc %lu timer_irqs %lu deadline_exits %lu timer_ntfns %lu driver_arms %lu deadline_mode %d\n",
            begin ? "begin" : "end", guest_time_tsc_now(), x2_injected[0xec], dl_exits, timer_ntfns, arms,
#if defined(SVM_DEADLINE)
            1
#elif !defined(CONFIG_X86_SVM)
            2
#else
            0
#endif
           );
    x2_exit_stats_print();
    print_vcpus();
#if defined(CONFIG_DEBUG_BUILD)
    seL4_DebugDumpScheduler();
#endif
}

static bool status_port_access(size_t vcpu_id, uint16_t port_offset, size_t qualification, seL4_VCPUContext *vctx,
                               void *cookie)
{
    if (pio_fault_is_write(qualification)) {
        uint32_t v = 0;
        pio_get_write_data(qualification, vctx, &v);
        if ((v & 0xff) == 'T' || (v & 0xff) == 'U') {
            tick_window((v & 0xff) == 'T');
            return true;
        }
        x2_exit_stats_print();
        print_vcpus();
    } else {
        pio_emulate_read(qualification, vctx, 0x5e);
    }
    return true;
}

static bool vcpu_ctl_port_access(size_t vcpu_id, uint16_t port_offset, size_t qualification, seL4_VCPUContext *vctx,
                                 void *cookie)
{
    if (pio_fault_is_write(qualification)) {
        uint32_t v = 0;
        pio_get_write_data(qualification, vctx, &v);
        size_t n = v & 0x3f;
        bool allow = v & 0x80;
        /* Nothing is printed on the way up: the time to the guest's mark is being measured. */
        bool was_started = vmm_vcpu_is_started(n);
        bool was_halted = was_started && !x86_vcpus[n].entry->is_on;
        ctl_tsc = guest_time_tsc_now();
        ctl_cmd = v;
        if (!vmm_vcpu_set_allowed(n, allow)) {
            LOG_VMM_ERR("X2 CTL: VCPU %lu cannot be %s\n", n, allow ? "allowed" : "forbidden");
        } else if (!allow) {
            LOG_VMM("X2 CTL forbid VCPU %lu: it was %s\n", n,
                    !was_started ? "not started" : was_halted ? "started and halted (parked by the guest)"
                    : "RUNNING (taken away by force)");
        }
    } else {
        uint32_t started = 0;
        for (size_t v = 0; v < x86_num_vcpus; v++) {
            started += vmm_vcpu_is_started(v);
        }
        pio_emulate_read(qualification, vctx, started);
    }
    return true;
}

static bool mark_port_access(size_t vcpu_id, uint16_t port_offset, size_t qualification, seL4_VCPUContext *vctx,
                             void *cookie)
{
    if (pio_fault_is_write(qualification)) {
        uint64_t now = guest_time_tsc_now();
        uint32_t v = 0;
        pio_get_write_data(qualification, vctx, &v);
        size_t self = vmm_vcpu_self();
        struct x86_vcpu *c = &x86_vcpus[self];
        LOG_VMM("X2 MARK 0x%02x on the thread of VCPU %lu: %lu us after control command 0x%02x "
                "(SIPI accepted at +%lu us, first VM exit of the VCPU at +%lu us); %s, not hardware\n",
                v & 0xff, self, tsc_to_us(now - ctl_tsc), ctl_cmd,
                c->tsc_sipi >= ctl_tsc ? tsc_to_us(c->tsc_sipi - ctl_tsc) : 0,
                c->tsc_first_exit >= ctl_tsc ? tsc_to_us(c->tsc_first_exit - ctl_tsc) : 0,
#if defined(CONFIG_X86_SVM)
                "TCG emulation"
#else
                hypervisor_present() ? "nested KVM" : "BARE METAL - check"
#endif
                );
    } else {
        pio_emulate_read(qualification, vctx, 0);
    }
    return true;
}

static bool tsc_khz_port_access(size_t vcpu_id, uint16_t port_offset, size_t qualification, seL4_VCPUContext *vctx,
                                void *cookie)
{
    if (!pio_fault_is_write(qualification)) {
        uint32_t khz = guest_time_tsc_hz() / 1000;
        pio_emulate_read(qualification, vctx, (khz >> (8 * port_offset)) & 0xff);
    }
    return true;
}

#if defined(V5_EARLYCON)
/* Just enough of a 16550 for Linux's earlyprintk=serial: THR writes are printed, LSR says
 * "transmitter empty". Debug kernels only (seL4_DebugPutChar). */
static bool com1_access(size_t vcpu_id, uint16_t port_offset, size_t qualification, seL4_VCPUContext *vctx,
                        void *cookie)
{
    static uint8_t lcr;
    if (pio_fault_is_write(qualification)) {
        uint32_t v;
        pio_get_write_data(qualification, vctx, &v);
        if (port_offset == 0 && !(lcr & 0x80)) {
            microkit_dbg_putc(v & 0xff);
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
#endif

static bool guest_arch_init(void)
{
    assert(timer_config_check_magic(&timer_config));

    arch_guest_init_t args = {
        .num_vcpus = X2_NUM_VCPUS,
        .bsp = true,
        .timer_ch = timer_config.driver_id,
        .num_guest_ram_regions = 1,
        .guest_ram_regions = { (struct guest_ram_region) {
            .gpa_start = LOW_RAM_START_GPA, .size = GUEST_RAM_SIZE, .vmm_vaddr = (void *)GUEST_RAM_HVA },
        },
        .pci_init = (struct guest_pci_init) {
            .ecam_gpa = 0,
            .ecam_size = 0,
            .mmio_aperature_gpa = PCI_MMIO_APERATURE_GPA,
            .mmio_aperature_size = PCI_MMIO_APERATURE_SIZE,
        },
    };
    if (!guest_init(args)) {
        LOG_VMM_ERR("Failed to initialise VMM\n");
        return false;
    }

    size_t kernel_size = _guest_kernel_image_end - _guest_kernel_image;
    size_t initrd_size = _guest_initrd_image_end - _guest_initrd_image;
    size_t dsdt_aml_size = _guest_dsdt_aml_end - _guest_dsdt_aml;
    if (!kernel_size || !initrd_size || !dsdt_aml_size) {
        LOG_VMM_ERR("guest image missing (kernel %zu, initrd %zu, DSDT %zu bytes)\n", kernel_size, initrd_size,
                    dsdt_aml_size);
        return false;
    }

    if (!linux_setup_images((uintptr_t)_guest_kernel_image, kernel_size, (uintptr_t)_guest_initrd_image, initrd_size,
                            _guest_dsdt_aml, dsdt_aml_size, X2_GUEST_CMDLINE, &initial_regs, &linux_setup)) {
        LOG_VMM_ERR("Failed to initialise guest images\n");
        return false;
    }

#if defined(X2_HEARTBEAT)
    guest_time_request_timeout(2 * guest_time_tsc_hz(), heartbeat, 0);
#endif
#if X2_TICK_MIN_US > 0
    /* QEMU TCG only: see lapic_timer_set_min_delay() and docs/X2_SMP_DESIGN.md, section 9 */
    lapic_timer_set_min_delay(guest_time_tsc_hz() / 1000000 * X2_TICK_MIN_US);
    LOG_VMM("EMULATION AID: local APIC timers fire at most every %d us (X2_TICK_MIN_US); not for hardware\n",
            X2_TICK_MIN_US);
#endif
#if !defined(CONFIG_X86_SVM) && defined(X2_NO_HLT_EXIT)
    /* VMX, a host core per VCPU thread: the guest's HLT stays in the guest (vcpu.h) and nothing
     * goes to the timer driver */
    vmx_hlt_exit = false;
    LOG_VMM("HLT stays in the guest (no HLT exits)\n");
#endif
#if !defined(CONFIG_X86_SVM) && defined(X2_PAUSE_YIELD)
    /* VMX, VCPU threads sharing a host core: a spinning VCPU yields (PAUSE exits, vcpu.h) */
    vmx_pause_yield = true;
    LOG_VMM("PAUSE exits and yields the host core (VCPU threads share it)\n");
#endif
    /* Only the VCPUs the guest boots with may start; the others wait for the control port. */
    for (size_t v = X2_ONLINE_VCPUS; v < X2_NUM_VCPUS; v++) {
        x86_vcpus[v].allowed = false;
    }
    if (!fault_register_pio_exception_handler(X2_STATUS_PORT, 1, status_port_access, NULL) ||
        !fault_register_pio_exception_handler(X2_VCPU_CTL_PORT, 1, vcpu_ctl_port_access, NULL) ||
        !fault_register_pio_exception_handler(X2_MARK_PORT, 1, mark_port_access, NULL) ||
        !fault_register_pio_exception_handler(X2_TSC_KHZ_PORT, 4, tsc_khz_port_access, NULL)) {
        return false;
    }
#if defined(V5_EARLYCON)
    if (!fault_register_pio_exception_handler(COM1_PORT, 8, com1_access, NULL)) {
        return false;
    }
#endif
    return true;
}

static bool virtio_arch_init(void)
{
    if (!virtio_pci_console_init(&virtio_console, 0, VIRTIO_CONSOLE_PCI_DEVICE_SLOT,
                                 X86_IOAPIC_IRQ_ROUTE(0, VIRTIO_CONSOLE_PCI_IOAPIC_PIN), &serial_rx_queue,
                                 &serial_tx_queue, serial_config.tx.id, serial_config.rx.id)) {
        LOG_VMM_ERR("Failed to initialise virtIO PCI Console device\n");
        return false;
    }

    blk_storage_info_t *storage_info = blk_config.virt.storage_info.vaddr;
    if (!virtio_pci_blk_init(&virtio_blk, 0, VIRTIO_BLK_PCI_DEVICE_SLOT,
                             X86_IOAPIC_IRQ_ROUTE(0, VIRTIO_BLK_PCI_IOAPIC_PIN), (uintptr_t)blk_config.data.vaddr,
                             blk_config.data.size, storage_info, &blk_queue, blk_config.virt.num_buffers,
                             blk_config.virt.id)) {
        LOG_VMM_ERR("Failed to initialise virtIO PCI Block device\n");
        return false;
    }

    if (!virtio_pci_net_init(&virtio_net, 0, VIRTIO_NET_PCI_DEVICE_SLOT,
                             X86_IOAPIC_IRQ_ROUTE(0, VIRTIO_NET_PCI_IOAPIC_PIN), &net_rx_queue, &net_tx_queue,
                             (uintptr_t)net_config.rx_data.vaddr, (uintptr_t)net_config.tx_data.vaddr, net_config.rx.id,
                             net_config.tx.id, net_config.mac_addr.addr, HAVE_CSUM_OFFLOAD)) {
        LOG_VMM_ERR("Failed to initialise virtIO PCI Network device\n");
        return false;
    }
    return true;
}

void init(void)
{
    assert(serial_config_check_magic(&serial_config));
    assert(blk_config_check_magic(&blk_config));
    assert(vmm_config_check_magic(&vmm_config));
    assert(net_config_check_magic(&net_config));

    LOG_VMM("starting \"%s\" (" X2_BACKEND "%s, %d VCPUs, %d online at boot)\n", microkit_name,
#if defined(CONFIG_X86_SVM)
            "",
#else
            hypervisor_present() ? ", under a hypervisor: nested, NOT hardware" : ", bare metal",
#endif
            X2_NUM_VCPUS, X2_ONLINE_VCPUS);

    if (!guest_arch_init()) {
        LOG_VMM_ERR("Failed to initialise guest\n");
        return;
    }

    blk_queue_init(&blk_queue, blk_config.virt.req_queue.vaddr, blk_config.virt.resp_queue.vaddr,
                   blk_config.virt.num_buffers);
    /* Busy wait until blk device is ready */
    blk_storage_info_t *storage_info = blk_config.virt.storage_info.vaddr;
    while (!blk_storage_is_ready(storage_info));

    serial_queue_init(&serial_rx_queue, serial_config.rx.queue.vaddr, serial_config.rx.data.size,
                      serial_config.rx.data.vaddr);
    serial_queue_init(&serial_tx_queue, serial_config.tx.queue.vaddr, serial_config.tx.data.size,
                      serial_config.tx.data.vaddr);

    net_queue_init(&net_rx_queue, net_config.rx.free_queue.vaddr, net_config.rx.active_queue.vaddr,
                   net_config.rx.num_buffers);
    net_queue_init(&net_tx_queue, net_config.tx.free_queue.vaddr, net_config.tx.active_queue.vaddr,
                   net_config.tx.num_buffers);
    net_buffers_init(&net_tx_queue, 0);

    if (!virtio_arch_init()) {
        LOG_VMM_ERR("Failed to initialise virtIO devices\n");
        return;
    }

    if (!guest_start_long_mode(linux_setup.kernel_entry_gpa, linux_setup.pml4_gpa, linux_setup.gdt_gpa,
                               linux_setup.gdt_limit, &initial_regs)) {
        LOG_VMM_ERR("Failed to start guest\n");
        return;
    }
    LOG_VMM("%s is ready\n", microkit_name);
}

/* With several VCPUs this thread enters no guest: it serves the channels, and whatever must
 * reach a VCPU (an interrupt in its local APIC) is left for that VCPU's thread. */
void notified(microkit_channel ch)
{
    vmm_lock();
    if (guest_time_handle_notification(ch)) {
        /* guest timeouts (LAPIC timers of all VCPUs, HPET comparators) */
        timer_ntfns++;
    } else if (ch == serial_config.rx.id) {
        virtio_console_queue_notify(&virtio_console);
    } else if (ch == serial_config.tx.id || ch == net_config.tx.id) {
        /* Nothing to do */
    } else if (ch == blk_config.virt.id) {
        virtio_blk_handle_resp(&virtio_blk);
    } else if (ch == net_config.rx.id) {
        virtio_net_handle_rx(&virtio_net);
    } else {
        LOG_VMM_ERR("Unexpected channel, ch: 0x%x\n", ch);
    }
    vmm_unlock();
}

/* Only with one VCPU (X2_NUM_VCPUS=1): then the VCPU is bound to this thread, as in V5a. */
seL4_Bool fault(microkit_child child, microkit_msginfo msginfo, microkit_msginfo *reply_msginfo)
{
    x86_vcpus[0].exits++;
    bool success = fault_handle(child, msginfo);
    if (success) {
        *reply_msginfo = microkit_msginfo_new(0, 0);
        return seL4_True;
    }
    return seL4_False;
}
