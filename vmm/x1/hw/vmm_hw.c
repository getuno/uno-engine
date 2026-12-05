/*
 * Copyright 2025, UNSW
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * uno-vmm X1 for hardware: "X1 without host devices". A VMM with one Linux guest on Intel VT-x
 * that needs nothing from the host but memory: no sDDF driver, no host interrupt of any kind
 * (the test server has two IOAPICs and our kernel knows one: IOAPIC interrupts are out), no UART
 * (nobody can read the server's), no disk and no network. Derived from x1/client_vmm.c.
 *
 *  - Output: the screen. A text console on the EFI framebuffer (fb/fbcon.c); the framebuffer is
 *    a memory region at a fixed physical address in the system description (x1/hw/meta_hw.py).
 *    With a debug kernel everything also goes to the kernel's debug console (fb/uno_out.h).
 *  - TSC frequency: measured against the host's HPET main counter, read directly (memory mapped,
 *    no interrupt). get_host_tsc_hz() below replaces libvmm's (tsc.c), which needs a timer driver.
 *  - Guest console: a minimal COM1 (16550) emulated here; the guest kernel prints to it with
 *    earlyprintk, the bytes go to the screen. No input: the guest tests itself
 *    (x1/hw/guest_selftest in the initrd) and reports with "X1T ..." lines, which this VMM reads.
 *  - Guest timeouts: the VMX preemption timer (libvmm), as in X1. The VMM keeps a one-second
 *    timeout of its own: a heartbeat on the screen and a limit for a guest that hangs.
 *  - Ten guests in one boot of seL4: the system has X1HW_RUNS VMMs, each with its own VM and
 *    VCPU and sharing one guest RAM region. They run strictly one after another; a VMM that has
 *    seen its guest pass notifies the next one. The first failure stops the test and stays on
 *    the screen. The last line of the header is the verdict in double-size characters:
 *    "X1 HW PASS 10/10" or "X1 HW FAIL r<run> <what>".
 *  - X1HW_VCPUS > 1 (uno-vmm X2 on VT-x, docs/X2_VMX_SMP_REPORT.md): every guest has that many
 *    VCPUs, one VMM thread each (libvmm smp.h; libvmm with x2/patches/libvmm-vmx, Microkit tool
 *    of X2), each VCPU thread on a host core of its own (x1/hw/meta_hw.py --vcpu-cpus). The guest's
 *    HLT stays in the guest and the VMX-preemption timer ends it, as with one VCPU: there is no
 *    timer driver (no host interrupts). The guest's self-test adds three checks: the number of
 *    CPUs, a load test with checksums on every CPU, timer and IPI interrupts on every CPU. A run
 *    ends by stopping every VCPU; the next VMM starts only when all of them have stopped.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <libvmm/arch/x86_64/guest_time.h>
#include <libvmm/arch/x86_64/ioports.h>
#include <libvmm/arch/x86_64/fault.h>
#include <libvmm/arch/x86_64/tsc.h>
#include <libvmm/arch/x86_64/vcpu.h>
#include <libvmm/arch/x86_64/vmcs.h>
#include <sel4/arch/vmenter.h>
#include <sddf/util/printf.h>
#include "x1hw.h"
#ifndef X1HW_VCPUS
#define X1HW_VCPUS 1
#endif
#if X1HW_VCPUS > 1
#include <libvmm/arch/x86_64/smp.h>
#if X1HW_DEBUG
#error "x1/hw with several VCPUs: the diagnostic build (x1dbg) has one VCPU only"
#endif
#endif
#include "../../fb/uno_out.h"

#if !defined(CONFIG_VTX) || defined(CONFIG_X86_SVM)
#error "uno-vmm X1 VMM: needs a seL4 kernel with KernelVTX and without KernelX86SVM (board x86_64_generic_vtx)"
#endif

/* Build configuration (x1hw.mk) */
#ifndef X1HW_RUNS
#define X1HW_RUNS 10
#endif
#ifndef X1HW_FB_WIDTH
#define X1HW_FB_WIDTH 1024
#define X1HW_FB_HEIGHT 768
#define X1HW_FB_PITCH 4096
#endif
#ifndef X1HW_RUN_TIMEOUT_S
#define X1HW_RUN_TIMEOUT_S 120 /* one guest, from VMM start to "X1T END" */
#endif
#ifndef X1HW_TSC_HZ_FALLBACK
/* Used only if the host HPET does not answer, so that the guest still runs and shows what else
 * works; the run then fails with "no-hpet" (its timer check needs the HPET). 0: do not run. */
#define X1HW_TSC_HZ_FALLBACK 0
#endif
/* What the first boot on hardware taught (docs/X1_G1_HW.md, 09.10); each can be switched off by the build.
 * X1HW_FIX_CR0_CD: the guest does not own CR0.CD and CR0.NW (see hw_guest_start()). The kernel does the
 *   same by itself since kernel-patches/vtx/0007; this stays for a kernel without it.
 * X1HW_PTIMER_MIN_US: the guest is never entered with an expired VMX preemption timer: one that libvmm
 *   armed with 0 is raised to this (0: no limit).
 * X1HW_PTIMER_MIN_NEAR: 1: a timer that is not expired but shorter than the minimum is raised too, as in
 *   the first fix of 09.10; 0 (default): it is left alone (it ends with a timer exit that consumes the
 *   deadline, so the guest cannot be stuck on it, and raising it only delivers the deadline late).
 * X1HW_TIMER_DUE_AT_EXIT: 1 (default): a deadline that is already due is delivered with the VM exit being
 *   handled (x1/patches/libvmm/0006); 0: only by a timer exit of its own, as before.
 * X1HW_LIVELOCK_EXITS: this many timer exits in a row at one RIP with interrupts off: "livelock" (0: no check). */
#ifndef X1HW_FIX_CR0_CD
#define X1HW_FIX_CR0_CD 1
#endif
#ifndef X1HW_PTIMER_MIN_US
#define X1HW_PTIMER_MIN_US 50
#endif
#ifndef X1HW_PTIMER_MIN_NEAR
#define X1HW_PTIMER_MIN_NEAR 0
#endif
#ifndef X1HW_TIMER_DUE_AT_EXIT
#define X1HW_TIMER_DUE_AT_EXIT 1
#endif
#ifndef X1HW_LIVELOCK_EXITS
#define X1HW_LIVELOCK_EXITS 5000
#endif
/* What guest_selftest reports: this many "X1T OK" lines, then "X1T END" (several VCPUs: + cpus,
 * smp-load, smp-irq). */
#define X1HW_GUEST_CHECKS (5 + (X1HW_VCPUS > 1 ? 3 : 0))
#define X1HW_STR2(x) #x
#define X1HW_STR(x) X1HW_STR2(x)
/* The guest's "sleep 5" between the SLEEP0 and SLEEP1 marks, by the host HPET, in microseconds.
 * The marks pass through /dev/kmsg and two process starts: late is normal, early is not. */
#define X1HW_SLEEP_MIN_US 4950000
#define X1HW_SLEEP_MAX_US 5600000

/* loglevel=4: errors and worse on the screen, not the whole boot log (64 columns; on hardware
 * every scrolled row is a redraw of uncached device memory). It stands BEFORE earlyprintk: early
 * parameters are handled in command-line order, and the console replays the log from the start
 * at the level known when it is registered (with loglevel after it, every guest printed some
 * forty lines of early boot log). printk.devkmsg=on: the self-test writes its report to
 * /dev/kmsg, which is rate limited by default. tsc=nowatchdog: as in X1 (the guest's HPET is
 * emulated from the TSC). */
#ifndef X1HW_DEBUG
#define X1HW_DEBUG 0
#endif
#if X1HW_DEBUG
/* The diagnostic build (x1dbg.h): the whole boot log, the kernel's APIC set-up in detail, and
 * no KASLR, so that a guest RIP on the status panel can be looked up in System.map. */
#define X1HW_GUEST_CMDLINE \
    "loglevel=8 ignore_loglevel printk.time=0 printk.devkmsg=on earlyprintk=serial,ttyS0,115200 keep_bootcon " \
    "tsc=nowatchdog apic=debug nokaslr"
#elif X1HW_VCPUS > 1
/* x1t.cpus: how many CPUs the guest's self-test expects (it reads /proc/cmdline) */
#define X1HW_GUEST_CMDLINE \
    "loglevel=4 printk.time=0 printk.devkmsg=on earlyprintk=serial,ttyS0,115200 keep_bootcon tsc=nowatchdog " \
    "x1t.cpus=" X1HW_STR(X1HW_VCPUS)
#else
#define X1HW_GUEST_CMDLINE \
    "loglevel=4 printk.time=0 printk.devkmsg=on earlyprintk=serial,ttyS0,115200 keep_bootcon tsc=nowatchdog"
#endif

#define PCI_MMIO_APERATURE_GPA 0x40000000
#define PCI_MMIO_APERATURE_SIZE 0x80000
#define COM1_PORT 0x3f8

static struct x1hw_state *const st = (struct x1hw_state *)X1HW_STATE_VADDR;
static const struct x1hw_images *const img = (const struct x1hw_images *)X1HW_IMAGES_VADDR;

static unsigned my_run;      /* which of the X1HW_RUNS guests is ours, from 0 */
static bool started;
static bool nested;          /* CPUID says we are under a hypervisor: a rehearsal, not hardware */

static linux_x86_setup_ret_t linux_setup;
static seL4_VCPUContext initial_regs;

/* ---------- output: screen (+ kernel debug console) ---------- */

static void dbg_c(char c)
{
    microkit_dbg_putc(c);
}
static struct uno_out out = {.uart = dbg_c, .screen = 0, .mask = UNO_OUT_ALL};

static bool has(const char *s, const char *what)
{
    for (; *s; s++) {
        const char *a = s, *b = what;
        while (*b && *a == *b) {
            a++;
            b++;
        }
        if (!*b) {
            return true;
        }
    }
    return false;
}

/* The VMM's own messages (LOG_VMM, LOG_VMM_ERR, assertions: sDDF printf ends up here instead of
 * in sDDF's putchar_debug.c). Routine INFO lines are kept off the screen; errors are shown. */
void _sddf_dbg_puts(const char *s)
{
    while (*s) {
        dbg_c(*s++);
    }
}

void _sddf_putchar(char c)
{
    static char line[200];
    static unsigned n;
    if (n < sizeof(line) - 2) {
        line[n++] = c;
    }
    if (c != '\n') {
        return;
    }
    line[n - 1] = '\n';
    line[n] = 0;
    n = 0;
    /* Not an error for a guest with one VCPU: Linux sends an INIT level de-assert to all
     * (sync_Arb_IDs, for local APICs older than version 0x14) when it sets up the boot CPU's
     * APIC; libvmm has no other VCPU to deliver it to and says so on every guest boot. */
    bool expected = has(line, "INIT IPI delivery requested (not yet implemented)");
    bool routine = has(line, "|INFO: ") || has(line, "|TSC: ") || expected;
    out.mask = routine ? UNO_OUT_UART : UNO_OUT_ALL;
    if (out.screen) {
        fbcon_set_attr(out.screen, FBCON_BRIGHT);
    }
    uno_out_puts(&out, line);
    if (out.screen) {
        fbcon_set_attr(out.screen, FBCON_NORMAL);
    }
    out.mask = UNO_OUT_ALL;
}

/* ---------- host HPET: the only clock besides the TSC, read without an interrupt ---------- */

#define HPET_REG32(off) (*(volatile uint32_t *)(X1HW_HPET_VADDR + (off)))
#define HPET_PERIOD 0x004 /* upper half of the capabilities register: femtoseconds per tick */
#define HPET_CONFIG 0x010
#define HPET_COUNTER 0x0f0

static uint32_t hpet_period_fs; /* 0: no usable HPET */
static uint64_t host_tsc_hz;
static const char *tsc_source = "?";

static uint32_t hpet_now(void)
{
    return HPET_REG32(HPET_COUNTER);
}

/* 32-bit differences: the low half of the counter wraps every ~5 minutes at 14.3 MHz, far
 * longer than anything measured here */
static uint64_t hpet_us_since(uint32_t then)
{
    if (!hpet_period_fs) {
        return 0;
    }
    return (uint64_t)(uint32_t)(hpet_now() - then) * hpet_period_fs / 1000000000ull;
}

static void hpet_setup(void)
{
    uint32_t period = HPET_REG32(HPET_PERIOD);
    /* the specification allows at most 100 ns per tick; 0 or all ones: nothing is there */
    if (period == 0 || period > 100000000u) {
        return;
    }
    uint32_t conf = HPET_REG32(HPET_CONFIG);
    if (!(conf & 1)) {
        HPET_REG32(HPET_CONFIG) = conf | 1; /* start the main counter; interrupts stay as they are */
    }
    uint32_t c0 = hpet_now();
    for (int i = 0; i < 100000; i++) {
        if (hpet_now() != c0) {
            hpet_period_fs = period;
            return;
        }
    }
}

static uint64_t measure_tsc_hz(void)
{
    uint64_t hz[3];
    uint32_t want = (uint32_t)(100000000000000ull / hpet_period_fs); /* 100 ms */
    for (int i = 0; i < 3; i++) {
        /* a TSC value on each side of every HPET read: the read is slow under a hypervisor */
        uint64_t ta = rdtsc();
        uint32_t c0 = hpet_now();
        uint64_t tb = rdtsc();
        uint64_t tc, td;
        uint32_t c1;
        do {
            tc = rdtsc();
            c1 = hpet_now();
            td = rdtsc();
        } while ((uint32_t)(c1 - c0) < want);
        uint64_t ticks = (tc + td) / 2 - (ta + tb) / 2;
        uint64_t ns = (uint64_t)(uint32_t)(c1 - c0) * hpet_period_fs / 1000000;
        hz[i] = ticks * 1000000000ull / ns;
    }
    for (int i = 1; i < 3; i++) {
        for (int j = i; j > 0 && hz[j - 1] > hz[j]; j--) {
            uint64_t t = hz[j];
            hz[j] = hz[j - 1];
            hz[j - 1] = t;
        }
    }
    return hz[1];
}

/* Replaces libvmm's get_host_tsc_hz() (src/arch/x86_64/tsc.c: CPUID leaf 0x15, which Broadwell
 * does not have, or a measurement through an sDDF timer driver, which this system does not
 * have). This object is linked before libvmm.a and tsc.c defines nothing else, so the linker
 * never takes tsc.o from the archive; if that ever changes the link fails with a duplicate
 * symbol instead of silently using the other one. */
uint64_t get_host_tsc_hz(microkit_channel timer_ch)
{
    return host_tsc_hz;
}

/* ---------- what only real hardware shows ---------- */

/* 1. CR0.CD and CR0.NW. VM entry and VM exit do not switch these two bits (Intel SDM: "not modified"
 *    in both directions): if the guest owns them, its MOV to CR0 sets the REAL CR0.CD, and it stays set
 *    in the host. Linux sets CD while it programs the MTRRs; from then on our kernel and this VMM run
 *    with the caches in no-fill mode, thousands of times slower, until the guest clears CD again. On the
 *    test server that never happened: handling one timer exit took 4.5 ms, the guest's 1 ms LAPIC timer
 *    was overdue every time, libvmm armed the preemption timer with 0 ("exit before the first
 *    instruction"), and the guest made no step at all. Under KVM (the rehearsal) L0 keeps CD and NW out
 *    of the real CR0, which is what we do now: both bits are in the CR0 guest/host mask, so such a MOV
 *    exits, libvmm stores the guest's value in the read shadow, and the real bits stay 0.
 * 2. Whatever else makes a deadline overdue when the guest is entered: never an expired preemption
 *    timer, at least X1HW_PTIMER_MIN_US, so the guest always makes progress.
 *    How it went on hardware with the first version of this (any timer below the minimum was raised):
 *    the limit was applied 33 237 times in the first 9 s of a guest, with 1 857 timer exits. libvmm
 *    delivered a deadline only in a timer exit of its own; one that became due while the VMM handled
 *    another exit was armed as 0, raised here to 50 us, and the guest, printing its boot log with an
 *    exit per character, came back long before the 50 us were over: the same late deadline, raised
 *    again, for as long as the burst of exits lasted. Now libvmm delivers a due deadline with the exit
 *    being handled (X1HW_TIMER_DUE_AT_EXIT), and the limit is what it was meant to be, a rare exception.
 * 3. If the guest makes no progress all the same (timer exits in a row at one RIP, interrupts off, not
 *    halted): say "livelock" instead of waiting for the timeout. */
#define VMX_EXIT_REASON_PREEMPT 0x34
enum { PT_AFTER_PREEMPT, PT_AFTER_IO, PT_AFTER_EPT, PT_AFTER_MSR, PT_AFTER_CPUID, PT_AFTER_OTHER, PT_AFTER_N };
/* Guest deadlines on VMEnter (make x1-hw X1HW_DEADLINE=1: kernel KernelX86VTXDeadline, libvmm
 * x1/patches/libvmm/0009 with -DLIBVMM_VMX_DEADLINE; docs/VMX_DEADLINE_REPORT.md): the kernel owns the
 * VMX-preemption timer and arms it from the deadline in SEL4_VMENTER_CALL_VMX_DEADLINE_MR before every
 * entry; a deadline that has passed ends VMEnter before the guest runs. The limit of point 2 above then
 * applies to that deadline (absolute host TSC) instead of the VMCS timer field, which the kernel
 * overwrites: same counters, same meaning ("armed 0" = the deadline was due at entry). "DL" in the
 * title row says which mode an image is in. */
#if defined(VMX_DEADLINE)
#define X1HW_DL_TAG " DL"
extern uint64_t vmx_deadline_tsc; /* libvmm guest_time.c: the deadline of the next VMEnter, 0: none */
#else
#define X1HW_DL_TAG ""
#endif
static uint64_t ptimer_min;    /* in units of the preemption timer (DL: TSC ticks); 0: no limit */
static uint64_t ptimer_clamps; /* how often the limit was applied */
static uint64_t ptimer_zero;   /* entries for which libvmm had armed 0: a deadline was already due */
static uint64_t ptimer_near;   /* entries with a timer below the minimum that was not 0 */
static uint64_t ptimer_zero_runs, ptimer_zero_run, ptimer_zero_run_max; /* exits in a row that ended with 0 */
static uint64_t ptimer_zero_after[PT_AFTER_N];                          /* 0 by the kind of exit it followed */
static uint64_t cr0_mask_now;
static uint64_t stall_rip;
static unsigned stall_exits;
static bool livelock;
static uint64_t exit_reason, exit_qual;

/* after libvmm has set up the VCPU (it writes the CR0 mask once, there) */
static void hw_guest_start(void)
{
#if X1HW_FIX_CR0_CD
    microkit_vcpu_x86_write_vmcs(0, VMX_CONTROL_CR0_MASK,
                                 microkit_vcpu_x86_read_vmcs(0, VMX_CONTROL_CR0_MASK) | CR0_CD | CR0_NW);
#endif
    cr0_mask_now = microkit_vcpu_x86_read_vmcs(0, VMX_CONTROL_CR0_MASK);
#if defined(VMX_DEADLINE)
    ptimer_min = (host_tsc_hz / 1000000) * X1HW_PTIMER_MIN_US;
#else
    unsigned shift = microkit_vcpu_x86_read_msr(0, 0x485 /* IA32_VMX_MISC */) & 0x1f;
    ptimer_min = ((host_tsc_hz / 1000000) * X1HW_PTIMER_MIN_US) >> shift;
#endif
}

/* at every VM exit, before it is handled (reads message registers only) */
static void hw_exit_note(void)
{
    uint64_t reason = microkit_mr_get(SEL4_VMENTER_FAULT_REASON_MR) & 0xffff;
    uint64_t rip = microkit_mr_get(SEL4_VMENTER_CALL_EIP_MR);
    exit_reason = reason;
    exit_qual = microkit_mr_get(SEL4_VMENTER_FAULT_QUALIFICATION_MR);
    bool irqs_on = (microkit_mr_get(SEL4_VMENTER_FAULT_RFLAGS_MR) >> 9) & 1;
    if (reason == VMX_EXIT_REASON_PREEMPT && rip == stall_rip && !irqs_on) {
        stall_exits++;
    } else {
        stall_exits = 0;
        stall_rip = rip;
    }
}

/* at every VM exit, after it is handled and before the guest is entered again */
static void hw_exit_done(void)
{
#if X1HW_FIX_CR0_CD
    /* MOV to CR0 (exit reason 0x1c, register 0, access type 0): libvmm has written the guest's value,
     * CD and NW included, to the guest CR0 field. Keep them out of it as well as out of the real CR0. */
    if (exit_reason == 0x1c && (exit_qual & 0x3f) == 0) {
        uint64_t cr0 = microkit_vcpu_x86_read_vmcs(0, VMX_GUEST_CR0);
        if (cr0 & (CR0_CD | CR0_NW)) {
            microkit_vcpu_x86_write_vmcs(0, VMX_GUEST_CR0, cr0 & ~(uint64_t)(CR0_CD | CR0_NW));
        }
    }
#endif
#if defined(VMX_DEADLINE)
    if (ptimer_min && vmx_deadline_tsc) { /* 0: no deadline, nothing to limit */
#else
    if (ptimer_min) {
#endif
        /* libvmm keeps the timer armed as long as there is a deadline, and the VMM's tick is one */
#if defined(VMX_DEADLINE)
        /* what is left of the deadline the next VMEnter carries (0: it is due) */
        uint64_t now = rdtsc();
        uint64_t v = vmx_deadline_tsc > now ? vmx_deadline_tsc - now : 0;
#else
        uint64_t v = microkit_vcpu_x86_read_vmcs(0, VMX_GUEST_PREEMPTION_TIMER_VALUE);
#endif
        bool raise = false;
        if (v == 0) {
            unsigned after = exit_reason == VMX_EXIT_REASON_PREEMPT ? PT_AFTER_PREEMPT
                           : exit_reason == 0x1e ? PT_AFTER_IO
                           : exit_reason == 0x30 ? PT_AFTER_EPT
                           : (exit_reason == 0x1f || exit_reason == 0x20) ? PT_AFTER_MSR
                           : exit_reason == 0x0a ? PT_AFTER_CPUID : PT_AFTER_OTHER;
            ptimer_zero++;
            ptimer_zero_after[after]++;
            if (ptimer_zero_run++ == 0) {
                ptimer_zero_runs++;
            }
            if (ptimer_zero_run > ptimer_zero_run_max) {
                ptimer_zero_run_max = ptimer_zero_run;
            }
            raise = true;
        } else {
            ptimer_zero_run = 0;
            if (v < ptimer_min) {
                ptimer_near++;
                raise = X1HW_PTIMER_MIN_NEAR;
            }
        }
        if (raise) {
#if defined(VMX_DEADLINE)
            /* only the deadline register: libvmm sets it anew after every exit from its own timeouts */
            seL4_SetMR(SEL4_VMENTER_CALL_VMX_DEADLINE_MR, now + ptimer_min);
#else
            microkit_vcpu_x86_write_vmcs(0, VMX_GUEST_PREEMPTION_TIMER_VALUE, ptimer_min);
#endif
            ptimer_clamps++;
        }
    }
    if (X1HW_LIVELOCK_EXITS && stall_exits >= X1HW_LIVELOCK_EXITS && !livelock) {
        stall_exits = 0;
        /* a halted guest (cli; hlt) stands still too, but that is not a livelock */
        if (microkit_vcpu_x86_read_vmcs(0, VMX_GUEST_ACTIVITY) == 0) {
            livelock = true;
        }
    }
}

#if X1HW_DEBUG
#include "x1dbg.h"
#endif

/* ---------- screen header ---------- */

static char linebuf[FBCON_MAX_COLS + 1];
static uint32_t run_t0;          /* HPET at the start of this run */
static uint64_t boot_us;         /* until the guest's user space reported */
static unsigned run_secs;        /* one-second ticks of this run */
static const char *phase = "start";

static void hdr_title(void)
{
#if X1HW_DEBUG
    sddf_snprintf(linebuf, sizeof(linebuf), " UNO X1 HW DBG%s%s%s  seL4 + VT-x  %s  guest %u/%u", X1HW_DL_TAG,
                  X1HW_TRY_HLT_EXIT ? " +hlt" : "", X1HW_TRY_CPUID_PLAIN ? " +cpuid" : "", nested ? "NESTED-VIRT" : "BARE-METAL",
                  my_run + 1, st->runs);
#else
#if X1HW_VCPUS > 1
    sddf_snprintf(linebuf, sizeof(linebuf), " UNO X1 HW %u VCPUS%s  seL4 + VT-x  %s  guest %u/%u", X1HW_VCPUS, X1HW_DL_TAG,
                  nested ? "NESTED-VIRT" : "BARE-METAL", my_run + 1, st->runs);
#else
    sddf_snprintf(linebuf, sizeof(linebuf), " UNO X1 HW%s  seL4 + VT-x  %s  guest %u/%u", X1HW_DL_TAG,
                  nested ? "NESTED-VIRT" : "BARE-METAL", my_run + 1, st->runs);
#endif
#endif
    fbcon_write_at(&st->con, X1HW_ROW_TITLE, 0, linebuf, FBCON_TITLE, 1);
}

static void hdr_status(void)
{
    sddf_snprintf(linebuf, sizeof(linebuf), "TSC %lu kHz (%s)  %s  t=%us  boot %lu ms", host_tsc_hz / 1000, tsc_source,
                  phase, run_secs, boot_us / 1000);
    fbcon_write_at(&st->con, X1HW_ROW_STATUS, 0, linebuf, FBCON_NORMAL, 1);
}

static void hdr_runs(void)
{
    char *p = linebuf;
    p += sddf_snprintf(p, 16, "guests: ");
    for (unsigned i = 0; i < st->runs && i < X1HW_MAX_RUNS; i++) {
        *p++ = st->result[i];
        *p++ = ' ';
    }
    *p = 0;
    fbcon_write_at(&st->con, X1HW_ROW_RUNS, 0, linebuf, FBCON_BRIGHT, 1);
}

static void hdr_big(const char *s, enum fbcon_attr attr)
{
    fbcon_big_at(&st->con, X1HW_ROW_BIG, 0, s, attr, 1);
}

/* ---------- the run: what the guest reported, and the verdict ---------- */

static unsigned guest_ok, guest_fail;
static bool saw_begin, saw_sleep0, saw_sleep1, saw_end;
static uint32_t sleep_c0;
static uint64_t sleep_us;
static char fail_what[17];      /* the first failure, short enough for the double-size line */
static bool abort_run;           /* the VMM itself gives up on this guest (timeout, timer) */
static bool run_over;            /* the verdict of this run is in; the VCPU must not be resumed */

static void set_fail(const char *what)
{
    if (!fail_what[0]) {
        size_t i = 0;
        for (; what[i] && what[i] != ' ' && what[i] != '\n' && i < sizeof(fail_what) - 1; i++) {
            fail_what[i] = what[i];
        }
        fail_what[i] = 0;
    }
}

/* ---------- optional: reset the machine after the verdict (HW_AUTORESET_S) ---------- */

/* On the test server a run ends with a power cycle through the BMC, which needs a person. With
 * HW_AUTORESET_S > 0 (make x1-hw HW_AUTORESET_S=n) the verdict stays on the screen for n
 * seconds with a countdown in large characters on the last two rows, then the machine is
 * reset: the firmware boots again and GRUB, whose one-shot entry is used up, starts Ubuntu.
 * The reset itself is done by the protection domain X1_RESET (x1/hw/reset_pd.c), which owns
 * the two I/O ports and exists only in such a build. "RESET FAILED" if the machine is still
 * running afterwards. */
#ifndef HW_AUTORESET_S
#define HW_AUTORESET_S 0
#endif

static void spin_ms(uint64_t ms)
{
    uint64_t hz = host_tsc_hz ? host_tsc_hz : 2400000000ull;
    uint64_t end = rdtsc() + ms * (hz / 1000);
    while (rdtsc() < end) {
        __asm__ volatile("pause");
    }
}

static void machine_reset(uint32_t row)
{
#if HW_AUTORESET_S > 0
    fbcon_big_at(&st->con, row, 0, "RESETTING", FBCON_TITLE, 1);
    st->tsc_hz = host_tsc_hz;
    /* X1_RESET has a higher priority: it runs now and comes back only if nothing worked */
    microkit_notify(X1HW_CH_RESET);
    spin_ms(2000);
    fbcon_big_at(&st->con, row, 0, "RESET FAILED", FBCON_BAD, 1);
#endif
}

static void hold_and_reset(void)
{
#if HW_AUTORESET_S > 0
    uint32_t row = st->con.rows - 2;
    for (unsigned s = HW_AUTORESET_S; s > 0; s--) {
        sddf_snprintf(linebuf, sizeof(linebuf), "RESET IN %u s", s);
        fbcon_big_at(&st->con, row, 0, linebuf, FBCON_TITLE, 1);
        spin_ms(1000);
    }
    machine_reset(row);
#endif
}

/* End of this VMM's guest: record the result, draw it, hand over to the next VMM or stop. */
static void run_finish_tail(bool pass);
#if X1HW_VCPUS > 1
static bool vcpus_started;  /* the VCPU threads run (guest_start_long_mode() succeeded) */
static bool finish_pass;

/* the last VCPU thread to stop, lock held: only now may the next VMM reuse the guest's memory */
static void all_vcpus_stopped(void)
{
    run_finish_tail(finish_pass);
}
#endif

static void run_finish(bool pass)
{
    if (run_over) {
        return;
    }
    run_over = true;
#if X1HW_VCPUS > 1
    if (vcpus_started) {
        finish_pass = pass;
        vmm_smp_stop_all(all_vcpus_stopped);
        return;
    }
#else
    microkit_vcpu_x86_off();
#endif
    run_finish_tail(pass);
}

static void run_finish_tail(bool pass)
{
    st->result[my_run] = pass ? 'P' : 'F';
    if (pass) {
        st->passed++;
    }
    phase = pass ? "passed" : "FAILED";
    hdr_status();
    hdr_runs();
    if (!pass) {
        st->stopped = 1;
        sddf_snprintf(linebuf, sizeof(linebuf), "X1 HW FAIL r%u %s", my_run + 1, fail_what[0] ? fail_what : "?");
        hdr_big(linebuf, FBCON_BAD);
        hold_and_reset();
        return;
    }
    if (my_run + 1 < st->runs) {
        sddf_snprintf(linebuf, sizeof(linebuf), "X1 HW RUNNING %u/%u", st->passed, st->runs);
        hdr_big(linebuf, FBCON_NORMAL);
        st->run = my_run + 1;
        microkit_notify(X1HW_CH_NEXT);
        return;
    }
    st->stopped = 1;
    sddf_snprintf(linebuf, sizeof(linebuf), "X1 HW PASS %u/%u", st->passed, st->runs);
    hdr_big(linebuf, FBCON_GOOD);
    hold_and_reset();
}

static void body_line(const char *s, enum fbcon_attr attr)
{
    fbcon_set_attr(&st->con, attr);
    uno_out_puts(&out, s);
    fbcon_set_attr(&st->con, FBCON_NORMAL);
}

#if X1HW_DEBUG
static void dbg_verdict_and_go_on(bool pass);
#endif

/* The guest finished its self-test: add the VMM's own check and give the verdict of the run.
 * Returns whether the guest is to be resumed (the diagnostic build: it runs on under its verdict). */
static bool judge(void)
{
    bool pass = true;
    if (!saw_begin) {
        set_fail("no-begin");
        pass = false;
    }
    if (guest_fail) {
        pass = false; /* fail_what was set by the first "X1T FAIL" line */
    } else if (guest_ok != X1HW_GUEST_CHECKS) {
        set_fail("guest-checks");
        pass = false;
    }
    /* the guest slept 5 s by its own clock; was that 5 s by a clock that is not the TSC? */
    bool sleep_ok = false;
    if (!hpet_period_fs) {
        set_fail("no-hpet");
    } else if (!saw_sleep0 || !saw_sleep1) {
        set_fail("no-sleep-marks");
    } else if (sleep_us < X1HW_SLEEP_MIN_US || sleep_us > X1HW_SLEEP_MAX_US) {
        set_fail("hpet-sleep");
    } else {
        sleep_ok = true;
    }
    pass = pass && sleep_ok;
    /* at most 64 characters: one row of the screen */
    sddf_snprintf(linebuf, sizeof(linebuf), "X1 GUEST %s %u/%u: guest %u/%u, sleep 5 s = %lu ms by HPET\n",
                  pass ? "PASS" : "FAIL", guest_ok + (sleep_ok ? 1 : 0), X1HW_GUEST_CHECKS + 1, guest_ok,
                  X1HW_GUEST_CHECKS, sleep_us / 1000);
    body_line(linebuf, pass ? FBCON_GOOD : FBCON_BAD);
#if X1HW_DEBUG
    /* The last guest of the diagnostic build is not stopped: the verdict goes on the screen and the
     * guest, idle now, runs on, so that the panel shows the steady state for as long as anybody
     * wants to look (on hardware the screen used to freeze on whatever page was up at the verdict). */
    if (!pass || dbg_timed_out || my_run + 1 >= st->runs) {
        dbg_verdict_and_go_on(pass);
        return true;
    }
#endif
    run_finish(pass);
    return false;
}

/* One complete line of guest console output. The self-test's lines start with "X1T ". */
static void guest_line(const char *l)
{
    const char *m = 0;
    for (const char *p = l; *p; p++) {
        if (p[0] == 'X' && p[1] == '1' && p[2] == 'T' && p[3] == ' ') {
            m = p + 4;
            break;
        }
    }
    if (!m) {
        return;
    }
    if (!strncmp(m, "BEGIN", 5)) {
        saw_begin = true;
        boot_us = hpet_us_since(run_t0);
        phase = "self-test";
        hdr_status();
    } else if (!strncmp(m, "OK ", 3)) {
        guest_ok++;
    } else if (!strncmp(m, "FAIL ", 5)) {
        guest_fail++;
        set_fail(m + 5);
    } else if (!strncmp(m, "SLEEP0", 6)) {
        saw_sleep0 = true;
        sleep_c0 = hpet_now();
    } else if (!strncmp(m, "SLEEP1", 6)) {
        if (saw_sleep0 && !saw_sleep1) {
            sleep_us = hpet_us_since(sleep_c0);
        }
        saw_sleep1 = true;
    } else if (!strncmp(m, "END", 3)) {
        saw_end = true;
    }
}

/* Just enough of a 16550 for Linux's earlyprintk=serial: THR writes are the console, LSR says
 * "transmitter empty", everything else reads as 0 (so the 8250 driver finds no UART to take
 * over). Bytes go to the screen as they come and to the line parser. */
static bool com1_access(size_t vcpu_id, uint16_t port_offset, size_t qualification, seL4_VCPUContext *vctx,
                        void *cookie)
{
    static uint8_t lcr;
    static char line[160];
    static unsigned n;
    if (pio_fault_is_write(qualification)) {
        uint32_t v;
        pio_get_write_data(qualification, vctx, &v);
        if (port_offset == 0 && !(lcr & 0x80)) {
            char c = v & 0xff;
            uno_out_putc(&out, c);
            if (c == '\n') {
                line[n] = 0;
                n = 0;
                guest_line(line);
            } else if (c != '\r' && n < sizeof(line) - 1) {
                line[n++] = c;
            }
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

#if X1HW_DEBUG
/* The diagnostic build: the verdict goes on the screen, but the guest keeps running and the panel
 * keeps turning its pages. */
static bool judged;             /* the guest reported its END and has its verdict */
static unsigned dbg_reset_in;   /* HW_AUTORESET_S: seconds until the machine is reset, counted by tick() */

/* the VMM gave up waiting (timeout, livelock) */
static void dbg_fail_and_go_on(const char *what)
{
    if (dbg_timed_out || judged) {
        return;
    }
    dbg_timed_out = true;
    set_fail(what);
    st->result[my_run] = 'F';
    phase = "FAIL, runs on";
    hdr_status();
    hdr_runs();
    sddf_snprintf(linebuf, sizeof(linebuf), "X1 HW FAIL r%u %s", my_run + 1, fail_what);
    hdr_big(linebuf, FBCON_BAD);
}

/* the guest finished its self-test (judge()) */
static void dbg_verdict_and_go_on(bool pass)
{
    st->stopped = 1;
    if (dbg_timed_out) {
        /* the FAIL of the timeout stays in the result row; a guest that passes after it is not hung, it is slow */
        if (pass) {
            phase = "slow, runs on";
            sddf_snprintf(linebuf, sizeof(linebuf), "X1 HW SLOW PASS %us", run_secs);
            hdr_big(linebuf, FBCON_BAD);
        }
    } else {
        st->result[my_run] = pass ? 'P' : 'F';
        if (pass) {
            st->passed++;
            phase = "PASS, runs on";
            sddf_snprintf(linebuf, sizeof(linebuf), "X1 HW PASS %u/%u", st->passed, st->runs);
        } else {
            phase = "FAIL, runs on";
            sddf_snprintf(linebuf, sizeof(linebuf), "X1 HW FAIL r%u %s", my_run + 1, fail_what[0] ? fail_what : "?");
        }
        hdr_big(linebuf, pass ? FBCON_GOOD : FBCON_BAD);
    }
    hdr_status();
    hdr_runs();
    dbg_reset_in = HW_AUTORESET_S;
}
#endif

/* Once a second, from the VMX preemption timer through libvmm's guest timeouts: proof on the
 * screen that the system is alive, and the limit for a guest that never reports. */
static void tick(size_t cookie)
{
    run_secs++;
    hdr_status();
#if X1HW_DEBUG
    dbg_tick();
    if (run_secs >= X1HW_RUN_TIMEOUT_S && !saw_end) {
        dbg_fail_and_go_on(saw_begin ? "timeout-selftest" : "timeout-boot");
    }
    if (dbg_reset_in && --dbg_reset_in == 0) {
        machine_reset(X1HW_ROW_BIG);
    }
#else
    if (run_secs >= X1HW_RUN_TIMEOUT_S && !saw_end) {
        set_fail(saw_begin ? "timeout-selftest" : "timeout-boot");
        abort_run = true; /* fault() ends the run when this VM exit has been handled */
        return;
    }
#endif
    if (guest_time_request_timeout(guest_time_tsc_hz(), tick, 0) == TIMEOUT_HANDLE_INVALID) {
        set_fail("vmm-timer");
        abort_run = true;
    }
}

static bool start_guest(void)
{
    if (img->magic != X1HW_IMAGES_MAGIC) {
        LOG_VMM_ERR("no guest images in the shared region\n");
        set_fail("no-images");
        return false;
    }
    guest_time_service_due_enabled = X1HW_TIMER_DUE_AT_EXIT;
    hpet_setup();
    if (hpet_period_fs) {
        run_t0 = hpet_now();
        host_tsc_hz = measure_tsc_hz();
        tsc_source = "HPET";
    } else if (X1HW_TSC_HZ_FALLBACK) {
        host_tsc_hz = X1HW_TSC_HZ_FALLBACK;
        tsc_source = "BUILD CONSTANT, no HPET";
        LOG_VMM_ERR("the host HPET does not answer: TSC frequency taken from the build\n");
    } else {
        LOG_VMM_ERR("the host HPET does not answer and the build has no TSC frequency\n");
        set_fail("no-hpet");
        return false;
    }
    hdr_status();
    LOG_VMM("TSC %lu Hz (%s), HPET period %u fs\n", host_tsc_hz, tsc_source, hpet_period_fs);

    /* the previous guest's memory must not leak into this one */
    if (my_run > 0) {
        memset((void *)X1HW_GUEST_RAM_VADDR, 0, X1HW_GUEST_RAM_SIZE);
    }

#if X1HW_DEBUG
    dbg_probe_controls();
#endif
    arch_guest_init_t args = {
#if X1HW_VCPUS > 1
        /* only the X2 libvmm has the field (the one-VCPU build uses the X1 libvmm) */
        .num_vcpus = X1HW_VCPUS,
#endif
        .bsp = true,
        .timer_ch = 0, /* not used: get_host_tsc_hz() above */
        .num_guest_ram_regions = 1,
        .guest_ram_regions = { (struct guest_ram_region) {
            .gpa_start = LOW_RAM_START_GPA, .size = X1HW_GUEST_RAM_SIZE, .vmm_vaddr = (void *)X1HW_GUEST_RAM_VADDR },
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
        set_fail("vmm-init");
        return false;
    }
    const char *base = (const char *)img;
    if (!linux_setup_images((uintptr_t)(base + img->kernel_off), img->kernel_size, (uintptr_t)(base + img->initrd_off),
                            img->initrd_size, (void *)(base + img->dsdt_off), img->dsdt_size, X1HW_GUEST_CMDLINE,
                            &initial_regs, &linux_setup)) {
        LOG_VMM_ERR("Failed to initialise guest images\n");
        set_fail("guest-images");
        return false;
    }
    if (!fault_register_pio_exception_handler(COM1_PORT, 8, com1_access, NULL)) {
        set_fail("vmm-init");
        return false;
    }
#if X1HW_VCPUS > 1
    /* No HLT exits: there is no timer driver to wake a VCPU that sleeps in the VMM, and every VCPU
     * thread has a core of its own (vcpu.h vmx_hlt_exit). The VMM's tick belongs to VCPU 0 (this
     * thread is VCPU 0 until the guest starts): its thread carries it with its VMEnter. */
    vmx_hlt_exit = false;
    if (guest_time_request_timeout(guest_time_tsc_hz(), tick, 0) == TIMEOUT_HANDLE_INVALID) {
        set_fail("vmm-timer");
        return false;
    }
#endif
    if (!guest_start_long_mode(linux_setup.kernel_entry_gpa, linux_setup.pml4_gpa, linux_setup.gdt_gpa,
                               linux_setup.gdt_limit, &initial_regs)) {
        LOG_VMM_ERR("Failed to start guest\n");
        set_fail("guest-start");
        return false;
    }
#if X1HW_VCPUS > 1
    /* The VCPU threads run from here on; this thread is no VCPU any more and must not touch one.
     * hw_guest_start() is not needed: the kernel keeps CR0.CD/NW to itself (vtx/0007), and the
     * preemption-timer limit and livelock check of the one-VCPU build are not used. */
    vcpus_started = true;
    return true;
#endif
    hw_guest_start();
#if X1HW_DEBUG && X1HW_TRY_HLT_EXIT
    microkit_vcpu_x86_write_vmcs(0, VMX_CONTROL_PRIMARY_PROCESSOR_CONTROLS,
                                 microkit_vcpu_x86_read_vmcs(0, VMX_CONTROL_PRIMARY_PROCESSOR_CONTROLS) | (1ull << 7));
#endif
    /* after the VCPU set-up, which rewrites the VM-execution controls the timer uses */
    if (guest_time_request_timeout(guest_time_tsc_hz(), tick, 0) == TIMEOUT_HANDLE_INVALID) {
        set_fail("vmm-timer");
        return false;
    }
    return true;
}

static void run(void)
{
    started = true;
    out.screen = &st->con;
    fbcon_attach(&st->con, (void *)X1HW_FB_VADDR);
    fbcon_clear_rows(&st->con, X1HW_ROW_BODY, st->con.rows);
    phase = "boot";
    hdr_title();
    hdr_status();
    hdr_runs();
    if (my_run == 0) {
        hdr_big("X1 HW RUNNING", FBCON_NORMAL);
    }
    LOG_VMM("guest %u of %u (Intel VT-x%s)\n", my_run + 1, st->runs,
            nested ? ", under a hypervisor: nested, NOT hardware" : ", bare metal");
    if (!start_guest()) {
        run_finish(false);
    }
}

void init(void)
{
    /* "X1_VMM<n>": the number at the end of our name says which guest is ours */
    for (const char *p = microkit_name; *p; p++) {
        my_run = (*p >= '0' && *p <= '9') ? my_run * 10 + (*p - '0') : 0;
    }
    uint32_t a, b, c, d;
    cpuid(1, 0, &a, &b, &c, &d);
    nested = (c >> 31) & 1;

    if (my_run != 0) {
        return; /* our turn comes with a notification from the previous VMM */
    }
    memset(st, 0, sizeof(*st));
    st->magic = X1HW_STATE_MAGIC;
    st->runs = X1HW_RUNS > X1HW_MAX_RUNS ? X1HW_MAX_RUNS : X1HW_RUNS;
    for (unsigned i = 0; i < X1HW_MAX_RUNS; i++) {
        st->result[i] = '.';
    }
    if (fbcon_init(&st->con, (void *)X1HW_FB_VADDR, X1HW_FB_WIDTH, X1HW_FB_HEIGHT, X1HW_FB_PITCH, 2)) {
        microkit_dbg_puts("X1_VMM0: bad framebuffer geometry in the build\n");
        return;
    }
    fbcon_set_top(&st->con, X1HW_ROW_BODY);
#if X1HW_DEBUG
    dbg_screen_setup();
#endif
    run();
}

void notified(microkit_channel ch)
{
    if (ch == X1HW_CH_PREV && !started && st->magic == X1HW_STATE_MAGIC && !st->stopped && st->run == my_run) {
        run();
    }
}

#if X1HW_VCPUS > 1
/* Several VCPUs: the VCPU threads handle their VM exits themselves (libvmm smp.c) and call this
 * after each one, lock held - what fault() below does for the one VCPU of the PD's thread. */
void vmm_vcpu_exit_hook(size_t vcpu, bool handled)
{
    if (run_over) {
        return;
    }
    if (!handled) {
        set_fail("vm-exit");
        run_finish(false);
        return;
    }
    if (saw_end) {
        judge();
        return;
    }
    if (abort_run) {
        run_finish(false);
    }
}
#endif

seL4_Bool fault(microkit_child child, microkit_msginfo msginfo, microkit_msginfo *reply_msginfo)
{
    if (run_over) {
        return seL4_False;
    }
    hw_exit_note();
#if X1HW_DEBUG
    dbg_pre();
#if X1HW_TRY_HLT_EXIT
    if (dx.reason == DBG_R_HLT) {
        dbg_try_hlt();
        hw_exit_done();
        *reply_msginfo = microkit_msginfo_new(0, 0);
        return seL4_True;
    }
#endif
#endif
    bool success = fault_handle(child, msginfo);
    if (success) {
        hw_exit_done();
    }
#if X1HW_DEBUG
    dbg_post(success);
#endif
    if (!success) {
        set_fail("vm-exit");
        run_finish(false);
#if X1HW_DEBUG
        dbg_spin_forever();
#endif
        return seL4_False;
    }
#if X1HW_DEBUG
    if (saw_end && !judged) {
        judged = true;
        if (!judge()) {
            return seL4_False;
        }
    }
#else
    if (saw_end) {
        judge();
        return seL4_False;
    }
#endif
    if (livelock && !abort_run) {
#if X1HW_DEBUG
        dbg_fail_and_go_on("livelock");
#else
        set_fail("livelock");
        abort_run = true;
#endif
    }
    if (abort_run) {
        /* a failure found by the VMM itself (timeout, timer): stop now. A failed guest check
         * does not stop the guest: its self-test runs on to its END line. */
        run_finish(false);
        return seL4_False;
    }
    *reply_msginfo = microkit_msginfo_new(0, 0);
    return seL4_True;
}
