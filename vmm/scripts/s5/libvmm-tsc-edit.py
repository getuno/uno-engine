#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""uno-vmm S5: the libvmm change for guest TSC scaling, as an edit of a prepared S1/S2/S3 libvmm tree.
Used once to write s5/patches/libvmm/{s1,s2,s3}/0001-*.patch (git format-patch of the result); kept so
that the patch can be made again on a changed tree. Usage: libvmm-tsc-edit.py <libvmm tree>"""
import re
import sys

T = sys.argv[1]
GT = T + "/src/arch/x86_64/guest_time.c"
SH = T + "/include/libvmm/arch/x86_64/snapshot.h"


def rep(s, old, new, count=1, regex=False):
    n = len(re.findall(old, s)) if regex else s.count(old)
    if count is not None and n != count:
        sys.exit("libvmm-tsc-edit: %r found %d times, expected %d" % (old[:60], n, count))
    return re.sub(old, new, s) if regex else s.replace(old, new)


s = open(GT).read()
s = rep(s, "static int64_t guest_tsc_offset;\n", r'''static int64_t guest_tsc_offset;

/* uno-vmm S5: guest TSC scaling (docs/SNAPSHOT_CPU_PROFILE.md, step 3). A guest restored on a host whose
 * TSC runs at another rate keeps its own: the kernel scales the TSC in guest mode (VT-x TSC multiplier,
 * 16.48 fixed point, KernelX86VTXTSCScaling; AMD TSC_RATIO MSR, 8.32, KernelX86SVMTSCRatio), and
 *     guest TSC = ((host TSC * tsc_ratio) >> tsc_ratio_frac) + guest_tsc_offset.
 * tsc_ratio 0: no scaling (1.0, as before S5). All expiries stay in guest TSC; what the kernel compares
 * with its own TSC (the deadline of a VMEnter, the VMX-preemption timer) is turned back into host ticks.
 * host_tsc_hz: this host's TSC rate, measured at boot (guest.tsc_hz is the guest's: the snapshot's after
 * a restore). The snapshot VMM sets the ratio (guest_time_set_tsc_ratio()) before
 * guest_time_state_restore() and writes the same ratio into every VCPU. */
static uint64_t host_tsc_hz;
static uint64_t tsc_ratio;
static unsigned tsc_ratio_frac;

static inline uint64_t tsc_scale(uint64_t host_ticks)
{
    if (!tsc_ratio) {
        return host_ticks;
    }
    return (uint64_t)(((unsigned __int128)host_ticks * tsc_ratio) >> tsc_ratio_frac);
}

/* The host ticks by which `guest_ticks` scaled ticks have passed: the least h with
 * (h * ratio) >> frac >= guest_ticks (never early); UINT64_MAX if that does not fit. No 128-bit
 * division in the freestanding VMM: one DIV, with the high half below the divisor. */
static inline uint64_t tsc_unscale(uint64_t guest_ticks)
{
    if (!tsc_ratio) {
        return guest_ticks;
    }
    unsigned __int128 n = ((unsigned __int128)guest_ticks << tsc_ratio_frac) + (tsc_ratio - 1);
    uint64_t hi = (uint64_t)(n >> 64), lo = (uint64_t)n, q, r;
    if (hi >= tsc_ratio) {
        return UINT64_MAX;
    }
    __asm__("divq %4" : "=a"(q), "=d"(r) : "a"(lo), "d"(hi), "rm"(tsc_ratio));
    (void)r;
    return q;
}

/* A deadline the kernel compares with the host's TSC, from guest TSC less the TSC offset */
static inline uint64_t tsc_deadline_to_host(uint64_t scaled)
{
#if defined(LIBVMM_MUTANT_TSC_DEADLINE_NO_RATIO) /* test only (uno-vmm make s5-svm mutants) */
    return scaled;
#else
    return tsc_unscale(scaled);
#endif
}
''')
s = rep(s, "    guest.tsc_hz = get_host_tsc_hz(timer_ch);\n",
        "    guest.tsc_hz = get_host_tsc_hz(timer_ch);\n    host_tsc_hz = guest.tsc_hz; /* uno-vmm S5 */\n")
s = rep(s, "    return rdtsc() + (uint64_t)guest_tsc_offset;\n", "    return tsc_scale(rdtsc()) + (uint64_t)guest_tsc_offset;\n")
s = rep(s, "int64_t guest_time_tsc_offset(void)\n{\n    return guest_tsc_offset;\n}\n", '''int64_t guest_time_tsc_offset(void)
{
    return guest_tsc_offset;
}

uint64_t guest_time_host_tsc_hz(void)
{
    return host_tsc_hz;
}

bool guest_time_set_tsc_ratio(uint64_t ratio, unsigned frac_bits)
{
    if (frac_bits == 0 || frac_bits > 63 || ratio == 0) {
        return false;
    }
    tsc_ratio = ratio == (1ull << frac_bits) ? 0 : ratio;
    tsc_ratio_frac = frac_bits;
    return true;
}

uint64_t guest_time_tsc_ratio(void)
{
    return tsc_ratio;
}
''')
# VMX deadline on VMEnter (s2/s3 trees)
s = rep(s, r"(\n( +)tsc -= \(uint64_t\)guest_tsc_offset;\n)", r"\1\2tsc = tsc_deadline_to_host(tsc); /* uno-vmm S5 */\n",
        count=None, regex=True)  # (none in the S1 tree)
# SVM deadline on VMEnter
s = rep(s, r"(\n( +)svm_deadline_tsc -= \(uint64_t\)guest_tsc_offset;\n)",
        r"\1\2svm_deadline_tsc = tsc_deadline_to_host(svm_deadline_tsc); /* uno-vmm S5 */\n", regex=True)
# VMX-preemption timer (no deadlines on VMEnter): it counts host TSC
s = rep(s, "    uint64_t vmx_timer_value = guest_timekeeping.tsc_ticks_to_timeout >> guest_timekeeping.vmx_timer_shift;\n",
        "    /* uno-vmm S5: the timer counts the host's TSC */\n"
        "    uint64_t vmx_timer_value = tsc_unscale(guest_timekeeping.tsc_ticks_to_timeout) >> guest_timekeeping.vmx_timer_shift;\n")
s = rep(s, "        guest_timekeeping.tsc_ticks_to_timeout = (uint64_t)UINT32_MAX << guest_timekeeping.vmx_timer_shift;\n",
        "        guest_timekeeping.tsc_ticks_to_timeout = tsc_scale((uint64_t)UINT32_MAX << guest_timekeeping.vmx_timer_shift);\n")
s = rep(s, "    guest_tsc_offset = (int64_t)(s->guest_tsc - rdtsc());\n",
        "    guest_tsc_offset = (int64_t)(s->guest_tsc - tsc_scale(rdtsc()));\n")
open(GT, "w").write(s)

h = open(SH).read()
h = rep(h, "uint64_t guest_time_host_tsc_now(void);\n", '''uint64_t guest_time_host_tsc_now(void);
/* uno-vmm S5: guest TSC scaling. This host's TSC rate as measured at boot (guest_time_tsc_hz() is the
 * guest's, the snapshot's after a restore). */
uint64_t guest_time_host_tsc_hz(void);
/* guest TSC = ((host TSC * ratio) >> frac_bits) + guest_time_tsc_offset() from now on; ratio
 * 1 << frac_bits: no scaling. Call before guest_time_state_restore() (which computes the offset with
 * it); the caller writes the same ratio into every VCPU (VT-x: frac_bits 48, VMCS TSC multiplier;
 * SVM: 32, SEL4_SVM_TSC_RATIO). false: bad arguments. */
bool guest_time_set_tsc_ratio(uint64_t ratio, unsigned frac_bits);
/* The ratio in use; 0: none (1.0). */
uint64_t guest_time_tsc_ratio(void);
''')
open(SH, "w").write(h)
print("libvmm-tsc-edit: %s done" % T)
