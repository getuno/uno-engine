/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* CBMC harness: the VT-x control allow-list of kernel-patches/vtx/0009 (src/arch/x86/object/vcpu.c):
 * init_vtx_fixed_values() on the boot core, check_vtx_fixed_values() on a second core and applyFixedBits(),
 * extracted verbatim by extract_kernel.sh. Every capability MSR of both cores is nondet, under the one
 * rule the SDM gives (a bit the processor requires to be 1 is a bit it allows to be 1); the value the VCPU
 * owner writes with WriteVMCS is nondet. For each of the five control fields (pin, primary, secondary,
 * VM-exit, VM-entry), when the boot core accepted VT-x:
 *   P1  what is in force never has a bit outside VTX_*_ALLOWED that the processor does not require
 *       (the bits that make the processor use an address from a field the owner cannot write, or hand the
 *       guest host state, are all outside: P0 checks the named ones);
 *   P2  the bits the processor requires and the bits the kernel requires are always on;
 *   P3  nothing the boot core does not support is ever on (no failed VM entry from the kernel's side);
 *   P4  an owner value inside the list and what the processor supports comes back as written (plus the
 *       required bits) - libvmm relies on it; with CONFIG_X86_VTX_DEADLINE except "save the preemption
 *       timer value" (exit bit 22), which is never offered unless the processor requires it (P5);
 *   P6  init refuses VT-x exactly when the processor lacks a bit the kernel requires;
 *   P7  the kernel's own later writes stay inside: pin bit 6 (deadlines) only where supported, entry
 *       bit 9 (64-bit guests) only where supported;
 *   P8  a second core that passes check_vtx_fixed_values() gets every bit it requires turned on.
 * The initial VMCS values (high & low, vcpu_init) are applyFixedBits(0, ...), covered by the same checks.
 *   cbmc harness_vtx_controls.c [-DCONFIG_X86_VTX_DEADLINE -DCONFIG_X86_64_VTX_64BIT_GUESTS]  (run.sh vtx_controls)
 *   -DVC_EXPECT_FAIL: reachability witnesses; -DVC_MUTANT: the kernel without the allow-list (P1 must fail) */
#include <stdint.h>
#include <stdbool.h>

typedef int bool_t;
typedef unsigned long word_t;
#define BOOT_CODE
#define BIT(n) (1ul << (n))
#define printf(...) ((void)0)
#define CONFIG_ARCH_X86_64 1
#define CR0_PE BIT(0)
#define CR0_PG BIT(31)

/* any distinct numbers: the harness maps them to its MSR table */
enum {
    IA32_VMX_PINBASED_CTLS_MSR, IA32_VMX_PROCBASED_CTLS_MSR, IA32_VMX_EXIT_CTLS_MSR, IA32_VMX_ENTRY_CTLS_MSR,
    IA32_VMX_TRUE_PINBASED_CTLS_MSR, IA32_VMX_TRUE_PROCBASED_CTLS_MSR, IA32_VMX_TRUE_EXIT_CTLS_MSR,
    IA32_VMX_TRUE_ENTRY_CTLS_MSR, IA32_VMX_PROCBASED_CTLS2_MSR,
    IA32_VMX_CR0_FIXED0_MSR, IA32_VMX_CR0_FIXED1_MSR, IA32_VMX_CR4_FIXED0_MSR, IA32_VMX_CR4_FIXED1_MSR,
    N_MSR
};
static uint64_t msr[2][N_MSR];      /* nondet, per core */
static int cur_core;
static inline uint32_t x86_rdmsr_low(const uint32_t reg) { return (uint32_t)(msr[cur_core][reg] & 0xffffffffu); }
static inline uint32_t x86_rdmsr_high(const uint32_t reg) { return (uint32_t)(msr[cur_core][reg] >> 32); }

static uint32_t pin_control_high, pin_control_low, primary_control_high, primary_control_low;
static uint32_t secondary_control_high, secondary_control_low, entry_control_high, entry_control_low;
static uint32_t exit_control_high, exit_control_low;
static uint32_t cr0_high, cr0_low, cr4_high, cr4_low;
static bool_t vmx_feature_vpid, vmx_feature_load_perf_global_ctrl, vmx_feature_ack_on_exit;

#ifdef VC_MUTANT
#include "build/vtx_controls_nowl_funcs.c"
#else
#include "build/vtx_controls_funcs.c"
#endif

uint32_t nondet_u32(void);
bool nondet_bool(void);

#ifdef VC_EXPECT_FAIL
#define CHECK(c, msg) ((void)0)
#define REACH(c, msg) __CPROVER_assert(!(c), "REACH: " msg)
#else
#define CHECK(c, msg) __CPROVER_assert((c), msg)
#define REACH(c, msg) ((void)0)
#endif

enum { F_PIN, F_PRI, F_SEC, F_EXIT, F_ENTRY, NF };

int main(void)
{
    bool_t use_true = nondet_bool();
    for (int c = 0; c < 2; c++) {
        for (int r = 0; r < N_MSR; r++) {
            uint64_t v = ((uint64_t)nondet_u32() << 32) | nondet_u32();
            /* control MSRs: allowed-0 settings (low half, bits that must be 1) are allowed-1 settings (high half) */
            if (r <= IA32_VMX_PROCBASED_CTLS2_MSR) {
                __CPROVER_assume(((v & 0xffffffffu) & ~(v >> 32)) == 0);
            }
            msr[c][r] = v;
        }
    }

    cur_core = 0;
    bool_t ok = init_vtx_fixed_values(use_true);

    const uint32_t ctl_msr[NF] = {
        use_true ? IA32_VMX_TRUE_PINBASED_CTLS_MSR : IA32_VMX_PINBASED_CTLS_MSR,
        use_true ? IA32_VMX_TRUE_PROCBASED_CTLS_MSR : IA32_VMX_PROCBASED_CTLS_MSR,
        IA32_VMX_PROCBASED_CTLS2_MSR,
        use_true ? IA32_VMX_TRUE_EXIT_CTLS_MSR : IA32_VMX_EXIT_CTLS_MSR,
        use_true ? IA32_VMX_TRUE_ENTRY_CTLS_MSR : IA32_VMX_ENTRY_CTLS_MSR,
    };
    const uint32_t allowed[NF] = { VTX_PIN_ALLOWED, VTX_PRIMARY_ALLOWED, VTX_SECONDARY_ALLOWED, VTX_EXIT_ALLOWED,
                                   VTX_ENTRY_ALLOWED };
    uint32_t req[NF], sup[NF];
    for (int f = 0; f < NF; f++) {
        req[f] = (uint32_t)(msr[0][ctl_msr[f]] & 0xffffffffu);
        sup[f] = (uint32_t)(msr[0][ctl_msr[f]] >> 32);
    }
    /* what the kernel itself requires (init_vtx_fixed_values) */
    uint32_t kreq[NF] = {
        BIT(0) | BIT(3) | BIT(5),
        BIT(25) | BIT(28) | BIT(31),
        BIT(1) | (sup[F_SEC] & (BIT(5) | BIT(6))),
        BIT(2) | BIT(9) | BIT(18) | BIT(19) | BIT(20) | BIT(21) | (sup[F_EXIT] & (BIT(12) | BIT(15))),
        0,
    };
    /* P0: the controls vtx/0009 names as reaching outside the guest are not on the list */
    const uint32_t danger[NF] = {
        BIT(7),                                                     /* posted interrupts */
        BIT(17) | BIT(21),                                          /* tertiary controls, TPR shadow */
        BIT(0) | BIT(4) | BIT(8) | BIT(9) | BIT(13) | BIT(14) |     /* APIC access/x2APIC/register virt, vintr */
        BIT(17) | BIT(18) | BIT(19) | BIT(23) | BIT(24),            /* VMFUNC, VMCS shadow, PML, #VE, PT, SPP */
        BIT(23) | BIT(24) | BIT(25) | BIT(28) | BIT(29),            /* exit: BNDCFGS, PT, RTIT, CET, PKRS */
        BIT(13) | BIT(16) | BIT(17) | BIT(18) | BIT(20) | BIT(22),  /* entry: PERF_GLOBAL, BNDCFGS, PT, CET, PKRS */
    };
    uint32_t *const high[NF] = { &pin_control_high, &primary_control_high, &secondary_control_high,
                                 &exit_control_high, &entry_control_high };
    uint32_t *const low[NF] = { &pin_control_low, &primary_control_low, &secondary_control_low,
                                &exit_control_low, &entry_control_low };

    for (int f = 0; f < NF; f++) {
        CHECK((danger[f] & allowed[f]) == 0, "P0 named dangerous controls are not on the list");
        CHECK((kreq[f] & ~allowed[f]) == 0, "P0 the kernel's own controls are on the list");
    }

    /* P6 */
    bool_t lacks = (kreq[F_PIN] & ~sup[F_PIN]) || (kreq[F_PRI] & ~sup[F_PRI]) || (kreq[F_SEC] & ~sup[F_SEC]) ||
                   (kreq[F_EXIT] & ~sup[F_EXIT]);
#ifdef CONFIG_X86_64_VTX_64BIT_GUESTS
    lacks = lacks || !(sup[F_ENTRY] & BIT(9));
#endif
    CHECK(ok == !lacks, "P6 init refuses VT-x exactly when a required control is missing");
    REACH(ok, "the boot core accepts VT-x");
    REACH(!ok, "the boot core refuses VT-x");
    if (!ok) {
        return 0;
    }

    int f = nondet_u32() % NF;        /* one field per path: CBMC covers all five */
    uint32_t v = nondet_u32();        /* what the owner writes */
    uint32_t r = applyFixedBits(v, *high[f], *low[f]);
    CHECK((r & ~(allowed[f] | req[f])) == 0, "P1 nothing outside the list unless the processor requires it");
    CHECK((r & danger[f] & ~req[f]) == 0, "P1 no named dangerous control unless the processor requires it");
    CHECK((r & (req[f] | kreq[f])) == (req[f] | kreq[f]), "P2 required bits are on");
    CHECK((r & ~sup[f]) == 0, "P3 nothing the boot core does not support");
    uint32_t want = v | req[f] | kreq[f];
#ifdef CONFIG_X86_VTX_DEADLINE
    if (f == F_EXIT && !(req[F_EXIT] & BIT(22))) {
        want &= ~(uint32_t)BIT(22);
    }
    CHECK(f != F_EXIT || !(r & BIT(22)) || (req[F_EXIT] & BIT(22)), "P5 exit bit 22 only when the processor requires it");
    REACH(f == F_EXIT && (v & BIT(22)) && (sup[F_EXIT] & BIT(22)) && !(r & BIT(22)),
          "deadline kernel drops exit bit 22 the owner asked for");
#endif
    if ((v & ~(allowed[f] & sup[f])) == 0) {
        CHECK(r == want, "P4 an allowed, supported owner value comes back as written");
    }
    REACH((v & sup[f] & danger[f] & ~req[f]) != 0 && (r & danger[f] & ~req[f]) == 0,
          "a dangerous control the processor offers is dropped from the owner's value");

    /* P7: later writes by the kernel itself */
    CHECK(!(pin_control_low & BIT(6)) || (sup[F_PIN] & BIT(6)), "P7 pin bit 6 (deadline) only where supported");
#ifdef CONFIG_X86_64_VTX_64BIT_GUESTS
    CHECK(sup[F_ENTRY] & BIT(9), "P7 entry bit 9 (64-bit guest) only where supported");
#endif

    /* P8: a second core */
    cur_core = 1;
    if (check_vtx_fixed_values(use_true)) {
        uint32_t req1 = (uint32_t)(msr[1][ctl_msr[f]] & 0xffffffffu);
        uint32_t sup1 = (uint32_t)(msr[1][ctl_msr[f]] >> 32);
        CHECK((r & req1) == req1, "P8 bits the second core requires are on");
        CHECK(((req[f] | kreq[f]) & ~sup1) == 0, "P8 the forced bits are supported on the second core");
        /* not a property: the owner may still turn on a listed bit the second core lacks (the check
         * compares only the forced bits, as upstream); VM entry then fails, which after K2 (vtx/0016)
         * is an ordinary error for that VCPU and harmless to the kernel and the neighbours */
        REACH((r & ~sup1) != 0, "an owner bit the second core does not support passes the check (upstream)");
    }
    return 0;
}
