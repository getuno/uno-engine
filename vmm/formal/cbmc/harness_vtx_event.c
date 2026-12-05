/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* CBMC harness: vmx_requeue_event() of kernel-patches/vtx/0012 (+ 0016, 0018; src/arch/x86/object/vcpu.c),
 * extracted verbatim by extract_kernel.sh. The VMX counterpart of harness_svm_event.c. After a VM exit the
 * VM-entry interruption-information field must describe exactly the event still owed to the guest (the
 * comment above the function in vcpu.c). Every VMCS field the function may touch, the exit reason and the
 * IDT-vectoring information are nondet:
 *   - VM-entry failure (exit reason bit 31)                     -> nothing written at all
 *   - IDT-vectoring not valid, or a software event (type 4/5/6) -> nothing written at all
 *   - any other valid event -> entry field = bits 11:0 and 31 of the IDT-vectoring field (reserved 30:12 = 0);
 *     its error code copied exactly when bit 11 says it has one; for an NMI (type 2) bit 3 of the guest
 *     interruptibility state cleared and its other bits kept (vtx/0018); no other field written.
 *   cbmc harness_vtx_event.c --unwind 6  (run.sh vtx_event); -DVE_EXPECT_FAIL: reachability witnesses;
 *   -DVE_MUT=1: the kernel without vtx/0018's NMI-blocking clear, -DVE_MUT=2: without vtx/0016's VM-entry-failure
 *   return (each must fail exactly its property) */
#include <stdint.h>
#include <stdbool.h>

typedef unsigned long word_t;
#define BIT(n) (1ul << (n))
#define MASK(n) (BIT(n) - 1ul)

/* the fields the function may read or write; any other is a modelling error (asserted) */
enum {
    VMX_DATA_IDT_VECTOR_INFO, VMX_DATA_IDT_VECTOR_ERROR, VMX_CONTROL_ENTRY_EXCEPTION_ERROR_CODE,
    VMX_GUEST_INTERRUPTABILITY, VMX_CONTROL_ENTRY_INTERRUPTION_INFO, N_FIELD
};
static word_t vmcs[N_FIELD];
static int writes[N_FIELD];
static word_t vmread(word_t field)
{
    __CPROVER_assert(field < N_FIELD, "model: field known");
    return vmcs[field];
}
static void vmwrite(word_t field, word_t value)
{
    __CPROVER_assert(field < N_FIELD, "model: field known");
    vmcs[field] = value;
    writes[field]++;
}

#if VE_MUT == 1
#include "build/vtx_event_mut1_funcs.c"
#elif VE_MUT == 2
#include "build/vtx_event_mut2_funcs.c"
#else
#include "build/vtx_event_funcs.c"
#endif

uint32_t nondet_u32(void);
uint64_t nondet_u64(void);

#ifdef VE_EXPECT_FAIL
#define CHECK(c, msg) ((void)0)
#define REACH(c, msg) __CPROVER_assert(!(c), "REACH: " msg)
#else
#define CHECK(c, msg) __CPROVER_assert((c), msg)
#define REACH(c, msg) ((void)0)
#endif

int main(void)
{
    word_t before[N_FIELD];
    for (int i = 0; i < N_FIELD; i++) {
        /* 32-bit fields hold 32 bits; the error and interruptibility fields too (SDM: 32-bit fields) */
        vmcs[i] = nondet_u32();
        before[i] = vmcs[i];
    }
    uint32_t exit_reason = nondet_u32();
    uint32_t info = (uint32_t)before[VMX_DATA_IDT_VECTOR_INFO];
    uint32_t type = (info >> 8) & 7;

    vmx_requeue_event(exit_reason);

    int total = 0;
    for (int i = 0; i < N_FIELD; i++) {
        total += writes[i];
        CHECK(writes[i] <= 1, "each field written at most once");
    }
    bool owed = !(exit_reason & BIT(31)) && (info & BIT(31)) && type != 4 && type != 5 && type != 6;
    if (!owed) {
        CHECK(total == 0, "nothing owed: nothing written (M2)");
        REACH(exit_reason & BIT(31) && (info & BIT(31)) && type == 3, "VM-entry failure leaves a hardware exception alone");
        REACH((info & BIT(31)) && type == 4 && !(exit_reason & BIT(31)), "a software interrupt is dropped");
        return 0;
    }
    word_t inj = vmcs[VMX_CONTROL_ENTRY_INTERRUPTION_INFO];
    CHECK(writes[VMX_CONTROL_ENTRY_INTERRUPTION_INFO] == 1, "owed: the entry field is written");
    CHECK(inj == (info & (BIT(31) | MASK(12))), "owed: entry field = IDT-vectoring bits 11:0 and 31");
    CHECK((inj & 0x7ffff000ul) == 0, "owed: reserved bits 30:12 of the entry field are 0");
    CHECK((inj & BIT(31)) && ((inj >> 8) & 7) == type && (inj & 0xff) == (info & 0xff),
          "owed: valid, same type and vector");
    if (info & BIT(11)) {
        CHECK(writes[VMX_CONTROL_ENTRY_EXCEPTION_ERROR_CODE] == 1 &&
              vmcs[VMX_CONTROL_ENTRY_EXCEPTION_ERROR_CODE] == before[VMX_DATA_IDT_VECTOR_ERROR],
              "owed with an error code: copied exactly");
    } else {
        CHECK(writes[VMX_CONTROL_ENTRY_EXCEPTION_ERROR_CODE] == 0, "owed without an error code: error field untouched");
    }
    if (type == 2) {
        CHECK(vmcs[VMX_GUEST_INTERRUPTABILITY] == (before[VMX_GUEST_INTERRUPTABILITY] & ~BIT(3)),
              "NMI: blocking by NMI cleared, the rest kept (M1)");
    } else {
        CHECK(writes[VMX_GUEST_INTERRUPTABILITY] == 0, "not an NMI: interruptibility untouched");
    }
    CHECK(writes[VMX_DATA_IDT_VECTOR_INFO] == 0 && writes[VMX_DATA_IDT_VECTOR_ERROR] == 0,
          "exit information fields not written");
    REACH(type == 2 && (before[VMX_GUEST_INTERRUPTABILITY] & BIT(3)), "an NMI with NMI blocking is re-injected");
    REACH(type == 3 && (info & BIT(11)), "a hardware exception with an error code is re-injected");
    REACH(type == 0, "an external interrupt is re-injected");
    return 0;
}
