/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* CBMC harness: svm_requeue_event() of kernel-patches/svm/0005 (src/arch/x86/object/svm.c), extracted
 * verbatim by extract_kernel.sh. After a #VMEXIT, EVENTINJ must describe exactly the event still owed to
 * the guest (the comment above the function in svm.c):
 *   - EXITINTINFO.V = 0 (delivered)              -> EVENTINJ = 0
 *   - type SOFT (INTn), or EXCP #BP (3) / #OF (4) -> EVENTINJ = 0 (re-executing the instruction raises it)
 *   - any other valid event                       -> EVENTINJ = EXITINTINFO, bit for bit (error code too)
 * and nothing else in the VMCB changes. The VMCB is 4096 nondet bytes; EXITINTINFO is nondet.
 *   cbmc harness_svm_event.c --unwind 514 ...  (run.sh svm_event; 4096/8 + 1 for the field-by-field check); -DSE_EXPECT_FAIL: reachability witnesses */
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#define SVM_VMCB_SIZE 4096
typedef struct { uint8_t vmcb[SVM_VMCB_SIZE]; } vcpu_t;
#define VMCB64(v, off) (*(uint64_t *)((v)->vmcb + (off)))
/* libsel4/arch_include/x86/sel4/arch/svm.h */
#define SEL4_SVM_VMCB_EXITINTINFO 0x088
#define SEL4_SVM_VMCB_EVENTINJ    0x0A8
#define SEL4_SVM_EVENT_TYPE_INTR  (0u << 8)
#define SEL4_SVM_EVENT_TYPE_NMI   (2u << 8)
#define SEL4_SVM_EVENT_TYPE_EXCP  (3u << 8)
#define SEL4_SVM_EVENT_TYPE_SOFT  (4u << 8)
#define SEL4_SVM_EVENT_EV         (1u << 11)
#define SEL4_SVM_EVENT_VALID      (1u << 31)

#ifdef SE_MUTANT  /* mutant (formal/REGISTRY.toml): the kernel without the SOFT test of svm/0005 */
#include "build/svm_event_mut_funcs.c"
#else
#include "build/svm_event_funcs.c"
#endif

int main(void)
{
    static vcpu_t vcpu;             /* nondet contents */
    static uint8_t before[SVM_VMCB_SIZE];
    uint64_t info;
    __CPROVER_havoc_object(vcpu.vmcb);
    memcpy(before, vcpu.vmcb, SVM_VMCB_SIZE);
    info = VMCB64(&vcpu, SEL4_SVM_VMCB_EXITINTINFO);

    svm_requeue_event(&vcpu);

    uint64_t inj = VMCB64(&vcpu, SEL4_SVM_VMCB_EVENTINJ);
    uint32_t type = (uint32_t)(info & (7u << 8));
    uint32_t vector = (uint32_t)(info & 0xffu);
    bool valid = (info & SEL4_SVM_EVENT_VALID) != 0;
    bool drop = !valid || type == SEL4_SVM_EVENT_TYPE_SOFT ||
                (type == SEL4_SVM_EVENT_TYPE_EXCP && (vector == 3 || vector == 4));

    /* the rule, both directions */
    __CPROVER_assert(!drop || inj == 0, "delivered, INTn, #BP or #OF: nothing is re-injected");
    __CPROVER_assert(drop || inj == info, "an interrupted event is re-injected bit for bit (vector, type, EV, error code)");
    __CPROVER_assert(drop || (inj & SEL4_SVM_EVENT_VALID), "a re-injected event is valid");
    /* consequences the VMM relies on */
    __CPROVER_assert(!(valid && type == SEL4_SVM_EVENT_TYPE_INTR) || inj == info, "an interrupted external interrupt is never lost");
    __CPROVER_assert(!(valid && type == SEL4_SVM_EVENT_TYPE_NMI) || inj == info, "an interrupted NMI is never lost");
    __CPROVER_assert(!(valid && type == SEL4_SVM_EVENT_TYPE_EXCP && vector != 3 && vector != 4) || inj == info,
                     "an interrupted hardware exception (not #BP/#OF) is re-injected with its error code");
    __CPROVER_assert((inj & SEL4_SVM_EVENT_VALID) == 0 || (inj & (7u << 8)) != SEL4_SVM_EVENT_TYPE_SOFT,
                     "a software interrupt is never injected by the kernel");
    /* the rest of the VMCB is untouched: EXITINTINFO itself included */
    __CPROVER_assert(VMCB64(&vcpu, SEL4_SVM_VMCB_EXITINTINFO) == info, "EXITINTINFO is not written");
    for (unsigned i = 0; i < SVM_VMCB_SIZE; i += 8) {
        if (i != SEL4_SVM_VMCB_EVENTINJ) {
            __CPROVER_assert(memcmp(vcpu.vmcb + i, before + i, 8) == 0, "no other VMCB field changes");
        }
    }
#ifdef SE_EXPECT_FAIL
    /* reachability: each branch of the rule is exercised (these assertions must fail) */
    __CPROVER_assert(!(valid && type == SEL4_SVM_EVENT_TYPE_INTR && (info >> 32) != 0), "REACH: a valid INTR with an error-code half is re-injected");
    __CPROVER_assert(!(valid && type == SEL4_SVM_EVENT_TYPE_SOFT), "REACH: a software interrupt is dropped");
    __CPROVER_assert(!(valid && type == SEL4_SVM_EVENT_TYPE_EXCP && vector == 3), "REACH: #BP is dropped");
    __CPROVER_assert(!(valid && type == SEL4_SVM_EVENT_TYPE_EXCP && vector == 14 && (info & SEL4_SVM_EVENT_EV)), "REACH: #PF with error code is re-injected");
    __CPROVER_assert(valid, "REACH: a delivered event clears EVENTINJ");
#endif
    return 0;
}
