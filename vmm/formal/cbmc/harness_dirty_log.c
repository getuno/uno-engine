/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* CBMC harness: the dirty log of guest memory, kernel-patches/svm/0007 (+ vtx/0006 for Intel) in
 * src/arch/x86/kernel/ept.c — eptDirtyLookupPDE(), eptDirtyTest(), decodeX86EPTPML4DirtyLog(),
 * extracted verbatim by extract_kernel.sh. Everything around them (bitfield accessors, cap, ASID
 * lookup, IPC buffer, message registers, paddr_to_pptr) is modelled here.
 *
 * Model: a four-level EPT/NPT over 8 MiB of guest-physical memory — pml4[0] -> pdpt[0] -> pd[0..3],
 * pd[0] and pd[2] page tables (pt0, pt1), pd[1] and pd[3] large pages (no table is shared); every present
 * bit, dirty flag and page_size is nondeterministic, the rest of each entry too. The request is
 * nondeterministic: gpa anywhere in the first 8 MiB (page aligned or not), 0..DL_MAX_PAGES pages,
 * any flags, any length, call or not, cap mapped or not, ASID lookup right or wrong.
 *
 * Properties (the documentation of the invocation, sel4/arch/dirty_log.h, in both directions):
 *   - no out-of-bounds access, no overflow, every loop within its bound;
 *   - error paths: the documented error for each bad argument, and then nothing is written;
 *   - the reply: base = the first page >= gpa that has a page table or a 2 MiB page (or end),
 *     count = pages of the window, win_end = base + count pages, dirty = number of set bits,
 *     message length = 4 + bitmap words;
 *   - bit i of the bitmap is set exactly when page base + i is mapped and its last-level entry
 *     (PTE, or the 2 MiB PDE) has the dirty flag (as it was before the call);
 *   - without CLEAR no entry changes; with CLEAR a reported 4 KiB entry loses exactly its dirty
 *     flag and nothing else, a 2 MiB entry only when the window reaches the end of its mapping,
 *     every other entry stays as it was; with WRITE_PROTECT (svm/0015) every mapped 4 KiB page of the
 *     window and every 2 MiB mapping the window covers entirely lose exactly their write permission
 *     (bit 1) and nothing else; invept() is called exactly when a flag or a permission was taken.
 * -DCONFIG_X86_SVM: the AMD line (flag bit 6, only CLEAR); without it the Intel line (bit 9, START/STOP).
 * -DDL_EXPECT_FAIL: reachability witnesses (must fail).
 *   run.sh dirty_log  (cbmc harness_dirty_log.c --unwind 12 ...) */
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdlib.h>

#ifndef DL_MAX_PAGES
#define DL_MAX_PAGES 8
#endif
/* -DDL_PROP=n runs one group of properties (1 errors, 2 reply shape, 3 bitmap, 4 table changes); 0 = all.
 * The groups together are too large for one SAT instance in a few GB; run.sh runs them one by one. */
#ifndef DL_PROP
#define DL_PROP 0
#endif
#define PROP(n) (DL_PROP == 0 || DL_PROP == (n))

/* ---- kernel types and macros the extracted code uses (include/, libsel4/) ---- */
typedef uint64_t word_t;
typedef word_t vptr_t;
typedef word_t paddr_t;
typedef bool bool_t;
typedef word_t asid_t;
#define CONST
#define BIT(n) (1ul << (n))
#define MASK(n) (BIT(n) - 1ul)
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define IS_ALIGNED(n, b) (!((n) & MASK(b)))
#define seL4_PageBits 12
#define wordBits 64
/* the real IPC buffer holds 120 message words; the model's requests of <= 8 pages use 1 bitmap word, so the
 * buffer can be short (-DseL4_MsgMaxLength=8 in run.sh): the kernel's symbolic-index writes into a 121-word
 * buffer were what made the bitmap group (DL_PROP=3) exceed 400 s. Only SEL4_X86_DIRTY_LOG_MAX_PAGES depends on it. */
#ifndef seL4_MsgMaxLength
#define seL4_MsgMaxLength 120
#endif
#define n_msgRegisters 4
#define compile_assert(name, expr) _Static_assert(expr, #name);
/* The index bits are a parameter of the kernel code (GET_EPT_*_INDEX, MASK(EPT_*_INDEX_OFFSET)); the real
 * 9/9/9/9 only sets widths. The model uses 1/1/2/3: a "2 MiB region" is 8 pages, so a request of <= 8 pages
 * reaches every boundary case (region crossing, the end of a large mapping, a window that covers a whole large
 * mapping — WRITE_PROTECT of a 2 MiB entry; with 6 pages, until 20.11, that case was unreachable) while each table
 * is 2..8 words.
 * With 512-word tables one lookup through a symbolic pointer took CBMC > 80 s (byte_extract over 4 KiB). */
#define seL4_X86_EPTPML4IndexBits 1
#define seL4_X86_EPTPDPTIndexBits 1
#define seL4_X86_EPTPDIndexBits   2
#define seL4_X86_EPTPTIndexBits   3
#define N_PML4 BIT(seL4_X86_EPTPML4IndexBits)
#define N_PDPT BIT(seL4_X86_EPTPDPTIndexBits)
#define N_PD   BIT(seL4_X86_EPTPDIndexBits)
#define N_PT   BIT(seL4_X86_EPTPTIndexBits)
/* include/arch/x86/arch/kernel/ept.h (as in the kernel) */
#define EPT_PT_INDEX_BITS   seL4_X86_EPTPTIndexBits
#define EPT_PD_INDEX_BITS   seL4_X86_EPTPDIndexBits
#define EPT_PDPT_INDEX_BITS seL4_X86_EPTPDPTIndexBits
#define EPT_PML4_INDEX_BITS seL4_X86_EPTPML4IndexBits
#define EPT_PT_INDEX_OFFSET (seL4_PageBits)
#define EPT_PD_INDEX_OFFSET (EPT_PT_INDEX_OFFSET + EPT_PT_INDEX_BITS)
#define EPT_PDPT_INDEX_OFFSET (EPT_PD_INDEX_OFFSET + EPT_PD_INDEX_BITS)
#define EPT_PML4_INDEX_OFFSET (EPT_PDPT_INDEX_OFFSET + EPT_PDPT_INDEX_BITS)
#define GET_EPT_PT_INDEX(x) ( ((x) >> (EPT_PT_INDEX_OFFSET)) & MASK(EPT_PT_INDEX_BITS))
#define GET_EPT_PD_INDEX(x) ( ((x) >> (EPT_PD_INDEX_OFFSET)) & MASK(EPT_PD_INDEX_BITS))
#define GET_EPT_PDPT_INDEX(x) ( ((x) >> (EPT_PDPT_INDEX_OFFSET)) & MASK(EPT_PDPT_INDEX_BITS))
#define GET_EPT_PML4_INDEX(x) ( (((uint64_t)(x)) >> (EPT_PML4_INDEX_OFFSET)) & MASK(EPT_PML4_INDEX_BITS))
/* libsel4/arch_include/x86/sel4/arch/dirty_log.h */
#define SEL4_X86_DIRTY_LOG_CLEAR      1ul
#define SEL4_X86_DIRTY_LOG_STOP       2ul
#define SEL4_X86_DIRTY_LOG_WRITE_PROTECT 8ul
#define SEL4_X86_DIRTY_LOG_START      4ul
#define SEL4_X86_DIRTY_LOG_HDR_WORDS  4
#define SEL4_X86_DIRTY_LOG_MAX_PAGES  ((seL4_MsgMaxLength - SEL4_X86_DIRTY_LOG_HDR_WORDS) * 64ul)

/* bitfields (include/arch/x86/arch/64/mode/object/structures.bf): one 64-bit word each;
 * read = bit 0, page_size = bit 7 of a PD entry, base addresses = bits 12..50 */
typedef struct { uint64_t words[1]; } ept_pml4e_t;
typedef struct { uint64_t words[1]; } ept_pdpte_t;
typedef struct { uint64_t words[1]; } ept_pde_t;
typedef struct { uint64_t words[1]; } ept_pte_t;
#define BASE_MASK 0x0007fffffffff000ull
static inline uint64_t ept_pml4e_ptr_get_read(ept_pml4e_t *p) { return p->words[0] & 1; }
static inline uint64_t ept_pml4e_ptr_get_pdpt_base_address(ept_pml4e_t *p) { return p->words[0] & BASE_MASK; }
static inline uint64_t ept_pdpte_ptr_get_read(ept_pdpte_t *p) { return p->words[0] & 1; }
static inline uint64_t ept_pdpte_ptr_get_pd_base_address(ept_pdpte_t *p) { return p->words[0] & BASE_MASK; }
static inline uint64_t ept_pde_ptr_get_page_size(ept_pde_t *p) { return (p->words[0] >> 7) & 1; }
static inline uint64_t ept_pde_ept_pde_pt_ptr_get_pt_base_address(ept_pde_t *p) { return p->words[0] & BASE_MASK; }
static inline uint64_t ept_pte_ptr_get_read(ept_pte_t *p) { return p->words[0] & 1; }
enum { ept_pde_ept_pde_pt = 0, ept_pde_ept_pde_2m = 1 };

typedef enum { EXCEPTION_NONE, EXCEPTION_FAULT, EXCEPTION_LOOKUP_FAULT, EXCEPTION_SYSCALL_ERROR } exception_t;
enum { seL4_NoError, seL4_InvalidArgument, seL4_InvalidCapability, seL4_IllegalOperation, seL4_RangeError,
       seL4_AlignmentError, seL4_FailedLookup, seL4_TruncatedMessage, seL4_DeleteFirst, seL4_RevokeFirst, seL4_NotEnoughMemory };
struct { word_t type, rangeErrorMin, rangeErrorMax, invalidArgumentNumber, invalidCapNumber; } current_syscall_error;
#define userError(...) ((void)0)
typedef struct { int dummy; } tcb_t;
static tcb_t the_thread;
static tcb_t *ksCurThread = &the_thread;
#define NODE_STATE(x) x
#define getSyscallArg(i, buf) ((buf)[i])

/* ---- the model: five 4 KiB frames; "physical" address = frame number << 12 ---- */
#define NFRAMES 5
enum { F_PML4, F_PDPT, F_PD, F_PT0, F_PT1 };
/* five separate objects (not one 2-D array): CBMC then resolves a symbolic table pointer by a 5-way case split
 * instead of a byte offset into 20 KiB */
static uint64_t t_pml4[N_PML4], t_pdpt[N_PDPT], t_pd[N_PD], t_pt0[N_PT], t_pt1[N_PT];
static const word_t tbl_size[NFRAMES] = { N_PML4, N_PDPT, N_PD, N_PT, N_PT };
static uint64_t *const frame[NFRAMES] = { t_pml4, t_pdpt, t_pd, t_pt0, t_pt1 };
uint64_t nondet_u64(void);
bool_t nondet_bool(void);
static void *paddr_to_pptr(paddr_t p)
{
    __CPROVER_assert((p >> 12) < NFRAMES && (p & 0xfff) == 0, "the kernel only follows base addresses of present entries of the model");
    switch (p >> 12) {
    case F_PML4: return t_pml4;
    case F_PDPT: return t_pdpt;
    case F_PD: return t_pd;
    case F_PT0: return t_pt0;
    default: return t_pt1;
    }
}
/* the cap and the ASID lookup */
typedef struct { bool_t mapped; word_t base; asid_t asid; } cap_t;
static inline bool_t cap_ept_pml4_cap_get_capPML4IsMapped(cap_t c) { return c.mapped; }
static inline word_t cap_ept_pml4_cap_get_capPML4BasePtr(cap_t c) { return c.base; }
static inline asid_t cap_ept_pml4_cap_get_capPML4MappedASID(cap_t c) { return c.asid; }
typedef struct { exception_t status; ept_pml4e_t *ept; } findEPTForASID_ret_t;
static bool_t asid_lookup_ok; /* nondet: the root is (not) the one assigned to the ASID */
static findEPTForASID_ret_t findEPTForASID(asid_t asid)
{
    findEPTForASID_ret_t r;
    (void)asid;
    r.status = asid_lookup_ok ? EXCEPTION_NONE : EXCEPTION_LOOKUP_FAULT;
    r.ept = asid_lookup_ok ? (ept_pml4e_t *)frame[F_PML4] : NULL;
    return r;
}
/* the IPC buffer and the reply */
static word_t ipc[1 + seL4_MsgMaxLength];
static bool_t have_ipc_buffer;
static word_t *lookupIPCBuffer(bool_t isReceiver, tcb_t *t) { (void)isReceiver; (void)t; return have_ipc_buffer ? ipc : NULL; }
static word_t mr[4], reply_len, badge_writes, state_writes, invept_calls;
enum { badgeRegister = 1, msgInfoRegister = 2 };
enum { ThreadState_Running = 1 };
typedef struct { word_t words[1]; } seL4_MessageInfo_t;
static seL4_MessageInfo_t seL4_MessageInfo_new(word_t label, word_t caps, word_t extra, word_t length)
{ seL4_MessageInfo_t m; m.words[0] = (label << 12) | (caps << 9) | (extra << 7) | length; (void)0; return m; }
static word_t wordFromMessageInfo(seL4_MessageInfo_t m) { return m.words[0]; }
static void setRegister(tcb_t *t, int reg, word_t v) { (void)t; if (reg == badgeRegister) { badge_writes++; __CPROVER_assert(v == 0, "badge 0"); } else { reply_len = v & 0x7f; } }
static void setMR(tcb_t *t, word_t *buf, word_t i, word_t v) { (void)t; __CPROVER_assert(buf == ipc && i < 4, "message registers 0..3"); mr[i] = v; }
static void setThreadState(tcb_t *t, int s) { (void)t; __CPROVER_assert(s == ThreadState_Running, "the caller runs on"); state_writes++; }
static void invept(ept_pml4e_t *pml4) { __CPROVER_assert(pml4 == (ept_pml4e_t *)frame[F_PML4], "invept on the root of the call"); invept_calls++; }
#ifndef CONFIG_X86_SVM
/* Intel line: the CPU has (or has not) accessed/dirty flags; the ASID map entry records STOP */
static bool_t ad_supported;
static bool_t vtx_ept_ad_supported(void) { return ad_supported; }
typedef struct { word_t words[1]; } asid_map_t;
typedef struct { asid_map_t array[1]; } asid_pool_t;
static asid_pool_t pool;
static asid_pool_t *x86KSASIDTable[1] = { &pool };
#define ASID_HIGH(a) 0
#define ASID_LOW(a) 0
static asid_map_t asid_map_asid_map_ept_new(word_t ept_root, word_t stop) { asid_map_t m; m.words[0] = ept_root | (stop << 1) | 1; return m; }
#endif

/* the kernel clears a flag with __atomic_fetch_and (eptDirtyTest); counted here so that "something was
 * cleared" needs no scan of the tables after symbolic writes (that scan made the SAT formula explode) */
static word_t clears;
static uint64_t dl_fetch_and(uint64_t *p, uint64_t m) { uint64_t o = *p; *p = o & m; clears++; return o; }
#define __atomic_fetch_and(p, m, order) dl_fetch_and((p), (m))

#ifdef DL_MUTANT  /* mutant (formal/REGISTRY.toml): CLEAR takes a large page's flag even when the window ends inside it */
#include "build/dirty_log_mut_funcs.c"
#else
#include "build/dirty_log_funcs.c"
#endif

/* ---- reference: what the tables said before the call ---- */
static uint64_t b_pml4[N_PML4], b_pdpt[N_PDPT], b_pd[N_PD], b_pt0[N_PT], b_pt1[N_PT];
static uint64_t *const before[NFRAMES] = { b_pml4, b_pdpt, b_pd, b_pt0, b_pt1 };
#define PT_BASE(e) ((e) & BASE_MASK)
#define PRESENT(e) ((e) & 1)
#define PS(e) (((e) >> 7) & 1)
/* page p (first 8 MiB): the last-level entry mapping it in the snapshot, or 0 if unmapped */
/* PML4 and PDPT entries of page p present (indexes computed as the kernel does; pages past the four
 * modelled regions land on PDPT/PML4 index 1, which is 0 = unmapped) */
static bool_t levels_ok(word_t p)
{
    return PRESENT(before[F_PML4][GET_EPT_PML4_INDEX(p)]) && PRESENT(before[F_PDPT][GET_EPT_PDPT_INDEX(p)]);
}
static uint64_t ref_entry(word_t gpa, bool_t *is2m, word_t *region_end)
{
    *is2m = false; *region_end = 0;
    if (!levels_ok(gpa)) return 0;
    uint64_t pde = before[F_PD][GET_EPT_PD_INDEX(gpa)];
    if (!PRESENT(pde)) return 0;
    *region_end = (gpa | MASK(EPT_PD_INDEX_OFFSET)) + 1;
    if (PS(pde)) { *is2m = true; return pde; }
    word_t f = PT_BASE(pde) >> 12;
    uint64_t pte = before[f][GET_EPT_PT_INDEX(gpa)];
    return PRESENT(pte) ? pte : 0;
}

int main(void)
{
    /* the structure of the model: which frame each present entry points to is fixed, the bits are not */
    __CPROVER_havoc_object(t_pt0); __CPROVER_havoc_object(t_pt1);   /* whole objects at once: 1024 single writes blew up the SAT encoding */
    frame[F_PML4][0] = nondet_u64(); frame[F_PDPT][0] = nondet_u64();
    for (int i = 0; i < 4; i++) { frame[F_PD][i] = nondet_u64(); }
    frame[F_PML4][0] = (frame[F_PML4][0] & ~BASE_MASK) | ((word_t)F_PDPT << 12);
    frame[F_PDPT][0] = (frame[F_PDPT][0] & ~BASE_MASK) | ((word_t)F_PD << 12);
    frame[F_PD][0] = (frame[F_PD][0] & ~BASE_MASK & ~BIT(7)) | ((word_t)F_PT0 << 12);     /* page table */
    frame[F_PD][1] = (frame[F_PD][1] & ~BASE_MASK) | BIT(7);                                /* 2 MiB page (base: any) */
    frame[F_PD][2] = (frame[F_PD][2] & ~BASE_MASK & ~BIT(7)) | ((word_t)F_PT1 << 12);     /* page table */
    frame[F_PD][3] = (frame[F_PD][3] & ~BASE_MASK) | BIT(7);                                /* large page (or absent) */
    /* everything else stays 0: nothing above 8 MiB, one PDPT, one PD */
    for (int f = 0; f < NFRAMES; f++) { memcpy(before[f], frame[f], tbl_size[f] * sizeof(uint64_t)); }

    /* the request */
    word_t gpa, pages, flags, length;
    bool_t call;
    cap_t cap;
    __CPROVER_assume(gpa < (4ul << EPT_PD_INDEX_OFFSET)); /* first 8 MiB, any alignment */
    __CPROVER_assume(pages <= DL_MAX_PAGES);
    __CPROVER_assume(flags < 32);  /* every defined flag and one unknown bit */
    __CPROVER_assume(length <= 4);
    cap.base = cap.mapped ? (word_t)frame[F_PML4] : 0;
    asid_lookup_ok = nondet_bool(); have_ipc_buffer = nondet_bool();
#ifndef CONFIG_X86_SVM
    ad_supported = nondet_bool(); pool.array[0].words[0] = nondet_u64();
#endif
    word_t args[4] = { gpa, pages, flags, 0 };
    memset(ipc, 0, sizeof ipc);
    memset(mr, 0, sizeof mr);
    reply_len = badge_writes = state_writes = invept_calls = clears = 0;
    current_syscall_error.type = seL4_NoError;
#ifndef CONFIG_X86_SVM
    bool_t stop_before = (pool.array[0].words[0] >> 1) & 1;
#endif

    exception_t rc = decodeX86EPTPML4DirtyLog(cap, length, call, args);

    /* ---- the error paths, in the order of the code ---- */
    word_t gpa_bits = EPT_GPA_BITS;
    bool_t bad_len = length < 3;
    bool_t bad_align = !IS_ALIGNED(gpa, seL4_PageBits);
    bool_t bad_range = pages == 0 || gpa >= BIT(gpa_bits) || pages > (BIT(gpa_bits) - gpa) >> seL4_PageBits;
#ifdef CONFIG_X86_SVM
    bool_t bad_flags = (flags & ~(SEL4_X86_DIRTY_LOG_CLEAR | SEL4_X86_DIRTY_LOG_WRITE_PROTECT)) != 0;
#else
    bool_t bad_flags = (flags & ~15ul) != 0 || ((flags & 2) && (flags & 4));
#endif
    bool_t bad_cap = !cap.mapped || !asid_lookup_ok;
    bool_t bad_call = !call || !have_ipc_buffer;
#ifdef CONFIG_X86_SVM
    bool_t bad_cpu = false;
#else
    bool_t bad_cpu = !ad_supported;
#endif
    bool_t error = bad_len || bad_align || bad_range || bad_flags || bad_cap || bad_call || bad_cpu;
    __CPROVER_assert((rc == EXCEPTION_SYSCALL_ERROR) == error, "an error exactly for a bad request");
    if (bad_len) __CPROVER_assert(current_syscall_error.type == seL4_TruncatedMessage, "DOC short message: TruncatedMessage");
    else if (bad_align) __CPROVER_assert(current_syscall_error.type == seL4_AlignmentError, "DOC unaligned gpa: AlignmentError");
    else if (bad_range) __CPROVER_assert(current_syscall_error.type == seL4_RangeError && current_syscall_error.rangeErrorMin == 1, "DOC empty/too long range: RangeError");
    else if (bad_flags) __CPROVER_assert(current_syscall_error.type == seL4_InvalidArgument && current_syscall_error.invalidArgumentNumber == 2, "DOC unknown flags: InvalidArgument 2");
    else if (bad_cap) __CPROVER_assert(current_syscall_error.type == seL4_InvalidCapability && current_syscall_error.invalidCapNumber == 0, "DOC unassigned root: InvalidCapability 0");
    else if (bad_call || bad_cpu) __CPROVER_assert(current_syscall_error.type == seL4_IllegalOperation, "DOC no Call / no IPC buffer / no A-D flags: IllegalOperation");
    if (error) {
#if !PROP(1)
        return 0;
#endif
        word_t e; __CPROVER_assume(e < N_PT);
        for (int f = 0; f < NFRAMES; f++) { if (e < tbl_size[f]) __CPROVER_assert(frame[f][e] == before[f][e], "an error changes no entry"); }
        __CPROVER_assert(invept_calls == 0 && state_writes == 0 && badge_writes == 0, "an error replies nothing and flushes nothing");
        for (int i = 0; i < 1 + seL4_MsgMaxLength; i++) { __CPROVER_assert(ipc[i] == 0, "an error writes no IPC buffer word"); }
        return 0;
    }

    /* ---- the reply ---- */
    bool_t clear = (flags & SEL4_X86_DIRTY_LOG_CLEAR) != 0;
    bool_t wp = (flags & SEL4_X86_DIRTY_LOG_WRITE_PROTECT) != 0;
    word_t end = gpa + (pages << seL4_PageBits);
    word_t base = mr[0], count = mr[1], dirty = mr[2], win_end = mr[3];
    bool_t is2m; word_t region_end;
#if PROP(2)
    __CPROVER_assert(state_writes == 1 && badge_writes == 1, "one reply");
    __CPROVER_assert(gpa <= base && base <= end, "base within [gpa, end]");
    __CPROVER_assert(IS_ALIGNED(base, seL4_PageBits) && win_end == base + (count << seL4_PageBits) && win_end <= end, "the window is page aligned and inside the request");
    __CPROVER_assert(count == (end - base) >> seL4_PageBits, "the whole rest of the request fits in one window (small requests)");
    __CPROVER_assert(reply_len == SEL4_X86_DIRTY_LOG_HDR_WORDS + (count + wordBits - 1) / wordBits, "message length = 4 header words + bitmap words");
    /* base: the first page >= gpa whose PD entry is present (page table or 2 MiB page), else end */
    for (word_t p = gpa; p < base; p += BIT(seL4_PageBits)) {
        uint64_t pde = before[F_PD][GET_EPT_PD_INDEX(p)];
        bool_t has_pde = levels_ok(p) && PRESENT(pde);
        __CPROVER_assert(!has_pde, "nothing with a PD entry is skipped");
    }
    if (base < end) {
        uint64_t pde = before[F_PD][GET_EPT_PD_INDEX(base)];
        __CPROVER_assert(levels_ok(base) && PRESENT(pde), "the window starts at a page with a PD entry");
    }
#endif
#if PROP(3)
    /* the bitmap: one nondet page i of the window (= all of them), the population count over the bits */
    word_t set_bits = 0;
    for (word_t i = 0; i < count; i++) {
        set_bits += (ipc[SEL4_X86_DIRTY_LOG_HDR_WORDS + 1 + i / wordBits] >> (i % wordBits)) & 1;
    }
    __CPROVER_assert(dirty == set_bits, "dirty = number of bits set");
    word_t ni; __CPROVER_assume(ni < N_PT * 8);  /* any bit of the bitmap words */
    if (ni < count) {
        word_t p = base + (ni << seL4_PageBits);
        uint64_t e = ref_entry(p, &is2m, &region_end);
        bool_t bit = (ipc[SEL4_X86_DIRTY_LOG_HDR_WORDS + 1 + ni / wordBits] >> (ni % wordBits)) & 1;
        bool_t expect = e != 0 && (e & EPT_DIRTY_FLAG) != 0;
        __CPROVER_assert(bit == expect, "bit i <=> page base+i mapped and dirty before the call");
    } else if (ni < ((count + wordBits - 1) / wordBits) * wordBits) {
        __CPROVER_assert(((ipc[SEL4_X86_DIRTY_LOG_HDR_WORDS + 1 + ni / wordBits] >> (ni % wordBits)) & 1) == 0, "bits past count are clear");
    }
    for (int i = 0; i < 1 + SEL4_X86_DIRTY_LOG_HDR_WORDS; i++) { __CPROVER_assert(ipc[i] == 0, "the header words of the IPC buffer are not touched by the bitmap"); }
#endif
#if PROP(4)
    /* ---- what changed in the tables: one nondet entry of each table, i.e. all of them ---- */
    word_t k; __CPROVER_assume(k < N_PT);
    __CPROVER_assert(frame[F_PML4][k % N_PML4] == before[F_PML4][k % N_PML4] && frame[F_PDPT][k % N_PDPT] == before[F_PDPT][k % N_PDPT], "upper levels never change");
    bool_t something_cleared = false, something_protected = false;
    /* page tables: entry k of pt0 maps page k of region 0, of pt1 page k of region 2 (no table is shared) */
    for (int t = F_PT0; t <= F_PT1; t++) {
        word_t r = t == F_PT0 ? 0 : 2;
        word_t p = (r << EPT_PD_INDEX_OFFSET) | (k << seL4_PageBits);
        uint64_t pde = before[F_PD][r];
        uint64_t b = before[t][k], a = frame[t][k];
        bool_t in_window = base <= p && p < win_end && levels_ok(p) && PRESENT(pde) && !PS(pde);
        bool_t reported = in_window && PRESENT(b) && (b & EPT_DIRTY_FLAG);
        bool_t protect = wp && in_window && PRESENT(b);
        uint64_t want = b & ~(clear && reported ? EPT_DIRTY_FLAG : 0) & ~(protect ? EPT_WRITE_FLAG : 0);
        __CPROVER_assert(a == want, "a 4 KiB entry: CLEAR takes exactly the dirty flag of a reported page, WRITE_PROTECT exactly the write permission of a mapped page of the window, nothing else changes");
        something_cleared |= clear && reported;
        something_protected |= protect && (b & EPT_WRITE_FLAG);
    }
    /* the page directory */
    {
        word_t kd = k % N_PD;
        uint64_t b = before[F_PD][kd], a = frame[F_PD][kd];
        bool_t reported = false, reaches_end = false, covered = false;
        word_t rs = kd << EPT_PD_INDEX_OFFSET, re = rs + BIT(EPT_PD_INDEX_OFFSET);
        if (levels_ok(rs) && PRESENT(b) && PS(b)) {
            reported = (b & EPT_DIRTY_FLAG) && base < re && win_end > rs; /* the window overlaps the 2 MiB mapping */
            reaches_end = re <= win_end;
            covered = base <= rs && re <= win_end;    /* the window covers all of it */
        }
        bool_t cl = clear && reported && reaches_end, protect = wp && covered;
        uint64_t want = b & ~(cl ? EPT_DIRTY_FLAG : 0) & ~(protect ? EPT_WRITE_FLAG : 0);
        __CPROVER_assert(a == want, "a large-page entry: CLEAR takes the dirty flag only when the window reaches the end of the mapping, WRITE_PROTECT the write permission only when the window covers all of it, nothing else changes");
        something_cleared |= cl;
        something_protected |= protect && (b & EPT_WRITE_FLAG);
    }
    /* invept exactly when something was cleared — over all entries, so recomputed without k */
    bool_t any_cleared = clears != 0;
    __CPROVER_assert(clear || wp || clears == 0, "without CLEAR or WRITE_PROTECT nothing is cleared");
    __CPROVER_assert(clears <= 2 * count, "at most one clear of each kind per page of the window");
#ifdef CONFIG_X86_SVM
    __CPROVER_assert((invept_calls != 0) == any_cleared, "translations are flushed exactly when a flag or a permission was taken");
    __CPROVER_assert(invept_calls <= 1, "one flush");
#else
    bool_t toggled = (flags & (SEL4_X86_DIRTY_LOG_STOP | SEL4_X86_DIRTY_LOG_START)) != 0;
    __CPROVER_assert(invept_calls == (word_t)any_cleared + (word_t)toggled, "a flush for a cleared flag and one for START/STOP");
    bool_t stop_after = (pool.array[0].words[0] >> 1) & 1;
    __CPROVER_assert(!toggled || stop_after == ((flags & SEL4_X86_DIRTY_LOG_STOP) != 0), "STOP/START recorded in the ASID map");
    __CPROVER_assert(toggled || stop_after == stop_before, "without STOP/START the ASID map keeps its setting");
#endif
    __CPROVER_assert(!clear || !something_cleared || any_cleared, "consistency of the two views");
    __CPROVER_assert(!something_protected || any_cleared, "consistency of the two views (write protection)");
#endif
#ifdef DL_EXPECT_FAIL
    __CPROVER_assert(!(clear && any_cleared && count >= 2), "REACH: CLEAR removed a flag in a window of 2+ pages");
    __CPROVER_assert(!(base > gpa && base < end), "REACH: pages without a PD entry were skipped and the window is not empty");
    __CPROVER_assert(!(dirty >= 2), "REACH: two dirty pages reported");
    __CPROVER_assert(!(clear && (frame[F_PD][1] != before[F_PD][1])), "REACH: a 2 MiB entry was cleared");
    __CPROVER_assert(!(clear && PRESENT(before[F_PD][1]) && (before[F_PD][1] & EPT_DIRTY_FLAG) && frame[F_PD][1] == before[F_PD][1] && base < (2ul << EPT_PD_INDEX_OFFSET) && win_end > (1ul << EPT_PD_INDEX_OFFSET)), "REACH: a partly covered dirty 2 MiB entry kept its flag");
    __CPROVER_assert(!(error == false && base == end), "REACH: an empty window (nothing mapped in the request)");
    __CPROVER_assert(!(wp && PRESENT(before[F_PT0][1]) && (before[F_PT0][1] & EPT_WRITE_FLAG) && !(frame[F_PT0][1] & EPT_WRITE_FLAG)), "REACH: WRITE_PROTECT took the write permission of a 4 KiB page");
    __CPROVER_assert(!(wp && (before[F_PD][1] & EPT_WRITE_FLAG) && !(frame[F_PD][1] & EPT_WRITE_FLAG)), "REACH: WRITE_PROTECT took the write permission of a 2 MiB mapping");
    __CPROVER_assert(!(wp && PRESENT(before[F_PD][1]) && PS(before[F_PD][1]) && (before[F_PD][1] & EPT_WRITE_FLAG) && (frame[F_PD][1] & EPT_WRITE_FLAG) && base < (2ul << EPT_PD_INDEX_OFFSET) && win_end > (1ul << EPT_PD_INDEX_OFFSET)), "REACH: a partly covered 2 MiB mapping kept its write permission");
#endif
    return 0;
}
