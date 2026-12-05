/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark cell manager (spike, variant C).
 *
 * One privileged Microkit PD that owns untyped memory and creates "cells" at run time
 * with the raw seL4 API: per cell a VSpace, a CSpace (CNode), a TCB, a scheduling
 * context with its own budget/period, a notification, private frames (data, stack,
 * heap, IPC buffer, request page) and read-only copies of shared code frames.
 * Everything a cell owns is retyped from one untyped "arena"; destroying a cell is one
 * Revoke of that arena (+ deleting the code-frame copies), after which the kernel
 * zeroes the memory before it can be retyped again.
 *
 * CSpace of this PD (see cells.system):
 *   root slot 0  Microkit CNode (libmicrokit caps; own VSpace at index 3)
 *   root slot 1  CN: 2^17-slot CNode for everything we create; CN[0] is a self cap
 *   root slot 2  untyped for cell arenas      root slot 3  untyped for our own objects
 *   root slot 4  ASID pool                    root slot 5  SchedControl (core 0)
 *   root slot 6  our own TCB (authority for cell priorities)
 *
 * The spike drives itself from init(): lifecycle benchmarks, isolation tests, WASM cells.
 * All numbers printed are QEMU TCG emulator numbers.
 *
 * Hardware bring-up options (x86_64, cells/Makefile): SPARK_COM_PORT selects the console UART of
 * release builds (COM1 0x3f8 by default, COM2 0x2f8), SPARK_BLACKBOX=1 tees the console into a
 * RAM window (blackbox.h, hw/BLACKBOX.md), SPARK_FB=<phys> draws it on the screen (fbcon.h) and
 * ends with a summary page. With either of the last two the run ends with a machine reset.
 * SPARK_NET=1 adds the network console (netlog PD): port 0xcf9 then belongs to netlog, which resets
 * the machine for us at the end of the run (and for the remote client at any time). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <microkit.h>
#include <sel4/arch/mapping.h>
#include "arch.h"
#include "cell_abi.h"
#if defined(CONFIG_ARCH_X86_64) && !defined(CONFIG_PRINTING)
#include "serial16550.h"
#endif
#ifndef SPARK_BLACKBOX
#define SPARK_BLACKBOX 0
#endif
#if SPARK_BLACKBOX
#include "blackbox.h"
#endif
#ifndef SPARK_FB
#define SPARK_FB 0
#endif
#if SPARK_FB
#include "fbcon.h"
#endif
/* Hardware batch 1 (b1.h, docs/HW_BATCH_SPARK_1.md): SPARK_B1=1 adds the batch's measurements, shows the
 * answers on report pages with a data block and leaves the reset to the watchdog PD. SPARK_B1_ROLE=1:
 * first of two managers in one image - hand over to channel SPARK_B1_NEXT_CH instead of showing. */
#ifndef SPARK_B1
#define SPARK_B1 0
#endif
#ifndef SPARK_B1_ROLE
#define SPARK_B1_ROLE 0
#endif
#ifndef SPARK_B1_KLOG
#define SPARK_B1_KLOG 0
#endif
#ifndef SPARK_B1_NEXT_CH
#define SPARK_B1_NEXT_CH 1
#endif
#if SPARK_B1 && (!SPARK_FB || SPARK_BLACKBOX)
#error "SPARK_B1 needs SPARK_FB and no black box"
#endif
#if SPARK_B1
#include "b1.h"
#endif
#define SPARK_END_RESET ((SPARK_BLACKBOX || SPARK_FB) && !SPARK_B1)
#if SPARK_END_RESET
#include "x86hw.h"
#endif
#ifndef SPARK_NET
#define SPARK_NET 0
#endif
#if SPARK_NET
/* SPARK_NET=1: the console also goes into the ring that the netlog PD serves over UDP, and netlog's
 * own status lines are copied into this console (netlog/logring.h, docs/NET_I350_PLAN.md). */
#include "logring.h"
#endif
#ifndef SPARK_VARIANT
#define SPARK_VARIANT "spike"
#endif
enum { END_OK = 2, END_FAIL = 3, END_FATAL = 4 }; /* = black-box states 2..4 */

/* ------------------------------------------------------------------ CSpace names */
#define ROOT_SHIFT (seL4_WordBits - PD_ROOT_CAP_BITS)
#define ROOT(s) ((seL4_CPtr)(s) << ROOT_SHIFT)
#define CN_BITS 17
#define CN(i) (ROOT(1) | (seL4_Word)(i))
#define CN_SELF CN(0)
#define UT_CELLS ROOT(2)
#define UT_SYS ROOT(3)
#define ASID_POOL ROOT(4)
#define SCHED_CTRL ROOT(5)
#define SELF_TCB ROOT(6)
#define SELF_VSPACE 3

#define S_EP 1                /* cells -> manager: "done" (badge k) and faults (badge FAULT_BIT|k) */
#define S_REPLY 2             /* MCS reply object for fault replies */
#define S_SYS_FIRST 8         /* our own objects: window page tables, shared code frames, temps */
#define S_SYS_END 1024
#define S_FAULT(k) (1024 + (k))
#define S_DONE(k) (1536 + (k))
#define S_ARENA(k) (2048 + (k))
#define CELL_SLOTS 384
#define S_CELL(k) (4096 + (seL4_Word)(k) * CELL_SLOTS)
#define MAX_CELLS 330   /* S_CELL(MAX_CELLS) must stay inside the 2^17-slot CNode */
#define FAULT_BIT (1ul << 62)

/* per-cell slot layout inside S_CELL(k) */
enum { SL_CNODE, SL_VSPACE, SL_TCB, SL_SC, SL_NTFN, SL_DYN };
#define SC_BITS 8 /* 256 B: core + 8 refills */
#define CELL_PRIO 100

/* our own windows (virtual addresses in this PD) */
#define MGR_LOAD_WIN 0x8000000000ul  /* temporary RW view of code frames while loading */
#define MGR_PAGE_WIN 0x8100000000ul  /* request page of cell k at + k * 4 KiB */

/* ------------------------------------------------------------------ console */
uintptr_t uart_base = 1;      /* PL011, release config on aarch64 only */
uintptr_t tsc_info_base = 1;  /* x86_64: bootinfo TSC frequency */
uintptr_t triv_elf = 1, triv_elf_size = 1, wasm_elf = 1, wasm_elf_size = 1, module_cwasm = 1, module_cwasm_size = 1;

#if SPARK_NET
uintptr_t nl_ring_base = 1, nl_diag_base = 1;
static uint64_t nl_diag_pos;
#endif

static uint64_t con_chars; /* characters written to the console so far (what a line costs: see dg below) */
static void put_c(char c)
{
    con_chars++;
#if SPARK_BLACKBOX
    bb_put(c); /* every console byte, before it goes out (a stuck UART must not lose it) */
#endif
#if SPARK_NET
    nl_ring_putc(nl_ring_base, c); /* the network console reads it from here */
#endif
#if SPARK_FB
    fb_putc(c); /* the screen: on servers without serial-over-LAN the only output we can see */
#endif
#if defined(CONFIG_ARCH_AARCH64)
    if (uart_base > 1) {
        volatile uint32_t *u = (volatile uint32_t *)uart_base;
        if (c == '\n') { while (u[6] & (1 << 5)) {} u[0] = '\r'; }
        while (u[6] & (1 << 5)) {}
        u[0] = (uint32_t)c;
        return;
    }
#endif
#if defined(CONFIG_PRINTING)
    seL4_DebugPutChar(c);
#elif defined(CONFIG_ARCH_X86_64)
    /* release kernel: our own 16550 at SPARK_COM_PORT through an I/O port cap (com_init() in init) */
    if (c == '\n') com_putc('\r');
    com_putc(c);
#else
    (void)c;
#endif
}
static void put_s(const char *s) { while (*s) put_c(*s++); }
/* netlog's new status lines (link, addresses, errors) -> our console; called between our own lines */
static void net_pump(void)
{
#if SPARK_NET
    nl_diag_pump(nl_diag_base, &nl_diag_pos, put_c);
#endif
}
#if SPARK_B1
static void b1_log(const char *s) { put_s(s); }
/* The verdict and the reset line are in the ring, not yet with the network client, which polls. netlog
 * passes the reset on to the watchdog PD as soon as a recently seen client has read them (3 s at most,
 * at once when nobody is connected); the manager's own request, which follows, is the bound if it does not. */
static void b1_net_tail(uint64_t hz)
{
#if SPARK_NET
    nl_ring_request_reset(nl_ring_base);
    hw_delay_us(hz, 4000000);
#else
    (void)hz;
#endif
}
#endif
static void put_u(uint64_t v)
{
    char b[24]; int i = 23; b[i] = 0;
    do { b[--i] = '0' + v % 10; v /= 10; } while (v);
    put_s(&b[i]);
}
static void put_x(uint64_t v)
{
    put_s("0x");
    for (int i = 60; i >= 0; i -= 4) put_c("0123456789abcdef"[(v >> i) & 15]);
}
static uint64_t ns(uint64_t ticks)
{
    uint64_t f = freq(); /* no 128-bit division in a freestanding PD */
    return ticks / f * 1000000000ull + ticks % f * 1000000000ull / f;
}
#if SPARK_FB
/* What the final screen page shows: verdicts, a few of the BENCH numbers, the CPU-limit kills. */
#define SUM_TESTS 24
static const char *sum_test[SUM_TESTS];
static bool sum_ok[SUM_TESTS];
static unsigned sum_n;
enum { K_SETUP, K_CREATE, K_DESTROY, K_RTT, K_WASM_FIRST, K_WASM_NOOP, K_FIB25, K_MAX };
static const char *const sum_key[K_MAX] = {
    "mgr_setup_ns", "trivial_x1_create_reused_arena", "trivial_x1_destroy_reclaim", "mgr_cell_roundtrip_avg_ns",
    "wasm_very_first_request_ns", "wasm_request_fresh_instance_noop", "wasm_fib25_in_cell_ns",
};
static uint64_t sum_val[K_MAX];
static bool sum_have[K_MAX];
static uint64_t kill_expiries, kill_cpu_us; /* the last CPU-limit kill */
static struct { uint64_t expiries, cpu_us, wall_us; bool have; } sum_spin, sum_fib;
static void sum_record(const char *name, uint64_t v)
{
    for (int k = 0; k < K_MAX; k++) {
        const char *a = name, *b = sum_key[k];
        while (*a && *a == *b) { a++; b++; }
        if (!*a && !*b) { sum_val[k] = v; sum_have[k] = true; }
    }
}
#endif
static void bench(const char *name, uint64_t v, const char *unit)
{
    put_s("BENCH "); put_s(name); put_c(' '); put_u(v); put_c(' '); put_s(unit); put_c('\n');
#if SPARK_FB
    sum_record(name, v);
#endif
    net_pump();
}
/* seL4 invocations made by the manager on the create/destroy paths (for hardware estimates) */
static uint64_t n_inv;
#define INV(x) (n_inv++, (x))

#if SPARK_END_RESET
static void fb_summary(const char *fatal);
/* End of a hardware run: finalise the black box, show the final screen page, then reset the machine
 * so that the GRUB default (Ubuntu) boots again. `fatal`: what failed, if the manager gave up. */
static __attribute__((noreturn)) void spike_end(uint32_t state, const char *fatal)
{
#if SPARK_BLACKBOX
    uint32_t crc = 0;
    state = bb_finish(state, &crc);
    put_s("SPARK-BBOX END state "); put_u(state); put_s(" len "); put_u(bb_len); put_s(" crc32 "); put_x(crc);
    put_s(" boot_id "); put_x(bb_id); put_s(" -> machine reset\n");
#endif
#if SPARK_FB
    put_s("CELLMGR final page on the screen for "); put_u(SPARK_FB_FINAL_HOLD_MS / 1000); put_s(" s, then machine reset\n");
    fb_summary(fatal);
#endif
    (void)state; (void)fatal;
    net_pump();
#if !defined(CONFIG_PRINTING)
    com_drain();
#endif
#if SPARK_NET
    /* netlog owns port 0xcf9: it resets as soon as a connected client has read the end of the log
     * (3 s at most). It runs at a higher priority, so this wait does not hold it up. */
    nl_ring_request_reset(nl_ring_base);
    hw_delay_us(freq(), 6000000);
    put_s("SPARK reset through netlog had no effect, trying the keyboard controller\n");
#else
    hw_reset_cf9(freq());
    put_s("SPARK reset via port 0xcf9 had no effect, trying the keyboard controller\n");
#endif
#if !defined(CONFIG_PRINTING)
    com_drain();
#endif
    hw_reset_kbd(freq());
    put_s("SPARK machine reset failed, halting\n");
    for (;;) seL4_Yield();
}
#endif

static __attribute__((noreturn)) void die(const char *what, seL4_Error e)
{
    put_s("CELLMGR FATAL: "); put_s(what); put_s(" error "); put_u(e); put_c('\n');
#if SPARK_B1
    {   /* show what was collected so far, with the reason on the final page */
        struct fb_str b = { .n = 0 };
        fs_s(&b, "FATAL: "); fs_s(&b, what); fs_s(&b, " (error "); fs_u(&b, e); fs_c(&b, ')');
        b1_verdict(0, b.s);
        b1_set(B1_fatal, 1);
        b1_show(SPARK_VARIANT);
    }
#endif
#if SPARK_END_RESET
    spike_end(END_FATAL, what);
#endif
    for (;;) seL4_Yield();
}
#define CHECK(expr, what) do { seL4_Error _e = (expr); if (_e != seL4_NoError) die(what, _e); } while (0)

void *memcpy(void *d, const void *s, size_t n) { char *a = d; const char *b = s; while (n--) *a++ = *b++; return d; }
void *memset(void *d, int c, size_t n) { char *a = d; while (n--) *a++ = (char)c; return d; }

/* ------------------------------------------------------------------ object allocation */
/* Bump allocator over one untyped into a CN slot range; tracks the untyped's watermark
 * exactly the way the kernel aligns objects, so we know the real memory per cell. */
struct alloc { seL4_CPtr ut; seL4_Word next, end; uint64_t wm; };
#define PAGE_SIZE_ (1ull << seL4_PageBits)

static seL4_Word alloc_at(struct alloc *a, seL4_Word slot, seL4_Word type, seL4_Word param, seL4_Word mem_bits)
{
    CHECK(INV(seL4_Untyped_Retype(a->ut, type, param, CN_SELF, 0, 0, slot, 1)), "retype");
    a->wm = ((a->wm + (1ull << mem_bits) - 1) & ~((1ull << mem_bits) - 1)) + (1ull << mem_bits);
    return slot;
}
static seL4_Word alloc_new(struct alloc *a, seL4_Word type, seL4_Word param, seL4_Word mem_bits)
{
    if (a->next >= a->end) die("out of CN slots", 0);
    return alloc_at(a, a->next++, type, param, mem_bits);
}
/* Same, but report failure (arena exhausted = the cell hit its memory limit). */
static bool try_alloc_page(struct alloc *a, seL4_Word *slot)
{
    if (a->next >= a->end) return false;
    if (INV(seL4_Untyped_Retype(a->ut, OBJ_PAGE, 0, CN_SELF, 0, 0, a->next, 1)) != seL4_NoError) return false;
    a->wm = ((a->wm + PAGE_SIZE_ - 1) & ~(PAGE_SIZE_ - 1)) + PAGE_SIZE_;
    *slot = a->next++;
    return true;
}

static seL4_Error cn_copy(seL4_Word dst, seL4_Word src, seL4_CapRights_t r)
{
    return INV(seL4_CNode_Copy(CN_SELF, dst, CN_BITS, CN_SELF, src, CN_BITS, r));
}
static seL4_Error cn_mint(seL4_Word dst, seL4_Word src, seL4_CapRights_t r, seL4_Word badge)
{
    return seL4_CNode_Mint(CN_SELF, dst, CN_BITS, CN_SELF, src, CN_BITS, r, badge);
}

/* Map a frame; create missing translation tables from `a` on the way. */
static unsigned pt_count;
static void map_frame(struct alloc *a, seL4_CPtr vspace, seL4_Word frame_slot, seL4_Word va, seL4_CapRights_t r, int exec)
{
    for (int i = 0; i < 4; i++) {
        seL4_Error e = INV(arch_page_map(CN(frame_slot), vspace, va, r, exec));
        if (e == seL4_NoError) return;
        if (e != seL4_FailedLookup) die("page map", e);
        seL4_Word missing = seL4_MappingFailedLookupLevel();
        seL4_Word pt = alloc_new(a, arch_pt_type(missing), 0, seL4_PageTableBits);
        CHECK(INV(arch_pt_map(CN(pt), missing, vspace, va)), "page table map");
        pt_count++;
    }
    die("page map: too many levels", 0);
}

/* ------------------------------------------------------------------ programs */
struct prog {
    const char *name;
    seL4_Word entry;
    seL4_Word text_slot, n_text;     /* shared 2 MiB frames at CELL_VA_TEXT */
    seL4_Word module_slot, n_module; /* shared 2 MiB frames at CELL_VA_MODULE */
    seL4_Word module_size;
    seL4_Word data_pages;            /* private .data+.bss pages at CELL_VA_DATA */
};
static struct alloc sys;
#define LARGE (1ul << seL4_LargePageBits)
#define PAGE (1ul << seL4_PageBits)

struct elf64_ehdr { uint8_t ident[16]; uint16_t type, machine; uint32_t version; uint64_t entry, phoff, shoff;
                    uint32_t flags; uint16_t ehsize, phentsize, phnum, shentsize, shnum, shstrndx; };
struct elf64_phdr { uint32_t type, flags; uint64_t offset, vaddr, paddr, filesz, memsz, align; };

/* Copy `n` bytes from `src` into new shared 2 MiB frames; the manager writes them through
 * a temporary mapping that is removed afterwards (nobody keeps write access to code). */
static seL4_Word make_code_frames(seL4_Word n_large, void (*fill)(char *dst, void *ctx), void *ctx)
{
    seL4_Word first = sys.next;
    for (seL4_Word i = 0; i < n_large; i++) alloc_new(&sys, OBJ_LARGE, 0, seL4_LargePageBits);
    seL4_Word tmp = sys.next; sys.next += n_large;
    for (seL4_Word i = 0; i < n_large; i++) {
        CHECK(cn_copy(tmp + i, first + i, seL4_AllRights), "copy code frame");
        map_frame(&sys, SELF_VSPACE, tmp + i, MGR_LOAD_WIN + i * LARGE, seL4_ReadWrite, 0);
    }
    fill((char *)MGR_LOAD_WIN, ctx);
    /* cache maintenance ranges must not cross a frame */
    for (seL4_Word i = 0; i < n_large; i++)
        CHECK(arch_sync_code(SELF_VSPACE, MGR_LOAD_WIN + i * LARGE, MGR_LOAD_WIN + (i + 1) * LARGE), "cache sync");
    for (seL4_Word i = 0; i < n_large; i++) CHECK(seL4_CNode_Delete(CN_SELF, tmp + i, CN_BITS), "unmap code");
    return first;
}

struct elf_ctx { const char *img; const struct elf64_ehdr *eh; };
static void fill_elf(char *dst, void *p)
{
    struct elf_ctx *c = p;
    for (int i = 0; i < c->eh->phnum; i++) {
        const struct elf64_phdr *ph = (const void *)(c->img + c->eh->phoff + i * c->eh->phentsize);
        if (ph->type != 1 || !ph->filesz) continue;
        /* text segments at their vaddr; the .data load image at its LMA (paddr) inside text */
        seL4_Word at = ph->vaddr < CELL_VA_DATA ? ph->vaddr : ph->paddr;
        memcpy(dst + (at - CELL_VA_TEXT), c->img + ph->offset, ph->filesz);
    }
}
struct blob_ctx { const char *src; seL4_Word n; };
static void fill_blob(char *dst, void *p) { struct blob_ctx *c = p; memcpy(dst, c->src, c->n); }

static void load_prog(struct prog *pr, const char *name, uintptr_t img, uintptr_t img_size, uintptr_t module, uintptr_t module_size)
{
    const struct elf64_ehdr *eh = (const void *)img;
    if (img_size < sizeof(*eh) || eh->ident[0] != 0x7f || eh->ident[1] != 'E') die("bad cell ELF", 0);
    seL4_Word text_end = CELL_VA_TEXT, data_end = CELL_VA_DATA;
    for (int i = 0; i < eh->phnum; i++) {
        const struct elf64_phdr *ph = (const void *)(img + eh->phoff + i * eh->phentsize);
        if (ph->type != 1) continue;
        if (ph->vaddr < CELL_VA_TEXT) die("cell ELF below text", 0);
        if (ph->vaddr < CELL_VA_DATA) {
            if (ph->vaddr + ph->memsz > text_end) text_end = ph->vaddr + ph->memsz;
        } else {
            if (ph->vaddr + ph->memsz > data_end) data_end = ph->vaddr + ph->memsz;
            if (ph->paddr + ph->filesz > text_end) text_end = ph->paddr + ph->filesz;
        }
    }
    pr->name = name;
    pr->entry = eh->entry;
    pr->n_text = (text_end - CELL_VA_TEXT + LARGE - 1) / LARGE;
    pr->data_pages = (data_end - CELL_VA_DATA + PAGE - 1) / PAGE;
    struct elf_ctx ec = { (const char *)img, eh };
    pr->text_slot = make_code_frames(pr->n_text, fill_elf, &ec);
    pr->module_size = module_size;
    pr->n_module = module ? (module_size + LARGE - 1) / LARGE : 0;
    if (module) {
        struct blob_ctx bc = { (const char *)module, module_size };
        pr->module_slot = make_code_frames(pr->n_module, fill_blob, &bc);
    }
    put_s("CELLMGR program '"); put_s(name); put_s("': entry "); put_x(pr->entry);
    put_s(", text "); put_u(text_end - CELL_VA_TEXT); put_s(" B in "); put_u(pr->n_text);
    put_s(" shared 2 MiB frame(s), data+bss "); put_u(pr->data_pages); put_s(" page(s)");
    if (module) { put_s(", module "); put_u(module_size); put_s(" B"); }
    put_c('\n');
}

/* ------------------------------------------------------------------ cells */
struct cls {
    const char *name;
    struct prog *prog;
    seL4_Word arena_bits, first_k, n;
    seL4_Word heap_large, stack_pages;
    seL4_Word budget_us, period_us;
    bool timeout_ep;
    uint64_t cpu_limit_us;
    seL4_Word heap_pages;   /* 4 KiB heap pages mapped at creation (after any 2 MiB ones) */
    seL4_Word heap_demand;  /* >0: heap of this many bytes, pages mapped on first touch */
    seL4_Word stack_max;    /* >stack_pages: stack may grow to this many pages on first touch */
};

#define DMAP_HEAP_PAGES 256  /* demand-paged heap window: up to 1 MiB in this spike */
#define DMAP_WORDS ((DMAP_HEAP_PAGES + 64) / 64)
#define FAULT_AROUND 4       /* pages mapped per demand fault, in the growth direction */
struct cell {
    bool live;
    const struct cls *cl;
    struct alloc a;
    seL4_Word copies_first, copies_n;
    volatile struct cell_page *pg;
    unsigned long seq;
    uint64_t cpu_us;       /* consumed CPU reported by timeout faults in the current request */
    unsigned timeouts;
    unsigned timeouts_total; /* since the cell was created (the per-request count restarts in post()) */
    seL4_Word last_fault_label;
    seL4_Word heap_bytes;   /* heap window [CELL_VA_HEAP, +heap_bytes) */
    unsigned demand_faults;
    uint64_t dmap[DMAP_WORDS]; /* demand-paged pages already mapped: heap pages, then stack pages */
    bool busy;              /* a request is in flight: only then may the cell say "done" */
    bool last_fault_ifetch; /* the last fault was a VMFault on an instruction fetch */
    seL4_Word page_slot;    /* the cell's request page (its own mapping), for the remap test */
};
static struct cell cells[MAX_CELLS];
static uint64_t cell_bytes_last;

static seL4_Word cs(const struct cell *c, seL4_Word i) { return S_CELL(c - cells) + i; }

static void cell_create(int k, const struct cls *cl)
{
    struct cell *c = &cells[k];
    if (c->live) die("cell already live", 0);
    const struct prog *pr = cl->prog;
    c->cl = cl; c->live = true; c->busy = false; c->seq = 0; c->cpu_us = 0; c->timeouts = 0; c->timeouts_total = 0; c->last_fault_label = 0; c->demand_faults = 0;
    c->heap_bytes = cl->heap_demand ? cl->heap_demand : cl->heap_large * LARGE + cl->heap_pages * PAGE;
    memset(c->dmap, 0, sizeof(c->dmap));
    if (cl->heap_demand > DMAP_HEAP_PAGES * PAGE || cl->stack_max > 64) die("demand window too big", 0);
    c->a = (struct alloc){ .ut = CN(S_ARENA(k)), .next = S_CELL(k) + SL_DYN, .end = S_CELL(k) + CELL_SLOTS, .wm = 0 };
    c->copies_first = c->a.next; c->copies_n = pr->n_text + pr->n_module; c->a.next += c->copies_n;
    seL4_CPtr vs = CN(cs(c, SL_VSPACE));

    /* 1. 2 MiB heap frames first, so the arena needs no padding for them */
    seL4_Word heap0 = c->a.next;
    for (seL4_Word i = 0; i < cl->heap_large; i++) alloc_new(&c->a, OBJ_LARGE, 0, seL4_LargePageBits);
    /* 2. address space */
    alloc_at(&c->a, cs(c, SL_VSPACE), OBJ_VSPACE, 0, seL4_VSpaceBits);
    CHECK(INV(arch_asid_assign(ASID_POOL, vs)), "asid assign");
    for (seL4_Word i = 0; i < cl->heap_large; i++)
        map_frame(&c->a, vs, heap0 + i, CELL_VA_HEAP + i * LARGE, seL4_ReadWrite, 0);
    for (seL4_Word i = 0; i < cl->heap_pages; i++)
        map_frame(&c->a, vs, alloc_new(&c->a, OBJ_PAGE, 0, seL4_PageBits), CELL_VA_HEAP + cl->heap_large * LARGE + i * PAGE,
                  seL4_ReadWrite, 0);
    /* 3. shared code: read-only copies of the program's and module's frames */
    for (seL4_Word i = 0; i < pr->n_text; i++) {
        CHECK(cn_copy(c->copies_first + i, pr->text_slot + i, seL4_CanRead), "copy text");
        map_frame(&c->a, vs, c->copies_first + i, CELL_VA_TEXT + i * LARGE, seL4_CanRead, 1);
    }
    for (seL4_Word i = 0; i < pr->n_module; i++) {
        seL4_Word s = c->copies_first + pr->n_text + i;
        CHECK(cn_copy(s, pr->module_slot + i, seL4_CanRead), "copy module");
        map_frame(&c->a, vs, s, CELL_VA_MODULE + i * LARGE, seL4_CanRead, 1);
    }
    /* 4. private 4 KiB frames: .data/.bss, request page, stack (guard page below), IPC buffer */
    for (seL4_Word i = 0; i < pr->data_pages; i++)
        map_frame(&c->a, vs, alloc_new(&c->a, OBJ_PAGE, 0, seL4_PageBits), CELL_VA_DATA + i * PAGE, seL4_ReadWrite, 0);
    seL4_Word page = alloc_new(&c->a, OBJ_PAGE, 0, seL4_PageBits);
    map_frame(&c->a, vs, page, CELL_VA_SHARED, seL4_ReadWrite, 0);
    c->page_slot = page;
    seL4_Word view = c->a.next++;  /* our own mapping of the request page: derived from the arena too */
    CHECK(cn_copy(view, page, seL4_ReadWrite), "copy page view");
    map_frame(&sys, SELF_VSPACE, view, MGR_PAGE_WIN + (seL4_Word)k * PAGE, seL4_ReadWrite, 0);
    c->pg = (volatile struct cell_page *)(MGR_PAGE_WIN + (seL4_Word)k * PAGE);
    for (seL4_Word i = 0; i < cl->stack_pages; i++)
        map_frame(&c->a, vs, alloc_new(&c->a, OBJ_PAGE, 0, seL4_PageBits), CELL_VA_STACK_TOP - (i + 1) * PAGE, seL4_ReadWrite, 0);
    seL4_Word ipc = alloc_new(&c->a, OBJ_PAGE, 0, seL4_PageBits);
    map_frame(&c->a, vs, ipc, CELL_VA_IPCBUF, seL4_ReadWrite, 0);
    /* 5. small kernel objects, largest first */
    alloc_at(&c->a, cs(c, SL_TCB), seL4_TCBObject, 0, seL4_TCBBits);
    alloc_at(&c->a, cs(c, SL_CNODE), seL4_CapTableObject, CELL_CNODE_BITS, CELL_CNODE_BITS + seL4_SlotBits);
    alloc_at(&c->a, cs(c, SL_SC), seL4_SchedContextObject, SC_BITS, SC_BITS);
    alloc_at(&c->a, cs(c, SL_NTFN), seL4_NotificationObject, 0, seL4_NotificationBits);
    cell_bytes_last = c->a.wm;
    /* 6. the cell's own CSpace: wait on its notification, send "done" to us. Nothing else. */
    CHECK(INV(seL4_CNode_Copy(CN(cs(c, SL_CNODE)), CELL_CAP_NTFN, CELL_CNODE_BITS, CN_SELF, cs(c, SL_NTFN), CN_BITS,
                              seL4_CanRead)), "cell ntfn cap");
    CHECK(INV(seL4_CNode_Copy(CN(cs(c, SL_CNODE)), CELL_CAP_MGR, CELL_CNODE_BITS, CN_SELF, S_DONE(k), CN_BITS,
                              seL4_CanWrite)), "cell mgr cap");
    /* 7. thread: CSpace with a 60-bit guard (cptrs 0..15), VSpace, IPC buffer */
    seL4_CPtr tcb = CN(cs(c, SL_TCB));
    CHECK(INV(seL4_TCB_Configure(tcb, CN(cs(c, SL_CNODE)), seL4_CNode_CapData_new(0, seL4_WordBits - CELL_CNODE_BITS).words[0],
                             vs, 0, CELL_VA_IPCBUF, CN(ipc))), "tcb configure");
    /* 8. CPU: own scheduling context (budget/period), priority below ours, faults to us */
    CHECK(INV(seL4_SchedControl_ConfigureFlags(SCHED_CTRL, CN(cs(c, SL_SC)), cl->budget_us, cl->period_us, 0, (seL4_Word)k, 0)),
          "sched control");
    CHECK(INV(seL4_TCB_SetSchedParams(tcb, SELF_TCB, 0, CELL_PRIO, CN(cs(c, SL_SC)), CN(S_FAULT(k)))), "sched params");
    if (cl->timeout_ep) CHECK(INV(seL4_TCB_SetTimeoutEndpoint(tcb, CN(S_FAULT(k)))), "timeout ep");
    /* 9. go */
    seL4_UserContext ctx = {0};
    seL4_Word args[4] = { c->heap_bytes, pr->module_size, 0, 0 };
    arch_set_entry(&ctx, pr->entry, CELL_VA_STACK_TOP, args);
    CHECK(INV(seL4_TCB_WriteRegisters(tcb, true, 0, ARCH_ENTRY_REGS, &ctx)), "write registers");
}

static void cell_destroy(int k)
{
    struct cell *c = &cells[k];
    if (!c->live) return;
    /* copies of shared code frames are not derived from the arena: delete (= unmap) them */
    for (seL4_Word i = 0; i < c->copies_n; i++) CHECK(INV(seL4_CNode_Delete(CN_SELF, c->copies_first + i, CN_BITS)), "delete copy");
    /* everything else the cell had, including our view of its page, goes with the arena */
    CHECK(INV(seL4_CNode_Revoke(CN_SELF, S_ARENA(k), CN_BITS)), "revoke arena");
    c->live = false;
}

/* ------------------------------------------------------------------ events */
static const char *fault_name(seL4_Word l)
{
    switch (l) {
    case seL4_Fault_VMFault: return "VMFault";
    case seL4_Fault_UserException: return "UserException";
    case seL4_Fault_CapFault: return "CapFault";
    case seL4_Fault_UnknownSyscall: return "UnknownSyscall";
    case seL4_Fault_Timeout: return "Timeout";
    default: return "other";
    }
}

static unsigned quiet_faults;
/* The console is synchronous and slow: every character is drawn on the screen and then waits for the
 * 16550 (one character time, 87 us at 115200 baud on a real UART; two VM exits under KVM). The manager
 * runs above every cell, so while it writes a line no cell runs: the "CPU limit exceeded" line below
 * (~89 characters) holds the whole machine for ~7.7 ms on hardware. That is what the one 8.6 ms answer
 * of the neighbour was in the Q3a experiment below: the line was written inside the
 * neighbour's request. A loop that measures latency therefore sets kill_line_deferred and writes the
 * line with kill_line_flush() when it is done. dg: what the fault handler did, for such loops. */
static struct {
    uint64_t faults;        /* timeout faults handled */
    uint64_t faults_cell0;  /* those of cell 0 (the neighbour of the latency loops) */
    uint64_t fault_at;      /* when the last one reached us (TSC) */
    uint64_t kill_ticks;    /* TSC ticks spent writing kill lines */
    uint64_t kill_chars;    /* their characters */
    uint64_t destroy_ticks; /* TSC ticks spent destroying killed cells */
} dg;
static bool kill_line_deferred;
/* Rehearsal of a real UART under an emulator: the kill line takes at least this long (0: as it comes). */
static uint64_t kill_line_min_ticks;
static struct { bool have; int k; unsigned timeouts; uint64_t cpu_us; } kill_note;
static void kill_line(int k, unsigned timeouts, uint64_t cpu_us)
{
    uint64_t t = now(), ch = con_chars;
    put_s("CELLMGR cell "); put_u(k); put_s(": CPU limit exceeded after "); put_u(timeouts);
    put_s(" budget expiries, "); put_u(cpu_us); put_s(" us consumed -> killed\n");
    while (now() - t < kill_line_min_ticks) {}
    dg.kill_ticks += now() - t; dg.kill_chars += con_chars - ch;
}
static void kill_line_flush(void)
{
    if (kill_note.have) kill_line(kill_note.k, kill_note.timeouts, kill_note.cpu_us);
    kill_note.have = false;
}
/* Returns true if the cell was killed. */
static bool handle_fault(int k, seL4_MessageInfo_t tag)
{
    struct cell *c = &cells[k];
    seL4_Word l = seL4_MessageInfo_get_label(tag);
    c->last_fault_label = l;
    c->last_fault_ifetch = l == seL4_Fault_VMFault && seL4_GetMR(seL4_VMFault_PrefetchFault);
    if (l == seL4_Fault_Timeout) {
        /* budget exhausted: account CPU, then either resume (reply) or kill */
        dg.faults++; dg.fault_at = now();
        if (k == 0) dg.faults_cell0++;
        c->timeouts++;
        c->timeouts_total++;
        c->cpu_us += seL4_GetMR(seL4_Timeout_Consumed);
        if (c->cpu_us <= c->cl->cpu_limit_us) {
            seL4_Send(CN(S_REPLY), seL4_MessageInfo_new(0, 0, 0, 0));
            return false;
        }
        if (kill_line_deferred) {
            kill_line_flush(); /* an earlier one, if a loop forgot it */
            kill_note.have = true; kill_note.k = k; kill_note.timeouts = c->timeouts; kill_note.cpu_us = c->cpu_us;
        } else {
            kill_line(k, c->timeouts, c->cpu_us);
        }
#if SPARK_FB
        kill_expiries = c->timeouts; kill_cpu_us = c->cpu_us;
#endif
    } else if (l == seL4_Fault_VMFault && !seL4_GetMR(seL4_VMFault_PrefetchFault) &&
               ((c->cl->heap_demand && seL4_GetMR(seL4_VMFault_Addr) >= CELL_VA_HEAP &&
                 seL4_GetMR(seL4_VMFault_Addr) < CELL_VA_HEAP + c->heap_bytes) ||
                (c->cl->stack_max > c->cl->stack_pages && seL4_GetMR(seL4_VMFault_Addr) < CELL_VA_STACK_TOP &&
                 seL4_GetMR(seL4_VMFault_Addr) >= CELL_VA_STACK_TOP - c->cl->stack_max * PAGE))) {
        /* demand paging: first touch of a heap/stack page -> fresh zeroed frames from the cell's
         * own arena, the faulting page plus up to FAULT_AROUND-1 unmapped neighbours in the
         * growth direction (heap up, stack down); an exhausted arena is the cell's memory limit */
        seL4_Word va = seL4_GetMR(seL4_VMFault_Addr) & ~(PAGE - 1);
        bool heap = va >= CELL_VA_HEAP && va < CELL_VA_HEAP + c->heap_bytes, ok = true;
        unsigned mapped = 0;
        for (int i = 0; ok && i < FAULT_AROUND; i++) {
            seL4_Word p = heap ? va + i * PAGE : va - i * PAGE, bit, f;
            if (heap ? p >= CELL_VA_HEAP + c->heap_bytes : p < CELL_VA_STACK_TOP - c->cl->stack_max * PAGE) break;
            bit = heap ? (p - CELL_VA_HEAP) / PAGE : DMAP_HEAP_PAGES + (CELL_VA_STACK_TOP - PAGE - p) / PAGE;
            if (c->dmap[bit / 64] & (1ull << (bit % 64))) { if (i == 0) ok = false; break; }
            ok = c->a.wm + 4 * PAGE <= (1ull << c->cl->arena_bits) && try_alloc_page(&c->a, &f);
            if (!ok) break;
            map_frame(&c->a, CN(cs(c, SL_VSPACE)), f, p, seL4_ReadWrite, 0);
            c->dmap[bit / 64] |= 1ull << (bit % 64);
            mapped++;
        }
        if (mapped) {
            c->demand_faults++;
            seL4_Send(CN(S_REPLY), seL4_MessageInfo_new(0, 0, 0, 0));
            return false;
        }
        put_s("CELLMGR cell "); put_u(k); put_s(": memory limit reached at "); put_u(c->a.wm); put_s(" B -> killed\n");
    } else {
        if (!quiet_faults) {
            put_s("CELLMGR cell "); put_u(k); put_s(": "); put_s(fault_name(l));
            if (l == seL4_Fault_VMFault) {
                put_s(" ip "); put_x(seL4_GetMR(seL4_VMFault_IP)); put_s(" addr "); put_x(seL4_GetMR(seL4_VMFault_Addr));
                put_s(seL4_GetMR(seL4_VMFault_PrefetchFault) ? " (instruction fetch)" : " (data access)");
                put_s(" fsr "); put_x(seL4_GetMR(seL4_VMFault_FSR));
            }
            put_s(" -> killed\n");
        }
    }
    uint64_t t_destroy = now();
    cell_destroy(k);
    dg.destroy_ticks += now() - t_destroy;
    return true;
}

/* Wait until cell k answers (0) or dies (-1). Faults of other cells are handled meanwhile. */
static int wait_done(int k)
{
    for (;;) {
        seL4_Word badge;
        seL4_MessageInfo_t tag = seL4_Recv(CN(S_EP), &badge, CN(S_REPLY));
        int from = (int)(badge & 0xffff);
        if (badge & FAULT_BIT) {
            if (handle_fault(from, tag) && from == k) return -1;
            continue;
        }
        if (from >= MAX_CELLS || !cells[from].live) continue;
        if (cells[from].busy) {
            cells[from].busy = false;
            if (from == k) return 0;
            continue; /* answer of another in-flight request; the spike drives one at a time */
        }
        /* "done" without a request: protocol violation (e.g. a cell flooding us) -> kill */
        put_s("CELLMGR cell "); put_u(from); put_s(": unsolicited message -> killed\n");
        cell_destroy(from);
    }
}

static void post(int k, unsigned long cmd, unsigned long a0, unsigned long a1)
{
    struct cell *c = &cells[k];
    volatile struct cell_page *p = c->pg;
    p->seq = ++c->seq; p->cmd = cmd; p->arg[0] = a0; p->arg[1] = a1; p->status = 0; p->log_len = 0;
    c->cpu_us = 0; c->timeouts = 0; c->busy = true;
    __asm__ volatile("" ::: "memory");
    seL4_Signal(CN(cs(c, SL_NTFN)));
}

/* Synchronous request; returns -1 if the cell died. */
static int request(int k, unsigned long cmd, unsigned long a0, unsigned long a1)
{
    post(k, cmd, a0, a1);
    if (wait_done(k) < 0) return -1;
    return cells[k].pg->status == ST_OK && cells[k].pg->seq == cells[k].seq ? 0 : -2;
}

static void print_log(int k)
{
    /* the page is writable by the cell: read the length once and bound it */
    volatile struct cell_page *p = cells[k].pg;
    unsigned long n = p->log_len;
    if (n > CELL_LOG_MAX) n = CELL_LOG_MAX;
    for (unsigned long i = 0; i < n; i++) {
        char ch = p->log[i];
        put_c((ch >= 32 && ch < 127) || ch == '\n' ? ch : '?');
    }
}

/* ------------------------------------------------------------------ stats */
struct stat { uint64_t n, sum, min, max; };
static void st_add(struct stat *s, uint64_t v) { s->n++; s->sum += v; if (!s->min || v < s->min) s->min = v; if (v > s->max) s->max = v; }
static void st_report(const char *name, struct stat *s)
{
    put_s("BENCH "); put_s(name); put_s(" avg "); put_u(s->n ? s->sum / s->n : 0); put_s(" min "); put_u(s->min);
    put_s(" max "); put_u(s->max); put_s(" ns (n="); put_u(s->n); put_s(")\n");
#if SPARK_FB
    sum_record(name, s->n ? s->sum / s->n : 0);
#endif
}

/* ------------------------------------------------------------------ the spike */
/* Test verdicts; counted for the black box's final state (the printed lines are unchanged). */
static unsigned n_pass, n_fail;
#if SPARK_B1
static uint32_t iso_mask;   /* bit i: test number i passed */
static int lc_field = -1;   /* b1 field of the next lifecycle() run's first number, -1: none */
#endif
static void verdict(bool pass, const char *name)
{
    put_s(pass ? "ISOLATION PASS\n" : "ISOLATION FAIL\n");
#if SPARK_B1
    if (pass && n_pass + n_fail < 32) iso_mask |= 1u << (n_pass + n_fail);
#endif
    if (pass) n_pass++; else n_fail++;
#if SPARK_FB
    if (sum_n < SUM_TESTS) { sum_test[sum_n] = name; sum_ok[sum_n++] = pass; }
#else
    (void)name;
#endif
}

static struct prog p_triv, p_wasm;
/* WASM cells run on a partial budget with timeout faults on both architectures. (On x86 this
 * needs the patched kernel: upstream seL4 16.0 computed an APIC/TSC ratio of 0 in QEMU TCG and
 * never raised a budget timer interrupt, docs/KERNEL_PATCHES.md.) */
#define WASM_BUDGET 5000
static struct cls c_triv = { .name = "trivial", .prog = &p_triv, .arena_bits = 17, .first_k = 0, .n = 256,
                             .stack_pages = 4, .budget_us = 2000, .period_us = 10000, .timeout_ep = true,
                             .cpu_limit_us = 10000 };
static struct cls c_spin = { .name = "spin", .prog = &p_triv, .arena_bits = 17, .first_k = 0, .n = 256,
                             .stack_pages = 4, .budget_us = 1000, .period_us = 5000, .timeout_ep = true,
                             .cpu_limit_us = 10000 };
/* one trivial cell with a 2 MiB heap page (arena 4 MiB): W^X test at the large page size */
static struct cls c_triv_big = { .name = "trivial_2M_heap", .prog = &p_triv, .arena_bits = 22, .first_k = 320, .n = 1,
                                 .heap_large = 1, .stack_pages = 4, .budget_us = 2000, .period_us = 10000,
                                 .timeout_ep = true, .cpu_limit_us = 10000 };
/* full budget = plain round robin, no timeout faults: for the raw switch cost */
static struct cls c_rr = { .name = "rr", .prog = &p_triv, .arena_bits = 17, .first_k = 0, .n = 256,
                           .stack_pages = 4, .budget_us = 10000, .period_us = 10000 };
/* WASM cells, three memory strategies for the heap */
static struct cls c_wasm = { .name = "wasm_eager4M", .prog = &p_wasm, .arena_bits = 23, .first_k = 256, .n = 32,
                             .heap_large = 2, .stack_pages = 64, .budget_us = WASM_BUDGET, .period_us = 10000,
                             .timeout_ep = true, .cpu_limit_us = 200000 };
/* same, full budget (no throttling) for clean per-request timings */
static struct cls c_wasm_rr = { .name = "wasm_rr", .prog = &p_wasm, .arena_bits = 23, .first_k = 256, .n = 32,
                                .heap_large = 2, .stack_pages = 64, .budget_us = 10000, .period_us = 10000 };
static struct cls c_wasm_small = { .name = "wasm_eager384K", .prog = &p_wasm, .arena_bits = 21, .first_k = 288, .n = 16,
                                   .heap_pages = 96, .stack_pages = 64, .budget_us = WASM_BUDGET, .period_us = 10000,
                                   .timeout_ep = true, .cpu_limit_us = 200000 };
/* heap and stack on demand: 1 MiB heap window, stack 16 KiB mapped + up to 256 KiB on first touch */
static struct cls c_wasm_demand = { .name = "wasm_demand", .prog = &p_wasm, .arena_bits = 21, .first_k = 304, .n = 16,
                                    .heap_demand = 1 << 20, .stack_pages = 4, .stack_max = 64, .budget_us = WASM_BUDGET,
                                    .period_us = 10000, .timeout_ep = true, .cpu_limit_us = 200000 };

static void carve(struct cls *cl)
{
    CHECK(seL4_Untyped_Retype(UT_CELLS, seL4_UntypedObject, cl->arena_bits, CN_SELF, 0, 0, S_ARENA(cl->first_k), cl->n),
          "carve arenas");
}

static void name_cat(char *d, const char *a, const char *b)
{
    while (*a) *d++ = *a++;
    while (*b) *d++ = *b++;
    *d = 0;
}

static void lifecycle(struct cls *cl, int rounds, int alive)
{
    struct stat cr = {0}, cr_fresh = {0}, first = {0}, again = {0}, de = {0}, init = {0};
    uint64_t inv_cr = 0, inv_de = 0, bytes = 0, faults = 0;
    bool wasm = cl->prog == &p_wasm;
    unsigned long cmd = wasm ? CMD_WASM_RUN : CMD_SUM;
    for (int r = 0; r < rounds; r++) {
        for (int i = 0; i < alive; i++) {
            int k = cl->first_k + i;
            uint64_t i0 = n_inv, t0 = now();
            cell_create(k, cl);
            uint64_t t1 = now();
            inv_cr += n_inv - i0;
            if (request(k, cmd, 1, 1000) != 0) { print_log(k); die("first request failed", 0); }
            uint64_t t2 = now();
            if (wasm) st_add(&init, ns(cells[k].pg->init_ticks));
            if (request(k, cmd, 1, 1000) != 0) die("second request failed", 0);
            uint64_t t3 = now();
            st_add(r == 0 ? &cr_fresh : &cr, ns(t1 - t0)); st_add(&first, ns(t2 - t1)); st_add(&again, ns(t3 - t2));
            bytes += cells[k].a.wm; faults += cells[k].demand_faults;
        }
        for (int i = 0; i < alive; i++) {
            uint64_t i0 = n_inv, t0 = now();
            cell_destroy(cl->first_k + i);
            st_add(&de, ns(now() - t0));
            inv_de += n_inv - i0;
        }
    }
    uint64_t n = (uint64_t)rounds * alive;
    put_s("lifecycle "); put_s(cl->name); put_s(": "); put_u(rounds); put_s(" rounds x "); put_u(alive);
    put_s(" cells alive at once; per cell: "); put_u(bytes / n); put_s(" B of untyped after 2 requests, ");
    put_u(inv_cr / n); put_s(" seL4 calls to create, "); put_u(inv_de / n); put_s(" to destroy");
    if (cl->heap_demand) { put_s(", "); put_u(faults / n); put_s(" demand-paging faults"); }
    put_c('\n');
    char nm[64], pre[40], num[8];
    int ni = 0, a = alive;
    do { num[ni++] = '0' + a % 10; a /= 10; } while (a);
    char xs[10] = "_x"; for (int i = 0; i < ni; i++) xs[2 + i] = num[ni - 1 - i]; xs[2 + ni] = 0;
    name_cat(pre, cl->name, xs);
    name_cat(nm, pre, "_create_fresh_arena"); st_report(nm, &cr_fresh);
    name_cat(nm, pre, "_create_reused_arena"); st_report(nm, &cr);
    name_cat(nm, pre, "_first_request"); st_report(nm, &first);
    if (wasm) { name_cat(nm, pre, "_first_request_runtime_init"); st_report(nm, &init); }
    name_cat(nm, pre, "_next_request"); st_report(nm, &again);
    name_cat(nm, pre, "_destroy_reclaim"); st_report(nm, &de);
#if SPARK_B1
    if (lc_field >= 0) {
        const struct stat *v[5] = { &cr_fresh, &cr, &first, &again, &de };
        for (int i = 0; i < 5; i++) b1_set((enum b1_field)(lc_field + i), v[i]->n ? v[i]->sum / v[i]->n : 0);
        b1_set((enum b1_field)(lc_field + 5), bytes / n / 1024);
        lc_field = -1;
    }
#endif
}

static void switch_cost(void)
{
    cell_create(0, &c_rr);
    request(0, CMD_PING, 0, 0);
    const int N = 2000;
    uint64_t t0 = now();
    for (int i = 0; i < N; i++) request(0, CMD_PING, 0, 0);
    bench("mgr_cell_roundtrip_avg_ns", ns(now() - t0) / N, "ns");
#if SPARK_B1
    b1_set(B1_rtt_ns, ns(now() - t0) / N);
#endif
    cell_destroy(0);
}

static bool neighbours_ok(void)
{
    bool ok0 = request(0, CMD_SUM, 100, 0) == 0 && cells[0].pg->result[0] == 4950;
    bool ok2 = request(2, CMD_SUM, 100, 0) == 0 && cells[2].pg->result[0] == 4950;
    return ok0 && ok2;
}

/* Cell `bad` (class cl) misbehaves between two live trivial neighbours 0 and 2. PASS = it was
 * killed (with `ifetch`: by a VMFault on an instruction fetch, i.e. by execute-never) and both
 * neighbours still answer correctly. */
static void misbehave(int bad, const struct cls *cl, unsigned long cmd, unsigned long arg, const char *what, bool ifetch)
{
    cell_create(0, &c_triv);
    cell_create(bad, cl);
    cell_create(2, &c_triv);
    if (request(0, CMD_SUM, 100, 0) || request(bad, CMD_SUM, 100, 0) || request(2, CMD_SUM, 100, 0)) die("pre-check", 0);
    put_s("test: "); put_s(what); put_s(": ");
    int r = request(bad, cmd, arg, 0);
    bool ok = neighbours_ok();
    if (r != -1 && !cells[bad].live) r = -1; /* killed while we served the neighbours */
    bool how = !ifetch || (cells[bad].last_fault_label == seL4_Fault_VMFault && cells[bad].last_fault_ifetch);
    put_s(r == -1 ? (how ? "cell killed" : "cell killed, but NOT by an instruction-fetch fault") : "cell NOT stopped (completed)");
    put_s(ok ? "; neighbours answer correctly\n" : "; NEIGHBOUR BROKEN\n");
    verdict(r == -1 && how && ok, what);
    cell_destroy(0); cell_destroy(bad); cell_destroy(2);
}

/* Boot-time guard (meant for production too): a cell that jumps into its own data page must
 * die on an instruction-fetch fault. A kernel or SDK that ignores execute-never (e.g. upstream
 * seL4 on x86_64) stops the manager here instead of silently running cells without W^X. */
static void nx_selftest(void)
{
    cell_create(0, &c_triv);
    int r = request(0, CMD_EXEC_DATA, 0, 0);
    if (r != -1 || cells[0].last_fault_label != seL4_Fault_VMFault || !cells[0].last_fault_ifetch)
        die("execute-never self-test: data page executable", 0);
    cell_destroy(0);
    put_s("CELLMGR execute-never self-test: ok (instruction-fetch fault)\n");
}

/* W^X at every kind of data page and both page sizes the manager maps (4 KiB, 2 MiB); then a
 * positive control: the request page remapped executable (Page_Map over the existing mapping)
 * runs the same code, and remapped execute-never again it faults. */
static void wx_tests(void)
{
    put_s("--- W^X: execute from each kind of data page (cell 320 misbehaves between cells 0 and 2) ---\n");
    const unsigned long log_va = CELL_VA_SHARED + offsetof(struct cell_page, log);
    misbehave(320, &c_triv_big, CMD_EXEC_AT, 0, "execute from own stack (4 KiB page)", true);
    misbehave(320, &c_triv_big, CMD_EXEC_AT, log_va, "execute from the request page shared with the manager (4 KiB)", true);
    misbehave(320, &c_triv_big, CMD_EXEC_AT, CELL_VA_IPCBUF + PAGE / 2, "execute from own IPC buffer page (4 KiB)", true);
    misbehave(320, &c_triv_big, CMD_EXEC_AT, CELL_VA_HEAP, "execute from own heap (2 MiB page)", true);

    put_s("test: remap the request page executable, execute, remap execute-never, execute: ");
    cell_create(0, &c_triv); cell_create(1, &c_triv); cell_create(2, &c_triv);
    seL4_CPtr vs = CN(cs(&cells[1], SL_VSPACE));
    CHECK(arch_page_map(CN(cells[1].page_slot), vs, CELL_VA_SHARED, seL4_ReadWrite, 1), "remap executable");
    bool ran = request(1, CMD_EXEC_AT, log_va, 0) == 0 && cells[1].pg->result[0] == CELL_EXEC_OK;
    CHECK(arch_page_map(CN(cells[1].page_slot), vs, CELL_VA_SHARED, seL4_ReadWrite, 0), "remap execute-never");
    int r = request(1, CMD_EXEC_AT, log_va, 0);
    bool how = r == -1 && cells[1].last_fault_label == seL4_Fault_VMFault && cells[1].last_fault_ifetch;
    bool ok = neighbours_ok();
    put_s(ran ? "ran while executable; " : "did NOT run while executable; ");
    put_s(how ? "instruction-fetch fault after remap -> killed" : "NOT stopped after remap");
    put_s(ok ? "; neighbours answer correctly\n" : "; NEIGHBOUR BROKEN\n");
    verdict(ran && how && ok, "request page remapped executable, then execute-never");
    for (int k = 0; k < 3; k++) cell_destroy(k);
}

static void isolation(void)
{
    put_s("--- isolation tests (3 live trivial cells; the middle one misbehaves) ---\n");
    struct { unsigned long cmd, arg; const char *what; } t[] = {
        { CMD_TOUCH, 0x10000000ul, "read unmapped address" },
        { CMD_TOUCH, MGR_PAGE_WIN, "read the manager's view of request pages (not mapped in the cell)" },
        { CMD_TOUCH, 0xffff000000000000ul, "read a kernel address" },
        { CMD_WRITE_TEXT, 0, "write into own code (shared, read-only)" },
        { CMD_EXEC_DATA, 0, "execute from own data page" },
        { CMD_FLOOD, 0, "keep sending 'done' to the manager without a request" },
    };
    for (unsigned i = 0; i < sizeof(t) / sizeof(t[0]); i++)
        misbehave(1, &c_triv, t[i].cmd, t[i].arg, t[i].what, t[i].cmd == CMD_EXEC_DATA);

    /* spinning cell: budget 1 ms / 5 ms, timeout faults to us, killed after 10 ms of CPU;
     * meanwhile its neighbour keeps answering */
    put_s("test: cell spins forever (budget 1 ms / 5 ms, CPU limit 10 ms per request): ");
    cell_create(1, &c_spin);
    cell_create(0, &c_triv);
    uint64_t t0 = now();
    kill_line_deferred = true; /* the kill line is not part of the neighbour's answer (see handle_fault) */
    post(1, CMD_SPIN, 0, 0);
    unsigned pings = 0;
    struct stat lat = {0};
    while (cells[1].live && pings < 100000) {
        uint64_t a = now();
        if (request(0, CMD_PING, 0, 0) != 0) die("neighbour died", 0);
        st_add(&lat, ns(now() - a));
        pings++;
    }
    uint64_t t1 = now();
    kill_line_deferred = false;
    kill_line_flush();
    put_s("killed after "); put_u(ns(t1 - t0) / 1000); put_s(" us wall, neighbour answered "); put_u(pings);
    put_s(" pings meanwhile\n");
    st_report("neighbour_ping_while_spinner", &lat);
#if SPARK_FB
    sum_spin.expiries = kill_expiries; sum_spin.cpu_us = kill_cpu_us; sum_spin.wall_us = ns(t1 - t0) / 1000;
    sum_spin.have = !cells[1].live;
#endif
#if SPARK_B1
    b1_set(B1_spin_expiries, kill_expiries); b1_set(B1_spin_cpu_us, kill_cpu_us); b1_set(B1_spin_wall_us, ns(t1 - t0) / 1000);
#endif
    verdict(pings > 0 && !cells[1].live, "cell spins forever: stopped by the 10 ms CPU limit");
    cell_destroy(0);
    cell_destroy(1);
}

static void wasm_cells(void)
{
    put_s("--- WASM cells: Wasmtime runtime + AOT module in each cell, fresh instance per request ---\n");
    int k = c_wasm.first_k;
    uint64_t t0 = now();
    cell_create(k, &c_wasm_rr);
    uint64_t t1 = now();
    if (request(k, CMD_WASM_RUN, 1, 1000) != 0) { print_log(k); die("wasm first request", 0); }
    uint64_t t2 = now();
    print_log(k);
    put_s("(the very first WASM request also pays QEMU's one-off translation of the runtime code)\n");
    bench("wasm_very_first_create_ns", ns(t1 - t0), "ns");
    bench("wasm_very_first_request_ns", ns(t2 - t1), "ns");
    bench("wasm_very_first_runtime_init_ns", ns(cells[k].pg->init_ticks), "ns");
#if SPARK_B1
    b1_set(B1_wasm_first_create_ns, ns(t1 - t0)); b1_set(B1_wasm_first_req_ns, ns(t2 - t1));
    b1_set(B1_wasm_init_ns, ns(cells[k].pg->init_ticks));
#endif
    bench("wasm_result_run1000", cells[k].pg->result[0], "primes");
    struct stat s = {0};
    for (int i = 0; i < 50; i++) {
        uint64_t a = now();
        if (request(k, CMD_WASM_RUN, 0, 0) != 0) die("wasm noop", 0);
        st_add(&s, ns(now() - a));
    }
    st_report("wasm_request_fresh_instance_noop", &s);
    if (request(k, CMD_WASM_RUN, 2, 25) != 0) die("wasm fib", 0);
    bench("wasm_fib25", cells[k].pg->result[0], "value");
    bench("wasm_fib25_in_cell_ns", ns(cells[k].pg->result[1]), "ns");
#if SPARK_B1
    b1_set(B1_wasm_noop_ns, s.n ? s.sum / s.n : 0); b1_set(B1_wasm_fib25_ns, ns(cells[k].pg->result[1]));
#endif
    if (request(k, CMD_WASM_STATS, 0, 0) != 0) die("wasm stats", 0);
    bench("wasm_cell_heap_in_use_bytes", cells[k].pg->result[0], "B");
    bench("wasm_cell_heap_high_water_bytes", cells[k].pg->result[1], "B");
    cell_destroy(k);
    /* a guest that computes far too long: fib(40) is killed by the CPU limit (budget expiries) */
    cell_create(k, &c_wasm);
    if (request(k, CMD_WASM_RUN, 0, 0) != 0) die("wasm warm-up", 0);
    {
        uint64_t a = now();
        int r = request(k, CMD_WASM_RUN, 2, 40);
        put_s("test: WASM guest fib(40) with a 200 ms CPU limit: ");
        uint64_t wall_us = ns(now() - a) / 1000;
        put_s(r == -1 ? "cell killed" : "NOT stopped"); put_s(" after "); put_u(wall_us); put_s(" us wall\n");
#if SPARK_FB
        sum_fib.expiries = kill_expiries; sum_fib.cpu_us = kill_cpu_us; sum_fib.wall_us = wall_us; sum_fib.have = r == -1;
#endif
#if SPARK_B1
        b1_set(B1_fib40_expiries, kill_expiries); b1_set(B1_fib40_cpu_us, kill_cpu_us); b1_set(B1_fib40_wall_us, wall_us);
#endif
        verdict(r == -1, "WASM fib(40): stopped by the 200 ms CPU limit");
    }
    cell_destroy(k);

#if SPARK_B1
#define LC(f) (lc_field = (f))
#else
#define LC(f) ((void)0)
#endif
    LC(B1_wasm4m1_create_fresh_ns); lifecycle(&c_wasm, 10, 1);
    LC(B1_wasm4m32_create_fresh_ns); lifecycle(&c_wasm, 2, 32);
    LC(B1_wasm384k_create_fresh_ns); lifecycle(&c_wasm_small, 10, 16);
    LC(B1_wasmdemand_create_fresh_ns); lifecycle(&c_wasm_demand, 10, 16);
}

#if SPARK_B1
/* ================================================================== hardware batch 1 */
/* ---- samples: percentiles need the whole set */
#define B1_SAMPLES 131072
static uint32_t samp[B1_SAMPLES];
static void samp_sift(uint32_t *a, unsigned root, unsigned end)
{
    for (;;) {
        unsigned c = 2 * root + 1;
        if (c >= end) break;
        if (c + 1 < end && a[c + 1] > a[c]) c++;
        if (a[root] >= a[c]) break;
        uint32_t t = a[root]; a[root] = a[c]; a[c] = t; root = c;
    }
}
static void samp_sort(uint32_t *a, unsigned n) /* heap sort: no recursion, no bad case */
{
    for (unsigned i = n / 2; i-- > 0; ) samp_sift(a, i, n);
    for (unsigned e = n; e-- > 1; ) { uint32_t t = a[0]; a[0] = a[e]; a[e] = t; samp_sift(a, 0, e); }
}
struct dist { uint64_t n, min, avg, p50, p99, max; };
static struct dist samp_dist(uint32_t *a, unsigned n)
{
    struct dist d = {0};
    if (!n) return d;
    uint64_t sum = 0;
    for (unsigned i = 0; i < n; i++) sum += a[i];
    samp_sort(a, n);
    d.n = n; d.min = a[0]; d.max = a[n - 1]; d.avg = sum / n;
    d.p50 = a[n / 2]; d.p99 = a[n - 1 - (n - 1) / 100];
    return d;
}
static uint32_t clamp32(uint64_t v) { return v > 0xffffffffull ? 0xffffffffu : (uint32_t)v; }

/* ---- the kernel's budget timer, tick by tick (question 2 at the kernel level; evidence for question 1).
 * A cell spins on the S1-E product budget (1 ms, period 1 ms + 1 us, timeout faults). For every expiry:
 * what the kernel says the cell consumed, and the TSC time from our reply to the next fault. */
static struct cls c_tick = { .name = "tick", .prog = &p_triv, .arena_bits = 17, .first_k = 0, .n = 256,
                             .stack_pages = 4, .budget_us = 1000, .period_us = 1001, .timeout_ep = true,
                             .cpu_limit_us = ~0ull };
#define B1_TICKS 2000
static struct dist tick_cons, tick_tsc;
static void b1_ticks(void)
{
    static uint32_t tsc_ns[B1_TICKS];
    b1_phase("budget timer precision: 2000 expiries of a 1 ms budget", 30);
    put_s("--- B1: budget timer precision, 2000 expiries of a 1 ms budget (period 1 ms + 1 us) ---\n");
    cell_create(1, &c_tick);
    if (request(1, CMD_PING, 0, 0) != 0) die("tick: warm-up", 0);
    post(1, CMD_SPIN, 0, 0);
    uint64_t prev = now();
    for (int i = -2; i < B1_TICKS; i++) { /* the first two expiries are warm-up */
        seL4_Word badge;
        seL4_MessageInfo_t tag = seL4_Recv(CN(S_EP), &badge, CN(S_REPLY));
        uint64_t t = now();
        if (badge != (FAULT_BIT | 1) || seL4_MessageInfo_get_label(tag) != seL4_Fault_Timeout) die("tick: unexpected message", 0);
        if (i >= 0) { samp[i] = clamp32(seL4_GetMR(seL4_Timeout_Consumed)); tsc_ns[i] = clamp32(ns(t - prev)); }
        prev = now();
        seL4_Send(CN(S_REPLY), seL4_MessageInfo_new(0, 0, 0, 0));
    }
    cell_destroy(1);
    tick_cons = samp_dist(samp, B1_TICKS);
    tick_tsc = samp_dist(tsc_ns, B1_TICKS);
    b1_set(B1_tick_n, B1_TICKS);
    b1_set(B1_tick_cons_min_us, tick_cons.min); b1_set(B1_tick_cons_avg_us, tick_cons.avg);
    b1_set(B1_tick_cons_p99_us, tick_cons.p99); b1_set(B1_tick_cons_max_us, tick_cons.max);
    b1_set(B1_tick_tsc_min_ns, tick_tsc.min); b1_set(B1_tick_tsc_avg_ns, tick_tsc.avg);
    b1_set(B1_tick_tsc_p99_ns, tick_tsc.p99); b1_set(B1_tick_tsc_max_ns, tick_tsc.max);
    put_s("B1 tick: kernel-consumed us min "); put_u(tick_cons.min); put_s(" avg "); put_u(tick_cons.avg);
    put_s(" p99 "); put_u(tick_cons.p99); put_s(" max "); put_u(tick_cons.max);
    put_s("; reply-to-fault ns min "); put_u(tick_tsc.min); put_s(" avg "); put_u(tick_tsc.avg);
    put_s(" p99 "); put_u(tick_tsc.p99); put_s(" max "); put_u(tick_tsc.max); put_c('\n');
}

/* ---- anomaly A: the neighbour's worst answer while a cell spins was 8.97 ms (average 5.9 us).
 * Hypothesis: that is the neighbour's OWN test budget (2 ms every 10 ms): ~10^4 pings use it up, and
 * the cell then waits for its next refill - the spinner has nothing to do with it. The spinner's real
 * effect on a same-priority neighbour is one wait for the rest of the spinner's 1 ms budget, once per
 * spinner period. Four runs separate the two: neighbour throttled or on a full budget, spinner or not. */
/* A long answer (> 0.1 ms), and what the manager did inside that request: where its time went. */
struct nev {
    uint32_t idx, at_us, d_us;  /* which ping, when it started (from the start of the run), how long it took */
    uint32_t faults;            /* timeout faults (budget expiries of any cell) handled inside it */
    uint32_t own;               /* those of the neighbour itself */
    uint32_t to_fault_us;       /* ping start -> the last of them reached the manager (the spinner's slice) */
    uint32_t line_us, destroy_us; /* inside it: writing the kill line to the console, destroying the cell */
};
#define NB_EV 24
struct neigh {
    struct dist d;
    uint64_t over100_n, over100_sum_us, over1200_n, own_exp, spin_exp, wall_us;
    struct nev ev[NB_EV], mx;   /* the first NB_EV long answers; the longest one */
    struct nev kp;              /* the answer during which the spinner was killed (the last one of the run) */
    unsigned n_ev;
    uint32_t first_us, line_chars;
};
static struct neigh nb[4];
static const char *const nb_name[4] = { "2ms/10ms + spinner", "full    + spinner", "2ms/10ms alone", "full    alone" };
/* One run. defer: the spinner's kill line is written after the run, not inside the neighbour's request.
 * line_min_us: a kill line written inside the request takes at least this long (0: as it comes). */
static void neigh_run(struct neigh *r, const struct cls *ncl, bool spin, bool defer, uint32_t line_min_us)
{
    memset(r, 0, sizeof(*r));
    cell_create(0, ncl);
    if (spin) cell_create(1, &c_spin);
    for (int i = 0; i < 100; i++) if (request(0, CMD_PING, 0, 0) != 0) die("neighbour warm-up", 0);
    cells[0].timeouts_total = 0;
    /* give the neighbour a fresh budget before the run: wait out one of its periods */
    hw_delay_us(freq(), 12000);
    uint64_t chars0 = dg.kill_chars;
    kill_line_deferred = defer;
    kill_line_min_ticks = (uint64_t)line_min_us * freq() / 1000000;
    uint64_t t0 = now(), t_end = t0 + freq() / 1000 * 66;
    if (spin) post(1, CMD_SPIN, 0, 0);
    unsigned n = 0;
    uint64_t f0 = 0, o0 = 0, l0 = 0, x0 = 0, a = t0, d = 0;
#define NEV_OF_THIS_PING { .idx = n, .at_us = clamp32(ns(a - t0) / 1000), .d_us = clamp32(d / 1000), \
                           .faults = (uint32_t)(dg.faults - f0), .own = (uint32_t)(dg.faults_cell0 - o0), \
                           .to_fault_us = dg.faults > f0 ? clamp32(ns(dg.fault_at - a) / 1000) : 0, \
                           .line_us = clamp32(ns(dg.kill_ticks - l0) / 1000), \
                           .destroy_us = clamp32(ns(dg.destroy_ticks - x0) / 1000) }
    while ((spin ? cells[1].live : now() < t_end) && n < B1_SAMPLES) {
        f0 = dg.faults; o0 = dg.faults_cell0; l0 = dg.kill_ticks; x0 = dg.destroy_ticks;
        a = now();
        if (request(0, CMD_PING, 0, 0) != 0) die("neighbour died", 0);
        d = ns(now() - a);
        if (n == 0) r->first_us = clamp32(d / 1000);
        if (spin && !cells[1].live) { struct nev e = NEV_OF_THIS_PING; r->kp = e; } /* the loop ends here */
        if (d > 100000) {
            struct nev e = NEV_OF_THIS_PING;
            if (r->n_ev < NB_EV) r->ev[r->n_ev++] = e;
            if (e.d_us >= r->mx.d_us) r->mx = e;
            r->over100_n++; r->over100_sum_us += d / 1000;
        }
        if (d > 1200000) r->over1200_n++;
        samp[n++] = clamp32(d);
    }
#undef NEV_OF_THIS_PING
    r->wall_us = ns(now() - t0) / 1000;
    kill_line_deferred = false;
    kill_line_min_ticks = 0;
    kill_line_flush();
    r->line_chars = (uint32_t)(dg.kill_chars - chars0);
    r->own_exp = cells[0].timeouts_total;
    r->spin_exp = spin ? cells[1].timeouts : 0;
    r->d = samp_dist(samp, n);
    cell_destroy(0);
    cell_destroy(1);
}
static void b1_neigh(int v, const struct cls *ncl, bool spin)
{
    struct neigh *r = &nb[v];
    neigh_run(r, ncl, spin, true, 0);
    enum b1_field f = (enum b1_field)(B1_a_thr_spin_pings + v * (B1_a_full_spin_pings - B1_a_thr_spin_pings));
    b1_set(f, r->d.n); b1_set(f + 1, r->d.avg); b1_set(f + 2, r->d.p99); b1_set(f + 3, r->d.max / 1000);
    b1_set(f + 4, r->over100_n); b1_set(f + 5, r->over100_sum_us); b1_set(f + 6, r->over1200_n);
    b1_set(f + 7, r->own_exp); b1_set(f + 8, r->spin_exp);
    put_s("B1 neighbour ["); put_s(nb_name[v]); put_s("]: "); put_u(r->d.n); put_s(" pings in "); put_u(r->wall_us);
    put_s(" us, avg "); put_u(r->d.avg); put_s(" ns, p99 "); put_u(r->d.p99); put_s(" ns, max "); put_u(r->d.max / 1000);
    put_s(" us; over 100 us: "); put_u(r->over100_n); put_s(" (sum "); put_u(r->over100_sum_us); put_s(" us), over 1.2 ms: ");
    put_u(r->over1200_n); put_s("; neighbour's own budget expiries "); put_u(r->own_exp); put_s(", spinner's "); put_u(r->spin_exp);
    if (r->over100_n) {
        /* what the manager saw inside the longest answer: no expiry in it = the time went somewhere else (under
         * an emulator: the host took the CPU away; on hardware that would be an SMI or an interrupt storm) */
        put_s("; longest: ping "); put_u(r->mx.idx); put_s(" at "); put_u(r->mx.at_us); put_s(" us, budget expiries in it ");
        put_u(r->mx.faults); put_s(" (own "); put_u(r->mx.own); put_s("), the last one after "); put_u(r->mx.to_fault_us);
        put_s(" us, kill line "); put_u(r->mx.line_us); put_s(" us");
    }
    put_c('\n');
}

/* ---- Q3a: the neighbour on a FULL budget next to the spinner answered once in
 * 8613 us (hardware), although the spinner can hold it for one of its budgets (1 ms) at most.
 * Cause: the last ping of the run contains the manager's own "CPU limit
 * exceeded ... killed" console line - the spinner's 11th expiry arrives inside that ping, the manager
 * (priority 200, above every cell) writes ~89 characters through the polled 16550 before it goes back to
 * the neighbour. 1 ms of spinner + 88 character times of 86.8 us = 8.6 ms on a real UART; under KVM a
 * character costs two VM exits instead. Proof by measurement, SPARK_Q3A_REPS runs of each kind:
 *   mode 0  kill line written inside the request (the original run): the longest answer is the LAST ping of every
 *           run, and it is the spinner's slice + the time the manager spent on the line;
 *   mode 1  kill line deferred (the fix; the four runs above use it): nothing above one spinner budget;
 *   mode 2  as mode 1, neighbour on a 5 ms round-robin budget: the ~1 ms waits come more often. They are the
 *           moments the spinner gets the CPU ahead of the neighbour: the end of the neighbour's round-robin
 *           quantum, or a spinner refill that arrives while the manager runs (queue head, schedule());
 *   mode 3  as mode 0, the line made as slow as on the real UART (Q3A_UART_LINE_US; nothing changes on
 *           hardware, where the line is slower than that by itself): the 8.6 ms seen on hardware, under an emulator;
 *   mode 4  as mode 3 next to the 2 ms / 10 ms neighbour (row 1 of the table, 8608 us on hardware): the answer
 *           with the kill cannot be shorter than slice + line, whatever the neighbour's own budget does;
 *   mode 5  the 2 ms / 10 ms neighbour, line deferred: what is left is its own budget (and a spinner slice
 *           that happens to run when the refill arrives). */
#ifndef SPARK_Q3A_REPS
#define SPARK_Q3A_REPS 20
#endif
#define Q3A_MAX_REPS 64
#if SPARK_Q3A_REPS > Q3A_MAX_REPS
#error "SPARK_Q3A_REPS: at most 64"
#endif
static struct cls c_rr5 = { .name = "rr5", .prog = &p_triv, .arena_bits = 17, .first_k = 0, .n = 256,
                            .stack_pages = 4, .budget_us = 5000, .period_us = 5000 };
/* 8613 us (hardware) - 1002 us (the other ten waits of that run, on average) = 7611 us for the line
 * and the destroy; 88 character times of 86.8 us are 7639 us. A little below both: inert on hardware. */
#define Q3A_UART_LINE_US 7600
enum { Q3A_INLINE, Q3A_DEFER, Q3A_RR5, Q3A_UART, Q3A_THR_UART, Q3A_THR_DEFER, Q3A_MODES };
static const struct { const char *name; const struct cls *ncl; bool defer; uint32_t line_min_us; } q3a_mode[Q3A_MODES] = {
    { "full, line inline", &c_rr, false, 0 },
    { "full, line deferred", &c_rr, true, 0 },
    { "RR 5 ms, deferred", &c_rr5, true, 0 },
    { "full, line 7.6 ms", &c_rr, false, Q3A_UART_LINE_US },
    { "2/10 ms, line 7.6 ms", &c_triv, false, Q3A_UART_LINE_US },
    { "2/10 ms, deferred", &c_triv, true, 0 },
};
struct q3a {
    unsigned reps, max_is_last, runs_over1200, first_is_max, chars, kp_own;
    struct dist max_us, line_us, to_fault_us, gap_us, rest_us, pings, sp_exp, over100, kp_us;
};
static struct q3a q3a[Q3A_MODES];
static struct dist small_dist(const uint32_t *v, unsigned n)
{
    static uint32_t t[Q3A_MAX_REPS];
    for (unsigned i = 0; i < n; i++) t[i] = v[i];
    return samp_dist(t, n);
}
static void put_dist(const char *label, const struct dist *d)
{
    put_s(label); put_u(d->min); put_c('/'); put_u(d->p50); put_c('/'); put_u(d->max);
}
static void b1_q3a(void)
{
    static struct neigh r;
    static uint32_t v_max[Q3A_MODES][Q3A_MAX_REPS], v_line[Q3A_MODES][Q3A_MAX_REPS], v_tf[Q3A_MODES][Q3A_MAX_REPS],
                    v_gap[Q3A_MODES][Q3A_MAX_REPS], v_rest[Q3A_MODES][Q3A_MAX_REPS], v_pings[Q3A_MODES][Q3A_MAX_REPS],
                    v_exp[Q3A_MODES][Q3A_MAX_REPS], v_o100[Q3A_MODES][Q3A_MAX_REPS], v_kp[Q3A_MODES][Q3A_MAX_REPS];
    const int reps = SPARK_Q3A_REPS;
    if (reps <= 0) return;
    b1_phase("anomaly A: where the long answer comes from", 180);
    put_s("--- B1 Q3a: neighbour + spinner, "); put_u(reps); put_s(" runs per mode:");
    for (int m = 0; m < Q3A_MODES; m++) { put_c(' '); put_u(m); put_s(" ["); put_s(q3a_mode[m].name); put_c(']'); }
    put_s(" ---\n");
    for (int rep = 0; rep < reps; rep++) {
        for (int m = 0; m < Q3A_MODES; m++) {
            struct q3a *q = &q3a[m];
            neigh_run(&r, q3a_mode[m].ncl, true, q3a_mode[m].defer, q3a_mode[m].line_min_us);
            unsigned i = q->reps++;
            bool last = r.over100_n && r.mx.idx + 1 == r.d.n;
            /* the long answers come at the ends of the neighbour's quantum: the gap between their starts */
            uint32_t gap = r.n_ev > 1 ? (r.ev[r.n_ev - 1].at_us - r.ev[0].at_us) / (r.n_ev - 1) : 0;
            uint32_t rest = r.mx.d_us - (r.mx.to_fault_us + r.mx.line_us + r.mx.destroy_us <= r.mx.d_us
                                         ? r.mx.to_fault_us + r.mx.line_us + r.mx.destroy_us : r.mx.d_us);
            v_max[m][i] = r.mx.d_us; v_line[m][i] = r.mx.line_us; v_tf[m][i] = r.mx.to_fault_us; v_gap[m][i] = gap;
            v_rest[m][i] = rest; v_pings[m][i] = (uint32_t)r.d.n; v_exp[m][i] = (uint32_t)r.spin_exp;
            v_o100[m][i] = (uint32_t)r.over100_n; v_kp[m][i] = r.kp.d_us;
            if (r.kp.own) q->kp_own++;
            if (last) q->max_is_last++;
            if (r.over100_n && r.mx.idx == 0) q->first_is_max++;
            if (r.over1200_n) q->runs_over1200++;
            if (r.line_chars) q->chars = r.line_chars;
            put_s("Q3A run "); put_u(rep); put_s(" mode "); put_u(m); put_s(": pings "); put_u(r.d.n); put_s(" wall_us ");
            put_u(r.wall_us); put_s(" first_us "); put_u(r.first_us); put_s(" max_us "); put_u(r.mx.d_us); put_s(" at_ping ");
            put_u(r.mx.idx); put_s(last ? " (last)" : " (not last)"); put_s(" at_us "); put_u(r.mx.at_us);
            put_s(" faults_in_it "); put_u(r.mx.faults); put_s(" to_fault_us "); put_u(r.mx.to_fault_us);
            put_s(" line_us "); put_u(r.mx.line_us); put_s(" destroy_us "); put_u(r.mx.destroy_us);
            put_s(" over100 "); put_u(r.over100_n); put_s(" over1200 "); put_u(r.over1200_n); put_s(" spin_exp ");
            put_u(r.spin_exp); put_s(" own_exp "); put_u(r.own_exp); put_s(" gap_us "); put_u(gap);
            put_s(" kill_ping "); put_u(r.kp.idx); put_s(" kill_us "); put_u(r.kp.d_us); put_s(" kill_to_fault_us ");
            put_u(r.kp.to_fault_us); put_s(" kill_line_us "); put_u(r.kp.line_us); put_s(" kill_own_exp "); put_u(r.kp.own);
            put_c('\n');
            if (rep == 0) /* every long answer of the first run of a mode */
                for (unsigned e = 0; e < r.n_ev; e++) {
                    const struct nev *x = &r.ev[e];
                    put_s("Q3A ev mode "); put_u(m); put_s(": ping "); put_u(x->idx); put_s(" at_us "); put_u(x->at_us);
                    put_s(" took_us "); put_u(x->d_us); put_s(" faults "); put_u(x->faults); put_s(" own "); put_u(x->own);
                    put_s(" to_fault_us ");
                    put_u(x->to_fault_us); put_s(" line_us "); put_u(x->line_us); put_s(" destroy_us "); put_u(x->destroy_us);
                    put_c('\n');
                }
        }
    }
    for (int m = 0; m < Q3A_MODES; m++) {
        struct q3a *q = &q3a[m];
        q->max_us = small_dist(v_max[m], q->reps); q->line_us = small_dist(v_line[m], q->reps);
        q->to_fault_us = small_dist(v_tf[m], q->reps); q->gap_us = small_dist(v_gap[m], q->reps);
        q->rest_us = small_dist(v_rest[m], q->reps); q->pings = small_dist(v_pings[m], q->reps);
        q->sp_exp = small_dist(v_exp[m], q->reps); q->over100 = small_dist(v_o100[m], q->reps);
        q->kp_us = small_dist(v_kp[m], q->reps);
        put_s("Q3A summary mode "); put_u(m); put_s(" ["); put_s(q3a_mode[m].name); put_s("]: runs "); put_u(q->reps);
        put_dist("; answer with the kill us min/med/max ", &q->kp_us);
        put_s(", with an own budget expiry in it in "); put_u(q->kp_own);
        put_dist("; longest answer us min/med/max ", &q->max_us);
        put_s("; it is the last ping in "); put_u(q->max_is_last); put_s(", the first in "); put_u(q->first_is_max);
        put_s("; runs with an answer over 1.2 ms "); put_u(q->runs_over1200);
        put_dist("; inside it: spinner slice us ", &q->to_fault_us); put_dist(", kill line us ", &q->line_us);
        put_dist(", unexplained rest us ", &q->rest_us);
        put_s("; kill line chars "); put_u(q->chars);
        put_dist("; gap between long answers us ", &q->gap_us); put_dist("; long answers per run ", &q->over100);
        put_dist("; spinner expiries ", &q->sp_exp); put_dist("; pings ", &q->pings); put_c('\n');
    }
    b1_set(B1_q3a_reps, reps);
    b1_set(B1_q3a_inl_max_min_us, q3a[0].max_us.min); b1_set(B1_q3a_inl_max_med_us, q3a[0].max_us.p50);
    b1_set(B1_q3a_inl_max_max_us, q3a[0].max_us.max); b1_set(B1_q3a_inl_max_is_last, q3a[0].max_is_last);
    b1_set(B1_q3a_inl_runs_over1200us, q3a[0].runs_over1200);
    b1_set(B1_q3a_inl_line_med_us, q3a[0].line_us.p50); b1_set(B1_q3a_inl_slice_med_us, q3a[0].to_fault_us.p50);
    b1_set(B1_q3a_inl_rest_max_us, q3a[0].rest_us.max); b1_set(B1_q3a_line_chars, q3a[0].chars);
    b1_set(B1_q3a_def_max_med_us, q3a[1].max_us.p50);
    b1_set(B1_q3a_def_max_max_us, q3a[1].max_us.max); b1_set(B1_q3a_def_runs_over1200us, q3a[1].runs_over1200);
    b1_set(B1_q3a_rr10_gap_med_us, q3a[1].gap_us.p50); b1_set(B1_q3a_rr5_gap_med_us, q3a[2].gap_us.p50);
    b1_set(B1_q3a_uart_kill_med_us, q3a[Q3A_UART].kp_us.p50);
    b1_set(B1_q3a_thr_uart_kill_min_us, q3a[Q3A_THR_UART].kp_us.min);
    b1_set(B1_q3a_thr_uart_kill_med_us, q3a[Q3A_THR_UART].kp_us.p50);
    b1_set(B1_q3a_thr_uart_kill_max_us, q3a[Q3A_THR_UART].kp_us.max);
    b1_set(B1_q3a_thr_uart_kill_is_max, q3a[Q3A_THR_UART].max_is_last);
    b1_set(B1_q3a_thr_def_max_med_us, q3a[Q3A_THR_DEFER].max_us.p50);
    b1_set(B1_q3a_thr_def_max_max_us, q3a[Q3A_THR_DEFER].max_us.max);
}
static void b1_neighbours(void)
{
    b1_phase("anomaly A: neighbour latency, 4 runs", 30);
    put_s("--- B1 anomaly A: neighbour ping latency (throttled 2 ms/10 ms or full budget; with or without a spinner) ---\n");
    b1_neigh(0, &c_triv, true);
    b1_neigh(1, &c_rr, true);
    b1_neigh(2, &c_triv, false);
    b1_neigh(3, &c_rr, false);
    b1_q3a();
}

/* ---- anomaly B: creating a WASM cell on a reused arena took 678 us, on a fresh one 110 us.
 * Hypothesis: seL4 zeroes memory only when an untyped is reset - at the first Retype after everything
 * in it was revoked, over the part that had been used (resetUntypedCap, 256-byte chunks with a
 * preemption point each). A fresh arena was zeroed once at boot. So "reused" = the same creation + the
 * zeroing of what the previous cell held (4.4 MiB here), and it is paid by whoever retypes first.
 * Checks: (1) fresh / reused / reused after zeroing the arena right at destroy time (one tiny Retype);
 * (2) the first Retype alone after N bytes were in use: linear in N. */
#define B1W_FIRST 321
#define B1W_N 8
static struct cls c_b1w = { .name = "b1_wasm", .prog = &p_wasm, .arena_bits = 23, .first_k = B1W_FIRST, .n = B1W_N,
                            .heap_large = 2, .stack_pages = 64, .budget_us = 10000, .period_us = 10000 };
static struct { uint64_t used, fresh, reused, destroy, prezero, after, retype_fresh, reset[4], per_mib; } ar;
static uint64_t st_avg(const struct stat *s) { return s->n ? s->sum / s->n : 0; }
/* Zero the (empty) arena now: a Retype resets it; the object is deleted again. */
static void arena_prezero(int k)
{
    CHECK(seL4_Untyped_Retype(CN(S_ARENA(k)), seL4_NotificationObject, 0, CN_SELF, 0, 0, S_CELL(k) + SL_NTFN, 1), "prezero retype");
    CHECK(seL4_CNode_Delete(CN_SELF, S_CELL(k) + SL_NTFN, CN_BITS), "prezero delete");
}
static void b1_arena(void)
{
    b1_phase("anomaly B: arena reuse", 30);
    put_s("--- B1 anomaly B: WASM cell (2 x 2 MiB heap, arena 8 MiB) on a fresh / reused / pre-zeroed arena ---\n");
    struct stat fr = {0}, re = {0}, de = {0}, pz = {0}, ap = {0};
    for (int pass = 0; pass < 3; pass++) {
        for (int i = 0; i < B1W_N; i++) {
            int k = B1W_FIRST + i;
            uint64_t t = now();
            if (pass == 2) { arena_prezero(k); st_add(&pz, ns(now() - t)); t = now(); }
            cell_create(k, &c_b1w);
            st_add(pass == 0 ? &fr : pass == 1 ? &re : &ap, ns(now() - t));
            if (request(k, CMD_WASM_RUN, 0, 0) != 0) die("b1 arena: request", 0);
            ar.used = cells[k].a.wm;
            t = now();
            cell_destroy(k);
            st_add(&de, ns(now() - t));
        }
    }
    ar.fresh = st_avg(&fr); ar.reused = st_avg(&re); ar.destroy = st_avg(&de); ar.prezero = st_avg(&pz); ar.after = st_avg(&ap);
    /* the first Retype alone, after `bytes` of the arena were in use */
    int k = B1W_FIRST;
    seL4_Word slot0 = S_CELL(k) + SL_DYN;
    arena_prezero(k);
    struct stat base = {0};
    for (int i = 0; i < 16; i++) {
        uint64_t t = now();
        CHECK(seL4_Untyped_Retype(CN(S_ARENA(k)), OBJ_PAGE, 0, CN_SELF, 0, 0, slot0, 1), "probe retype");
        st_add(&base, ns(now() - t));
        CHECK(seL4_CNode_Revoke(CN_SELF, S_ARENA(k), CN_BITS), "probe revoke");
    }
    ar.retype_fresh = base.min; /* after a 4 KiB object: the reset clears 4 KiB */
    static const struct { seL4_Word type, n, bytes; } fill[4] = {
        { OBJ_PAGE, 16, 64 << 10 }, { OBJ_PAGE, 64, 256 << 10 }, { OBJ_PAGE, 256, 1 << 20 }, { OBJ_LARGE, 2, 4 << 20 } };
    for (int f = 0; f < 4; f++) {
        struct stat s = {0};
        for (int i = 0; i < 8; i++) {
            CHECK(seL4_Untyped_Retype(CN(S_ARENA(k)), fill[f].type, 0, CN_SELF, 0, 0, slot0, fill[f].n), "probe fill");
            CHECK(seL4_CNode_Revoke(CN_SELF, S_ARENA(k), CN_BITS), "probe revoke");
            uint64_t t = now();
            CHECK(seL4_Untyped_Retype(CN(S_ARENA(k)), OBJ_PAGE, 0, CN_SELF, 0, 0, slot0, 1), "probe retype");
            st_add(&s, ns(now() - t));
            CHECK(seL4_CNode_Revoke(CN_SELF, S_ARENA(k), CN_BITS), "probe revoke");
        }
        ar.reset[f] = s.min;
    }
    ar.per_mib = (ar.reset[3] - ar.reset[0]) * 16 / 63; /* (4 MiB - 64 KiB) = 63/16 MiB */
    b1_set(B1_b_used_kb, ar.used / 1024); b1_set(B1_b_fresh_ns, ar.fresh); b1_set(B1_b_reused_ns, ar.reused);
    b1_set(B1_b_destroy_ns, ar.destroy); b1_set(B1_b_prezero_ns, ar.prezero); b1_set(B1_b_after_prezero_ns, ar.after);
    b1_set(B1_b_retype_fresh_ns, ar.retype_fresh);
    for (int f = 0; f < 4; f++) b1_set((enum b1_field)(B1_b_reset_64k_ns + f), ar.reset[f]);
    b1_set(B1_b_reset_ns_per_mib, ar.per_mib);
    put_s("B1 arena: cell holds "); put_u(ar.used / 1024); put_s(" KiB; create fresh "); put_u(ar.fresh);
    put_s(" ns, reused "); put_u(ar.reused); put_s(" ns, pre-zero at destroy "); put_u(ar.prezero);
    put_s(" ns, create after pre-zero "); put_u(ar.after); put_s(" ns, destroy "); put_u(ar.destroy); put_s(" ns\n");
    put_s("B1 arena: first Retype after 4K/64K/256K/1M/4M were in use: "); put_u(ar.retype_fresh);
    for (int f = 0; f < 4; f++) { put_c(' '); put_u(ar.reset[f]); }
    put_s(" ns -> "); put_u(ar.per_mib); put_s(" ns per MiB zeroed\n");
}

#if SPARK_B1_KLOG
#include "b1klog.h"
#endif
static void b1_tick_page(void)
{
    struct fb_str b = { .n = 0 };
    b1_page("BUDGET TIMER: 2000 x 1 ms BUDGET (Q1, Q2)");
    b1_row("per expiry                    min      avg      p99      max");
    b.n = 0; fs_sl(&b, "kernel: consumed, us", 24); fs_ur(&b, tick_cons.min, 9); fs_ur(&b, tick_cons.avg, 9);
    fs_ur(&b, tick_cons.p99, 9); fs_ur(&b, tick_cons.max, 9); b1_row(b.s);
    b.n = 0; fs_sl(&b, "TSC: reply->fault, us", 24); fs_k1(&b, tick_tsc.min, 9); fs_k1(&b, tick_tsc.avg, 9);
    fs_k1(&b, tick_tsc.p99, 9); fs_k1(&b, tick_tsc.max, 9); b1_row(b.s);
    b1_row("budget 1000 us, period 1001 us (the S1-E product tick).");
    b1_row("TSC-deadline timer: consumed stays within a few us of 1000;");
    b1_row("an APIC one-shot timer rounds to its own tick and drifts.");

    b1_row("budget overrun = consumed - 1000 us; the last tick of a request");
    b1_row("is what a CPU limit can overshoot by.");
    b.n = 0; fs_s(&b, "tick 1000 us: consumed avg "); fs_u(&b, tick_cons.avg); fs_s(&b, " p99 "); fs_u(&b, tick_cons.p99);
    fs_s(&b, " max "); fs_u(&b, tick_cons.max); fs_s(&b, " us");
    b1_verdict(-1, b.s);
}
/* ---- report pages of the spike */
static void row_lc(const char *label, enum b1_field f)
{
    struct fb_str b = { .n = 0 };
    fs_sl(&b, label, 15);
    for (int i = 0; i < 5; i++) fs_k1(&b, b1_get((enum b1_field)(f + i)), 9);
    fs_ur(&b, b1_get((enum b1_field)(f + 5)), 4);
    b1_row(b.s);
}
static void b1_spike_pages(void)
{
    struct fb_str b = { .n = 0 };
    bool iso_ok = n_fail == 0 && n_pass >= 12;
    b1_set(B1_iso_pass, n_pass); b1_set(B1_iso_fail, n_fail); b1_set(B1_iso_mask, iso_mask);
    b1_set(B1_tsc_mhz, freq() / 1000000);
    uint32_t a = 1, bx, c = 0, d;
    __asm__ volatile("cpuid" : "+a"(a), "=b"(bx), "+c"(c), "=d"(d));
    b1_set(B1_cpuid_tsc_deadline, (c >> 24) & 1);

    b1_page("1. ISOLATION AND XD (Q6)");
    for (unsigned i = 0; i < sum_n; i++) {
        b.n = 0; fs_s(&b, sum_ok[i] ? "PASS " : "FAIL "); fs_s(&b, sum_test[i]); b1_row(b.s);
    }
    b.n = 0; fs_s(&b, "isolation: "); fs_u(&b, n_pass); fs_s(&b, " passed, "); fs_u(&b, n_fail); fs_s(&b, " failed; XD self-test ok");
    b1_row(b.s);
    b.n = 0; fs_s(&b, "TSC "); fs_u(&b, freq() / 1000000); fs_s(&b, " MHz (kernel), CPUID TSC-deadline ");
    fs_s(&b, (c >> 24) & 1 ? "yes" : "no"); b1_row(b.s);
    b.n = 0; fs_s(&b, "spin 10 ms limit: "); fs_u(&b, sum_spin.expiries); fs_s(&b, " expiries, "); fs_u(&b, sum_spin.cpu_us);
    fs_s(&b, " us CPU, "); fs_u(&b, sum_spin.wall_us / 1000); fs_s(&b, " ms wall"); b1_row(b.s);
    b.n = 0; fs_s(&b, "fib40 200 ms limit: "); fs_u(&b, sum_fib.expiries); fs_s(&b, " expiries, "); fs_u(&b, sum_fib.cpu_us);
    fs_s(&b, " us CPU, "); fs_u(&b, sum_fib.wall_us / 1000); fs_s(&b, " ms wall"); b1_row(b.s);

    b1_page("2. CELLS: CREATE / REQUEST / DESTROY, us (Q4)");
    b1_row("class          cr.fresh cr.reuse  1st req next req  destroy KiB");
    row_lc("trivial x1", B1_triv1_create_fresh_ns);
    row_lc("trivial x256", B1_triv256_create_fresh_ns);
    row_lc("wasm 4M x1", B1_wasm4m1_create_fresh_ns);
    row_lc("wasm 4M x32", B1_wasm4m32_create_fresh_ns);
    row_lc("wasm 384K x16", B1_wasm384k_create_fresh_ns);
    row_lc("wasm demand x16", B1_wasmdemand_create_fresh_ns);
    b.n = 0; fs_s(&b, "manager<->cell round trip "); fs_u(&b, b1_get(B1_rtt_ns)); fs_s(&b, " ns; setup "); fs_u(&b, b1_get(B1_setup_us));
    fs_s(&b, " us"); b1_row(b.s);
    b.n = 0; fs_s(&b, "wasm: very 1st request "); fs_k1(&b, b1_get(B1_wasm_first_req_ns), 1); fs_s(&b, " us (init ");
    fs_k1(&b, b1_get(B1_wasm_init_ns), 1); fs_s(&b, "), noop "); fs_k1(&b, b1_get(B1_wasm_noop_ns), 1); fs_s(&b, ", fib25 ");
    fs_k1(&b, b1_get(B1_wasm_fib25_ns), 1); b1_row(b.s);

    b1_tick_page();

    b1_page("4. ANOMALY A: NEIGHBOUR PING LATENCY (Q3a)");
    b1_row("neighbour budget    pings avg ns max us >.1ms >1.2ms own.x sp.x");
    for (int v = 0; v < 4; v++) {
        b.n = 0; fs_sl(&b, nb_name[v], 18); fs_ur(&b, nb[v].d.n, 7); fs_ur(&b, nb[v].d.avg, 7); fs_ur(&b, nb[v].d.max / 1000, 7);
        fs_ur(&b, nb[v].over100_n, 6); fs_ur(&b, nb[v].over1200_n, 7); fs_ur(&b, nb[v].own_exp, 6); fs_ur(&b, nb[v].spin_exp, 5);
        b1_row(b.s);
    }
    b1_row("own.x: the neighbour ran out of ITS budget (2 ms / 10 ms).");
    b1_row("sp.x: budget expiries of the spinner (1 ms / 5 ms).");
    b1_row("Explanation holds if: rows 1 and 3 have max ~8-10 ms and");
    b1_row("own.x > 0; row 2: own.x = 0, >.1ms about equal to sp.x (one");
    b1_row("wait of <= 1 spinner budget each), >1.2ms ~0; row 4: no >.1ms.");

    if (q3a[0].reps) {
        b1_page("4b. Q3a: WHERE THE ONE LONG ANSWER CAME FROM");
        b.n = 0; fs_s(&b, "neighbour + spinner, "); fs_u(&b, q3a[0].reps); fs_s(&b, " runs of each kind; us:"); b1_row(b.s);
        b1_row("answer with the kill     min    med    max =longest run-max");
        for (int m = 0; m < Q3A_MODES; m++) {
            b.n = 0; fs_sl(&b, q3a_mode[m].name, 21); fs_ur(&b, q3a[m].kp_us.min, 7); fs_ur(&b, q3a[m].kp_us.p50, 7);
            fs_ur(&b, q3a[m].kp_us.max, 7); fs_ur(&b, q3a[m].max_is_last, 6); fs_c(&b, '/'); fs_u(&b, q3a[m].reps);
            fs_ur(&b, q3a[m].max_us.max, 8); b1_row(b.s);
        }
        b1_row("full, line inline: what is inside that answer, us:");
        b.n = 0; fs_sl(&b, " spinner's slice", 21); fs_ur(&b, q3a[0].to_fault_us.min, 7); fs_ur(&b, q3a[0].to_fault_us.p50, 7);
        fs_ur(&b, q3a[0].to_fault_us.max, 7); b1_row(b.s);
        b.n = 0; fs_sl(&b, " manager: kill line", 21); fs_ur(&b, q3a[0].line_us.min, 7); fs_ur(&b, q3a[0].line_us.p50, 7);
        fs_ur(&b, q3a[0].line_us.max, 7); fs_s(&b, "  ("); fs_u(&b, q3a[0].chars); fs_s(&b, " chars)"); b1_row(b.s);
        b.n = 0; fs_sl(&b, " everything else", 21); fs_ur(&b, q3a[0].rest_us.min, 7); fs_ur(&b, q3a[0].rest_us.p50, 7);
        fs_ur(&b, q3a[0].rest_us.max, 7); b1_row(b.s);
        b.n = 0; fs_s(&b, "gap between ~1 ms answers: RR 10 ms "); fs_u(&b, q3a[1].gap_us.p50); fs_s(&b, " us, RR 5 ms ");
        fs_u(&b, q3a[2].gap_us.p50); fs_s(&b, " us"); b1_row(b.s);
        b1_row("The spinner is killed inside the last ping of a run: its last");
        b1_row("1 ms slice, then the manager's 'CPU limit exceeded' line on the");
        b1_row("polled 16550 (87 us per character at 115200 baud). 'line 7.6");
        b1_row("ms': the line made as slow as that UART. Deferred (the 4 runs");
        b1_row("of page 4 now): nothing above one spinner budget. ~1 ms: the");
        b1_row("spinner got the CPU ahead of the neighbour (<= 1 budget).");
    }

    b1_page("5. ANOMALY B: CELL ON A REUSED ARENA (Q3b)");
    b.n = 0; fs_s(&b, "WASM cell, 2 x 2 MiB heap; it holds "); fs_u(&b, ar.used / 1024); fs_s(&b, " KiB of its arena"); b1_row(b.s);
    b.n = 0; fs_sl(&b, "create, fresh arena", 34); fs_k1(&b, ar.fresh, 9); fs_s(&b, " us"); b1_row(b.s);
    b.n = 0; fs_sl(&b, "create, reused arena", 34); fs_k1(&b, ar.reused, 9); fs_s(&b, " us"); b1_row(b.s);
    b.n = 0; fs_sl(&b, "zero the arena at destroy time", 34); fs_k1(&b, ar.prezero, 9); fs_s(&b, " us"); b1_row(b.s);
    b.n = 0; fs_sl(&b, "create, reused after that", 34); fs_k1(&b, ar.after, 9); fs_s(&b, " us"); b1_row(b.s);
    b.n = 0; fs_sl(&b, "destroy (revoke)", 34); fs_k1(&b, ar.destroy, 9); fs_s(&b, " us"); b1_row(b.s);
    b1_row("first Retype after N bytes of the arena were in use, us:");
    b.n = 0; fs_s(&b, " 4K "); fs_k1(&b, ar.retype_fresh, 1); fs_s(&b, "  64K "); fs_k1(&b, ar.reset[0], 1); fs_s(&b, "  256K ");
    fs_k1(&b, ar.reset[1], 1); fs_s(&b, "  1M "); fs_k1(&b, ar.reset[2], 1); fs_s(&b, "  4M "); fs_k1(&b, ar.reset[3], 1); b1_row(b.s);
    b.n = 0; fs_s(&b, "kernel zeroing on reuse: "); fs_k1(&b, ar.per_mib, 1); fs_s(&b, " us per MiB"); b1_row(b.s);
    b1_row("Explanation holds if: reused - fresh ~ 'zero the arena at");
    b1_row("destroy time', and 'create, reused after that' ~ fresh.");

    /* verdicts: what the pages must show for the two explanations to stand */
    b.n = 0; fs_s(&b, "Q6 isolation "); fs_u(&b, n_pass); fs_c(&b, '/'); fs_u(&b, n_pass + n_fail); fs_s(&b, ", XD");
    b1_verdict(iso_ok, b.s);
    /* counts, not maxima: one stray long ping (a host preemption under KVM) must not decide */
    bool a_ok = nb[0].own_exp > 0 && nb[2].own_exp > 0 && nb[0].d.max > 5000000 && nb[2].d.max > 5000000 &&
                nb[1].own_exp == 0 && nb[1].over1200_n <= 2 && nb[1].over100_n <= nb[1].spin_exp + 3 &&
                nb[3].own_exp == 0 && nb[3].over100_n <= 1;
    b.n = 0; fs_s(&b, "Q3a own budget: max "); fs_u(&b, nb[0].d.max / 1000); fs_s(&b, " us throttled, "); fs_u(&b, nb[1].d.max / 1000);
    fs_s(&b, " us full budget");
    b1_verdict(a_ok, b.s);
    /* the extra cost of a reused arena = what zeroing that arena at destroy time costs; after it: as fresh */
    uint64_t extra = ar.reused > ar.fresh ? ar.reused - ar.fresh : 0;
    uint64_t diff = extra > ar.prezero ? extra - ar.prezero : ar.prezero - extra;
    bool b_ok = ar.prezero > 0 && diff * 4 <= ar.prezero && ar.after * 10 <= ar.fresh * 15;
    b.n = 0; fs_s(&b, "Q3b zeroing: reused-fresh "); fs_u(&b, extra / 1000); fs_s(&b, " us = zero at destroy "); fs_u(&b, ar.prezero / 1000);
    fs_s(&b, " us");
    b1_verdict(b_ok, b.s);
}
#endif /* SPARK_B1 */

void init(void)
{
#if SPARK_BLACKBOX
    bb_start(now()); /* before the first byte of output */
#endif
#if defined(CONFIG_ARCH_X86_64) && !defined(CONFIG_PRINTING)
    com_init();      /* release kernel: nobody else programs the UART */
#endif
#if SPARK_FB && SPARK_BLACKBOX
    fb_init(SPARK_VARIANT, bb_id, freq());       /* same boot id on the screen and in the box */
#elif SPARK_FB
    fb_init(SPARK_VARIANT, hw_boot_id(now()), freq());
#endif
#if SPARK_NET
    nl_ring_init(nl_ring_base);
#endif
#if SPARK_B1
    fb_page_hold_ms = 0; /* the console only shows progress: the answers go to the report pages */
    b1_begin(true, freq(), fb.boot_id);
    b1_set(B1_variant, SPARK_B1_ROLE ? B1_V_ALL : SPARK_B1_KLOG ? B1_V_KDBG : B1_V_SPIKE);
    b1_phase("manager setup", 30);
#endif
    put_s("CELLMGR: Uno Spark cell manager spike on seL4 (" ARCH_NAME ", Microkit 2.3.1 + patched capDL)\n");
#if SPARK_FB
    {
        struct fb_str b = { .n = 0 };
        fs_s(&b, "CELLMGR framebuffer ");
        if (fb.on) {
            fs_mode(&b, SPARK_FB); fs_s(&b, fb.from_grub ? " (GRUB)" : " (build-time)");
            fs_s(&b, ", hold "); fs_u(&b, SPARK_FB_PAGE_HOLD_MS / 1000); fs_s(&b, " s\n");
        } else {
            fs_s(&b, "OFF: "); fs_s(&b, fb.why_off);
            if (fb.from_grub) { fs_s(&b, " (GRUB "); fs_mode(&b, fb.grub_addr); fs_c(&b, ')'); }
            fs_c(&b, '\n');
        }
        put_s(b.s);
    }
#endif
#if SPARK_BLACKBOX
    put_s("CELLMGR black box: "); put_u(SPARK_BB_SIZE >> 20); put_s(" MiB at phys "); put_x(SPARK_BB_PHYS);
    put_s(", boot_id "); put_x(bb_id); put_s(", console tee on; machine reset at the end\n");
#if SPARK_BB_SELFTEST == 2
    die("black-box self-test: injected fatal error", 0);
#elif SPARK_BB_SELFTEST == 4
    put_s("black-box self-test: the manager now faults (write to address 0); no reset will follow\n");
    *(volatile int *)0 = 0;
#endif
#endif
    uint64_t t_init = now();
    sys = (struct alloc){ .ut = UT_SYS, .next = S_SYS_FIRST, .end = S_SYS_END, .wm = 0 };
    alloc_at(&sys, S_EP, seL4_EndpointObject, 0, seL4_EndpointBits);
    alloc_at(&sys, S_REPLY, seL4_ReplyObject, 0, seL4_ReplyBits);
    for (int k = 0; k < MAX_CELLS; k++) {
        /* fault/timeout handler caps go into the cell's TCB, never into its CSpace */
        CHECK(cn_mint(S_FAULT(k), S_EP, seL4_AllRights, FAULT_BIT | (seL4_Word)k), "mint fault cap");
        CHECK(cn_mint(S_DONE(k), S_EP, seL4_CanWrite, (seL4_Word)k), "mint done cap");
    }
    carve(&c_triv);
    carve(&c_triv_big);
    if (wasm_elf > 1) { carve(&c_wasm); carve(&c_wasm_small); carve(&c_wasm_demand); }
#if SPARK_B1
    if (wasm_elf > 1) carve(&c_b1w);
#endif
    load_prog(&p_triv, "trivial", triv_elf, triv_elf_size, 0, 0);
    if (wasm_elf > 1) load_prog(&p_wasm, "wasm", wasm_elf, wasm_elf_size, module_cwasm, module_cwasm_size);
    bench("mgr_setup_ns", ns(now() - t_init), "ns");
#if SPARK_B1
    b1_set(B1_setup_us, ns(now() - t_init) / 1000);
    put_s("timer "); put_u(freq()); put_s(" Hz (hardware batch 1)\n");
    b1_phase("execute-never self-test, cell lifecycle", 60);
#else
    put_s("timer "); put_u(freq()); put_s(" Hz; all numbers below are QEMU TCG emulator numbers\n");
#endif

    nx_selftest();
#if SPARK_B1 && defined(SPARK_B1_SELFTEST_HANG)
    /* rehearsal only (never for the server): a step that never ends - the watchdog PD must show its banner
     * and reset the machine although this PD spins at its own priority */
    b1_phase("injected hang (rehearsal self-test)", 5);
    put_s("B1 SELFTEST: spinning for ever, the watchdog must reset the machine\n");
    for (;;) __asm__ volatile("" ::: "memory");
#endif
#if SPARK_B1_KLOG
    /* the kernel-log image: only the timer measurement and the kernel's own words */
    b1_set(B1_tsc_mhz, freq() / 1000000);
    b1_ticks();
    b1_klog_pages();
    b1_tick_page();
    b1_show(SPARK_VARIANT);
#endif
    LC(B1_triv1_create_fresh_ns); lifecycle(&c_triv, 200, 1);
    LC(B1_triv256_create_fresh_ns); lifecycle(&c_triv, 3, 256);
    switch_cost();
#if SPARK_B1
    b1_phase("isolation tests", 60);
#endif
    isolation();
    wx_tests();
#if SPARK_B1
    b1_phase("WASM cells", 120);
#endif
    if (wasm_elf > 1) wasm_cells();
    net_pump();
    put_s("CELLS SPIKE DONE\n");
#if SPARK_B1
    b1_ticks();
    b1_neighbours();
    if (wasm_elf > 1) b1_arena();
    put_s("CELLMGR summary: isolation tests "); put_u(n_pass); put_s(" passed, "); put_u(n_fail); put_s(" failed\n");
    b1_spike_pages();
#if SPARK_B1_ROLE == 1
    b1_phase("handing over to the S1-E manager", 30);
    put_s("B1 spike part done, handing over\n");
    microkit_notify(SPARK_B1_NEXT_CH);
    return;
#else
    b1_show(SPARK_VARIANT);
#endif
#endif
#if SPARK_BLACKBOX
#if SPARK_BB_SELFTEST == 1
    put_s("black-box self-test: injected failed test\n");
    verdict(false, "black-box self-test: injected failed test");
#endif
#endif
#if SPARK_END_RESET
    put_s("CELLMGR summary: isolation tests "); put_u(n_pass); put_s(" passed, "); put_u(n_fail); put_s(" failed\n");
    spike_end(n_fail == 0 && n_pass > 0 ? END_OK : END_FAIL, 0);
#endif
}

#if SPARK_FB
static void sum_us(struct fb_str *b, const char *label, int k)
{
    fs_s(b, label);
    if (sum_have[k]) { fs_u(b, sum_val[k] / 1000); fs_s(b, " us"); } else fs_c(b, '-');
}
static void sum_kill(const char *label, bool have, uint64_t expiries, uint64_t cpu_us, uint64_t wall_us)
{
    struct fb_str b = { .n = 0 };
    fs_s(&b, label);
    if (have) {
        fs_u(&b, expiries); fs_s(&b, " budget expiries, "); fs_u(&b, cpu_us); fs_s(&b, " us CPU, ");
        fs_u(&b, wall_us / 1000); fs_s(&b, " ms wall");
    } else fs_s(&b, "not run or not stopped");
    fb_line(b.s);
}
/* The last screen page: verdict of every test, the key numbers, then the last lines of output. */
static void fb_summary(const char *fatal)
{
    if (!fb.on) return; /* nothing to show: no reason to hold */
    bool pass = !fatal && n_fail == 0 && n_pass > 0;
    fb_final_begin(fatal ? "FATAL" : pass ? "FINAL PASS" : "FINAL FAIL");
    struct fb_str b = { .n = 0 };
    fs_s(&b, fatal ? "RESULT: FATAL ERROR" : pass ? "RESULT: PASS" : "RESULT: FAIL");
    fs_s(&b, " - isolation tests "); fs_u(&b, n_pass); fs_s(&b, " passed, "); fs_u(&b, n_fail); fs_s(&b, " failed");
    fb_line(b.s);
    if (fatal) { b.n = 0; fs_s(&b, "fatal: "); fs_s(&b, fatal); fb_line(b.s); }
    for (unsigned i = 0; i < sum_n; i++) {
        b.n = 0; fs_s(&b, sum_ok[i] ? "PASS " : "FAIL "); fs_s(&b, sum_test[i]); fb_line(b.s);
    }
    b.n = 0;
    sum_us(&b, "cell: create ", K_CREATE); sum_us(&b, ", destroy ", K_DESTROY); sum_us(&b, ", roundtrip ", K_RTT);
    fb_line(b.s);
    b.n = 0;
    sum_us(&b, "wasm: 1st request ", K_WASM_FIRST); sum_us(&b, ", noop ", K_WASM_NOOP); sum_us(&b, ", fib25 ", K_FIB25);
    fb_line(b.s);
    sum_kill("spin: ", sum_spin.have, sum_spin.expiries, sum_spin.cpu_us, sum_spin.wall_us);
    sum_kill("fib40: ", sum_fib.have, sum_fib.expiries, sum_fib.cpu_us, sum_fib.wall_us);
    uint32_t a = 1, bx, c = 0, d;
    __asm__ volatile("cpuid" : "+a"(a), "=b"(bx), "+c"(c), "=d"(d));
    b.n = 0;
    fs_s(&b, "TSC "); fs_u(&b, freq() / 1000000); fs_s(&b, " MHz, CPUID TSC-deadline ");
    fs_s(&b, c & (1u << 24) ? "yes" : "no"); sum_us(&b, ", setup ", K_SETUP);
    fb_line(b.s);
    if (fb_rows_left() > 1) { fb_line("--- last output ---"); fb_tail(fb_rows_left()); }
    fb_hold_ms(SPARK_FB_FINAL_HOLD_MS);
}
#elif SPARK_END_RESET
static void fb_summary(const char *fatal) { (void)fatal; }
#endif

void notified(microkit_channel ch) { (void)ch; }
