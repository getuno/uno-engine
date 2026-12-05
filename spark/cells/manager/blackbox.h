/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark black box for hardware bring-up (build option SPARK_BLACKBOX=1, x86_64 only).
 *
 * The console output of this boot is teed into a fixed physical RAM window: SPARK_BB_PHYS, of which
 * we use SPARK_BB_SIZE bytes, mapped into this PD at `bbox_base` (cells/system/gen_system.py). GRUB
 * hides the window from seL4 (`cutmem`), so the kernel hands it out as device memory: nothing in
 * this system allocates from it and the kernel does not zero it. At the end of the run the header
 * is finalised and the machine is reset; the next OS (Ubuntu, the GRUB default entry) reads the
 * window and decodes it with hw/bbox_decode.py.
 *
 * Format (fixed, little-endian; the Ubuntu side depends on it, hw/BLACKBOX.md): a 64-byte header,
 * then `len` bytes of console text. `len` is updated after every byte, so a hang still leaves a
 * readable prefix; `state` is written last when finishing, after `crc32` and `tsc_end`.
 *
 * Durability: the window is mapped uncached (cached="false" -> seL4_X86_CacheDisabled = PCD ->
 * PAT entry 2: UC- in the power-on PAT, UC with the write-back MTRRs of DRAM), so stores go
 * straight to memory. Every written line is also flushed with CLFLUSH (allowed at CPL 3) and
 * fenced, in case firmware reprogrammed the PAT and the mapping is cacheable after all. */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <microkit.h>
#include "arch.h"
#include "x86hw.h"

#if !defined(CONFIG_ARCH_X86_64)
#error "the black box is x86_64-only"
#endif
#ifndef SPARK_BB_PHYS
#define SPARK_BB_PHYS 0x800000000ull
#endif
#ifndef SPARK_BB_SIZE
#define SPARK_BB_SIZE 0x1000000ull
#endif

/* Rehearsal only (cells/Makefile SPARK_BB_SELFTEST, never in hardware artifacts): 1 = inject a
 * failed test (state 3), 2 = a fatal error (state 4), 3 = a 4 KiB log capacity (state 5),
 * 4 = the manager PD itself faults (state stays 1, no reset: the screen must keep its text). */
#ifndef SPARK_BB_SELFTEST
#define SPARK_BB_SELFTEST 0
#endif

#define BB_HDR_SIZE 64
#define BB_VERSION 1
enum { BB_RUNNING = 1, BB_DONE_OK = 2, BB_DONE_FAIL = 3, BB_FAULT = 4, BB_TRUNCATED = 5 };

struct bb_hdr {
    uint8_t magic[8];      /* "SPKBBOX1" */
    uint32_t version;      /* 1 */
    uint32_t header_size;  /* 64 */
    uint64_t boot_id;      /* RDRAND if the CPU has it, else TSC at start */
    uint64_t len;          /* bytes of log text at offset 64 */
    uint32_t state;        /* BB_* */
    uint32_t crc32;        /* IEEE CRC-32 of the len log bytes; 0 until finished */
    uint64_t tsc_start, tsc_end;
    uint8_t zero[8];
};
_Static_assert(sizeof(struct bb_hdr) == BB_HDR_SIZE, "black box header is 64 bytes");

uintptr_t bbox_base = 1; /* Microkit setvar_vaddr of the window */

static int bb_mode;      /* 0 = off, BB_RUNNING, BB_TRUNCATED (log full, still to finish), or the final state */
static uint64_t bb_len, bb_id;
static uint64_t bb_cap = SPARK_BB_SELFTEST == 3 ? 4096 : SPARK_BB_SIZE - BB_HDR_SIZE; /* log bytes */
static uint32_t bb_crc_table[256];

static inline volatile struct bb_hdr *bb_h(void) { return (volatile struct bb_hdr *)bbox_base; }
static inline void bb_clflush(volatile const void *p) { __asm__ volatile("clflush (%0)" :: "r"(p) : "memory"); }
static inline void bb_mfence(void) { __asm__ volatile("mfence" ::: "memory"); }

/* Start a new box: invalidate the magic first, so a half-written header never looks valid. */
static void bb_start(uint64_t tsc)
{
    volatile struct bb_hdr *h = bb_h();
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++) c = c & 1 ? 0xedb88320u ^ (c >> 1) : c >> 1;
        bb_crc_table[i] = c;
    }
    for (int i = 0; i < 8; i++) h->magic[i] = 0;
    bb_clflush(h); bb_mfence();
    bb_id = hw_boot_id(tsc);
    h->version = BB_VERSION;
    h->header_size = BB_HDR_SIZE;
    h->boot_id = bb_id;
    h->len = 0;
    h->state = BB_RUNNING;
    h->crc32 = 0;
    h->tsc_start = tsc;
    h->tsc_end = 0;
    for (int i = 0; i < 8; i++) h->zero[i] = 0;
    bb_clflush(h); bb_mfence();
    for (int i = 0; i < 8; i++) h->magic[i] = (uint8_t)"SPKBBOX1"[i];
    bb_clflush(h); bb_mfence();
    bb_len = 0;
    bb_mode = BB_RUNNING;
}

/* One console byte: data first, then the length (CLFLUSH is ordered with stores, so the byte
 * reaches memory before the new length does). */
static void bb_put(char c)
{
    if (bb_mode != BB_RUNNING) return;
    volatile struct bb_hdr *h = bb_h();
    if (bb_len >= bb_cap) {
        h->state = BB_TRUNCATED;
        bb_clflush(h); bb_mfence();
        bb_mode = BB_TRUNCATED;
        return;
    }
    volatile char *p = (volatile char *)(bbox_base + BB_HDR_SIZE + bb_len);
    *p = c;
    bb_clflush(p);
    h->len = ++bb_len;
    bb_clflush(h);
}

/* CRC-32 (IEEE) of what is actually in the window, read back 8 bytes at a time. */
static uint32_t bb_crc_readback(void)
{
    uint32_t crc = 0xffffffffu;
    const volatile uint64_t *w = (const volatile uint64_t *)(bbox_base + BB_HDR_SIZE);
    uint64_t i = 0;
    for (; i + 8 <= bb_len; i += 8) {
        uint64_t v = w[i / 8];
        for (int k = 0; k < 8; k++, v >>= 8) crc = bb_crc_table[(crc ^ (uint8_t)v) & 0xff] ^ (crc >> 8);
    }
    for (; i < bb_len; i++) {
        uint8_t v = ((const volatile uint8_t *)(bbox_base + BB_HDR_SIZE))[i];
        crc = bb_crc_table[(crc ^ v) & 0xff] ^ (crc >> 8);
    }
    return ~crc;
}

/* Finalise: crc32 and tsc_end first, the state last. A truncated box stays BB_TRUNCATED. Returns
 * the final state; the log is closed afterwards (bb_put does nothing). */
static uint32_t bb_finish(uint32_t state, uint32_t *crc_out)
{
    if (bb_mode != BB_RUNNING && bb_mode != BB_TRUNCATED) return 0;
    if (bb_mode == BB_TRUNCATED) state = BB_TRUNCATED;
    volatile struct bb_hdr *h = bb_h();
    uint32_t crc = bb_crc_readback();
    h->crc32 = crc;
    h->tsc_end = now();
    bb_clflush(h); bb_mfence();
    h->state = state;
    bb_clflush(h); bb_mfence();
    bb_mode = (int)state;
    *crc_out = crc;
    return state;
}
