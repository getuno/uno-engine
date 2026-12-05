/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uno-vmm 8.1: what the libvmm virtio harnesses share (fuzz_common.c): the input reader, guest RAM, the
 * ring window, the stand-ins for Microkit, the PCI bus and the interrupt controller, and the assert of
 * the debug build we ship (a failed libvmm assert traps the VMM: here it ends the input, counted).
 */
#pragma once

#include <setjmp.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Guest RAM: one region; outside it gpa_to_hva() says NULL. 4 MiB: room for a virtio-blk request larger
 * than the disk's data region (3 MiB), which the VMM must split into chunks. */
#define FUZZ_RAM_GPA 0x100000ull
#define FUZZ_RAM_SIZE 0x400000ull

/* the bytes of the input, read front to back; past the end everything reads 0 */
typedef struct {
    const uint8_t *p;
    size_t n;
} fuzz_in_t;

static inline bool fin_more(const fuzz_in_t *in)
{
    return in->n > 0;
}

static inline uint8_t fin_u8(fuzz_in_t *in)
{
    if (!in->n) {
        return 0;
    }
    in->n--;
    return *in->p++;
}

static inline uint16_t fin_u16(fuzz_in_t *in)
{
    uint16_t lo = fin_u8(in);
    return lo | (uint16_t)fin_u8(in) << 8;
}

static inline uint32_t fin_u32(fuzz_in_t *in)
{
    uint32_t lo = fin_u16(in);
    return lo | (uint32_t)fin_u16(in) << 16;
}

static inline uint64_t fin_u64(fuzz_in_t *in)
{
    uint64_t lo = fin_u32(in);
    return lo | (uint64_t)fin_u32(in) << 32;
}

extern uint8_t *fuzz_ram;    /* FUZZ_RAM_SIZE bytes at FUZZ_RAM_GPA */
extern uint8_t *fuzz_window; /* one ring window, UNO_RING_WINDOW bytes */
extern jmp_buf fuzz_vmm_died;
extern const char *fuzz_last_assert;
extern unsigned long fuzz_notified[64];
extern unsigned long fuzz_virq;

/* Allocate RAM and the window once, zero them and reset the counters for a new input. */
void fuzz_reset(void);
/* The parts of the window libvmm must never touch (everything but `[off, off + len)` ranges given) are
 * poisoned for ASan: a read or write there by the VMM is reported. */
void fuzz_window_allow_only(const uint64_t (*ranges)[2], int n);
void fuzz_window_unpoison(void);
/* The VMM traps on a failed assert (CONFIG_DEBUG_BUILD): print it once per site when FUZZ_VERBOSE is set. */
void fuzz_note_assert(const char *what);
bool fuzz_verbose(void);
/* A violated property of the harness: report it as a crash. */
#define FUZZ_CHECK(cond, ...)                                                                                          \
    do {                                                                                                               \
        if (!(cond)) {                                                                                                 \
            fuzz_fail(__FILE__, __LINE__, #cond);                                                                      \
        }                                                                                                              \
    } while (0)
void fuzz_fail(const char *file, int line, const char *what) __attribute__((noreturn));

/* Every byte of `before`/`after` (n bytes) outside the `allowed` [offset, length) ranges is the same. */
void fuzz_only_changed(const void *before, const void *after, size_t n, const size_t (*allowed)[2], int na,
                       const char *what);
