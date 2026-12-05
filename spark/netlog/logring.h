/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark netlog: the two shared memory areas between a console owner (hello, the cell manager)
 * and the netlog PD. Header-only; freestanding.
 *
 *   nl_ring  (NL_RING_MR_SIZE)  console owner: read/write, netlog: READ-ONLY
 *       every console byte, addressed by its absolute position since boot; netlog serves ranges
 *       of it to the authenticated client. Also the owner's "reset the machine now" request.
 *   nl_diag  (NL_DIAG_MR_SIZE)  netlog: read/write, console owner: READ-ONLY
 *       netlog's own status lines (link, addresses, errors); the owner copies them to its console
 *       (screen, COM port - and through that into nl_ring), so a dead network explains itself on
 *       the BMC screen.
 *
 * Neither side trusts the other's area: sizes are compile-time constants, positions are masked,
 * and a reader re-checks the writer's position after copying (the writer may lap it). */
#pragma once
#include <stddef.h>
#include <stdint.h>

#define NL_RING_MAGIC 0x31474e52u /* "RNG1" */
#define NL_RING_HDR 0x1000u
#define NL_RING_DATA 0x100000u /* 1 MiB, power of two */
#define NL_RING_MR_SIZE (NL_RING_HDR + NL_RING_DATA)
#define NL_RING_RESET_REQ 0x5245534554212121ull /* "RESET!!!" */

/*   nl_reset (4 KiB)            netlog: read/write, the watchdog PD: READ-ONLY - only in images whose
 *       reset ports belong to the batch's watchdog PD (cells/manager/b1wdog.c): netlog's way to ask
 *       for the machine reset an authenticated client ordered. */
#define NL_RESET_ASK 0x4e45544c52535421ull /* "NETLRST!" */

#define NL_DIAG_MAGIC 0x31474944u /* "DIG1" */
#define NL_DIAG_HDR 0x1000u
#define NL_DIAG_DATA 0x1000u /* 4 KiB, power of two */
#define NL_DIAG_MR_SIZE (NL_DIAG_HDR + NL_DIAG_DATA)

struct nl_ring_hdr {
    uint32_t magic;
    uint32_t reserved;
    volatile uint64_t head;      /* bytes written since boot; byte i lives at data[i % NL_RING_DATA] */
    volatile uint64_t reset_req; /* NL_RING_RESET_REQ: the owner asks netlog to reset the machine */
};

struct nl_diag_hdr {
    uint32_t magic;
    uint32_t reserved;
    volatile uint64_t head; /* published after a whole line is in place */
    volatile uint64_t word; /* offset 16: one value the writing PD publishes for the console owner (the cell manager's
                             * watchdog client, cell-system/manager/engine.c): netlog - NL_DIAG_LINK_UP while the
                             * NIC's link is up, else 0; the edge - its TLS handshakes so far */
};
#define NL_DIAG_WORD_OFF 16u
#define NL_DIAG_LINK_UP 1u

/* ---------------------------------------------------------------- console owner side */

static inline void nl_ring_init(uintptr_t base)
{
    struct nl_ring_hdr *h = (struct nl_ring_hdr *)base;
    h->magic = NL_RING_MAGIC;
}

static inline void nl_ring_putc(uintptr_t base, char c)
{
    struct nl_ring_hdr *h = (struct nl_ring_hdr *)base;
    uint64_t head = h->head;
    ((volatile uint8_t *)(base + NL_RING_HDR))[head & (NL_RING_DATA - 1)] = (uint8_t)c;
    h->head = head + 1; /* one writer; a 64-bit store is atomic on the 64-bit targets we build for */
}

static inline void nl_ring_request_reset(uintptr_t base)
{
    ((struct nl_ring_hdr *)base)->reset_req = NL_RING_RESET_REQ;
}

/* Copy netlog's new status lines to the console: putc is called for every byte not seen before.
 * *pos is the owner's private read position (start at 0). Returns the number of bytes copied. */
static inline size_t nl_diag_pump(uintptr_t base, uint64_t *pos, void (*putc)(char))
{
    const struct nl_diag_hdr *h = (const struct nl_diag_hdr *)base;
    if (h->magic != NL_DIAG_MAGIC) return 0; /* netlog has not started yet */
    uint64_t head = h->head;
    if (head < *pos) *pos = head;                             /* never trust: writer went backwards */
    if (head - *pos > NL_DIAG_DATA) *pos = head - NL_DIAG_DATA; /* lapped: the oldest lines are gone */
    size_t n = 0;
    for (; *pos < head; (*pos)++, n++) {
        putc((char)((const volatile uint8_t *)(base + NL_DIAG_HDR))[*pos & (NL_DIAG_DATA - 1)]);
    }
    return n;
}

/* ---------------------------------------------------------------- netlog side */

/* Read up to max bytes of the console log starting at *off. On return *start..*end is the range
 * the ring still holds and *off is where the returned bytes really begin (moved forward if the
 * requested position was already overwritten, clamped to *end if it lies in the future). */
static inline size_t nl_ring_read(uintptr_t base, uint64_t *off, uint8_t *dst, size_t max,
                                  uint64_t *start, uint64_t *end)
{
    const struct nl_ring_hdr *h = (const struct nl_ring_hdr *)base;
    const volatile uint8_t *data = (const volatile uint8_t *)(base + NL_RING_HDR);
    size_t n = 0;
    for (int attempt = 0; attempt < 4; attempt++) {
        uint64_t head = h->head;
        uint64_t lo = head > NL_RING_DATA ? head - NL_RING_DATA : 0;
        uint64_t o = *off;
        if (o < lo) o = lo;
        if (o > head) o = head;
        n = head - o < max ? (size_t)(head - o) : max;
        for (size_t i = 0; i < n; i++) dst[i] = data[(o + i) & (NL_RING_DATA - 1)];
        /* the writer may have lapped us while we copied: valid only if o is still in the ring */
        uint64_t head2 = h->head;
        uint64_t lo2 = head2 > NL_RING_DATA ? head2 - NL_RING_DATA : 0;
        *start = lo2;
        *end = head2;
        if (head2 >= head && o >= lo2) {
            *off = o;
            return n;
        }
    }
    /* a writer racing this hard is broken or hostile: report an empty read at the newest state */
    *off = *end;
    return 0;
}

static inline int nl_ring_reset_requested(uintptr_t base)
{
    return ((const struct nl_ring_hdr *)base)->reset_req == NL_RING_RESET_REQ;
}

static inline void nl_diag_init(uintptr_t base)
{
    struct nl_diag_hdr *h = (struct nl_diag_hdr *)base;
    h->head = 0;
    h->word = 0;
    h->magic = NL_DIAG_MAGIC;
}

static inline void nl_diag_write(uintptr_t base, const char *s, size_t n)
{
    struct nl_diag_hdr *h = (struct nl_diag_hdr *)base;
    uint64_t head = h->head;
    for (size_t i = 0; i < n; i++) {
        ((volatile uint8_t *)(base + NL_DIAG_HDR))[(head + i) & (NL_DIAG_DATA - 1)] = (uint8_t)s[i];
    }
    h->head = head + n;
}

/* ---------------------------------------------------------------- reset request page (netlog -> watchdog) */

static inline void nl_reset_ask(uintptr_t base) { *(volatile uint64_t *)base = NL_RESET_ASK; }
static inline int nl_reset_asked(uintptr_t base) { return *(const volatile uint64_t *)base == NL_RESET_ASK; }
