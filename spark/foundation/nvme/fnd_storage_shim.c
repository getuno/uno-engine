/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Foundation Storage PD: the two Microkit calls the Rust PD (crates/uno-storage-pd-microkit) needs and
 * that microkit.h only has as static inline functions. Compiled with the SDK's headers, linked with the
 * Rust static library and libmicrokit (nvme.mk: storage.elf).
 */
#include <stdint.h>
#include <microkit.h>

void fnd_notify(uint32_t ch)
{
    microkit_notify(ch);
}

/* The console of the release kernel: microkit_dbg_puts says nothing there, so in a cell system with a
 * network every line also goes to this PD's status page (gd_diag / st_diag, cell-system/gen_system.py), which the
 * manager copies to its console like netlog's (netlog/logring.h, nl_diag: a header page, then 4 KiB of bytes; the
 * head is published after a whole line). 1: no page in this image. */
uintptr_t fnd_diag_base = 1;

#define FND_DIAG_MAGIC 0x31474944u /* NL_DIAG_MAGIC */
#define FND_DIAG_HDR 0x1000u
#define FND_DIAG_DATA 0x1000u
static char fnd_line[240];
static unsigned fnd_line_n;

static void fnd_diag_flush(void)
{
    volatile uint32_t *magic = (volatile uint32_t *)fnd_diag_base;
    volatile uint64_t *head = (volatile uint64_t *)(fnd_diag_base + 8);
    if (*magic != FND_DIAG_MAGIC) {
        *head = 0;
        *magic = FND_DIAG_MAGIC;
    }
    uint64_t h = *head;
    for (unsigned i = 0; i < fnd_line_n; i++) {
        ((volatile uint8_t *)(fnd_diag_base + FND_DIAG_HDR))[(h + i) & (FND_DIAG_DATA - 1)] = (uint8_t)fnd_line[i];
    }
    __atomic_thread_fence(__ATOMIC_RELEASE);
    *head = h + fnd_line_n;
    fnd_line_n = 0;
}

void fnd_dbg_puts(const char *s)
{
    microkit_dbg_puts(s);
    if (fnd_diag_base <= 1) return;
    for (; *s; s++) {
        fnd_line[fnd_line_n++] = *s;
        if (*s == '\n' || fnd_line_n == sizeof fnd_line - 1) {
            if (*s != '\n') fnd_line[fnd_line_n++] = '\n'; /* a line too long goes on the next one */
            fnd_diag_flush();
        }
    }
}
