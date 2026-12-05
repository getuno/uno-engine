/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark: is the IOMMU really on?
 *
 * seL4 drops the IOMMU silently when the machine's DMAR table has something it does not handle (an RMRR
 * above 4 GiB, a device scope that is not a PCI endpoint, too many units, ...) or when it is started with
 * disable_iommu: the kernel then runs as if the machine had none, the IOSpace master cap is a null cap and
 * bootinfo.numIOPTLevels is 0. A PCI device given to a protection domain is then confined by nothing: its
 * DMA goes to physical addresses.
 *
 * Only the initial task sees the kernel's boot info, so the capDL initialiser writes what it saw into a
 * 16-byte record (cells/patches/rust-sel4-capdl-iommu-status.patch), and a memory region with
 * prefill_bootinfo="x86_iommu_status" (cells/patches/microkit-2.3.1-iommu-status.patch) carries it to
 * the protection domains that map it read-only:
 *
 *   bytes 0..8    "SPKIOMMU"
 *   bytes 8..12   the kernel's number of IOMMU page-table levels, little-endian; 0 = no IOMMU
 *   bytes 12..16  how many IO address spaces the system description has
 *
 * With levels > 0 the initialiser has mapped every IO address space before it started any thread (an
 * error there stops it); with 0 it has set up none and a system that maps this record is started so that
 * it can say what is wrong and refuse to use its devices. A page the initialiser did not fill reads as
 * zeros: "off". */
#pragma once
#include <stdbool.h>
#include <stdint.h>

struct iommu_status {
    bool record;      /* the initialiser's record is there */
    uint32_t levels;  /* 0: the kernel runs without an IOMMU */
    uint32_t spaces;
};

static inline struct iommu_status iommu_status_read(uintptr_t base)
{
    static const uint8_t magic[8] = { 'S', 'P', 'K', 'I', 'O', 'M', 'M', 'U' };
    const volatile uint8_t *p = (const volatile uint8_t *)base;
    struct iommu_status s = { .record = true, .levels = 0, .spaces = 0 };
    for (int i = 0; i < 8; i++) if (p[i] != magic[i]) s.record = false;
    if (!s.record) return s;
    for (int i = 3; i >= 0; i--) {
        s.levels = s.levels << 8 | p[8 + i];
        s.spaces = s.spaces << 8 | p[12 + i];
    }
    return s;
}

/* On = the kernel translates DMA with tables of a depth the initialiser can build (3..6 levels), and this
 * system has at least one IO address space, i.e. its device was given one. Anything else is "off". */
static inline bool iommu_status_on(const struct iommu_status *s)
{
    return s->record && s->levels >= 3 && s->levels <= 6 && s->spaces >= 1;
}
