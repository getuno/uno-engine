/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * wdog_config.h — the section .wdog_config of wdog.elf, written by wdog/meta.py add_wdog() (struct layout below =
 * its struct.pack format). Microkit I/O ports and memory are static, so the TCO base and RCBA come from the build
 * (the machine's inventory; QEMU q35: 0x660 / 0xfed1c000 with OVMF). With the 0xCF8 port wdog checks them against
 * what the chipset says before touching anything, and refuses on a mismatch, printing the right numbers.
 */
#pragma once

#include <stdint.h>

#define WDOG_CFG_MAGIC 0x47445775u /* "uWDG" */
#define WDOG_CFG_VERSION 1
#define WDOG_IOPORT_NONE 0xff

struct wdog_config {
    uint32_t magic;
    uint8_t version;
    uint8_t mgr_ch;          /* the client's channel: notify = alive, ppcall = command */
    uint8_t tco_ioport;      /* I/O port id of TCO base .. +0x1f (required) */
    uint8_t smi_ioport;      /* id of SMI_EN (TCO base - 0x30, 4 ports), or NONE */
    uint8_t cfg_ioport;      /* id of 0xCF8..0xCFF (check + 0xCF9 reset fallback), or NONE */
    uint8_t cmos_ioport;     /* id of 0x70..0x71 (GRUB markers), or NONE */
    uint8_t cmos_index;      /* the CMOS byte of the markers (lower bank, 0x40..0x7f) */
    uint8_t reserved0;
    uint16_t tco_base;
    uint16_t reserved1;
    uint32_t rcba;           /* RCBA (16 KiB aligned) */
    uint32_t boot_timeout_s; /* until the first alive */
    uint32_t alive_timeout_s;/* from the last alive */
    uint32_t reserved2;
    uint64_t gcs_page_vaddr; /* where RCBA + 0x3000 is mapped (uncached), GCS at +0x410 */
};
_Static_assert(sizeof(struct wdog_config) == 40, "wdog_config layout is meta.py's");

/* CMOS marker values (docs/DEMO_NODE_BOOT.md): GRUB reads the byte, acts, and writes 0 */
#define WDOG_CMOS_HEALTHY 0xa5     /* this seL4 boot was good: GRUB resets its attempt counter */
#define WDOG_CMOS_MAINTENANCE 0x5a /* boot Ubuntu once */
