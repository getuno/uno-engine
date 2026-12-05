/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * usbh_config.h — the USB host's hardware configuration section (.usbh_config), written by the system's
 * metaprogram (usbnet/stand/meta.py) for the in-PD layout: where the xHCI MMIO is mapped, its interrupt
 * channel, and the PCI config ports if the host wants to read the BARs itself. Proposed by D for A's xHCI
 * (A may replace it with their own; the metaprogram changes in one place).
 *
 * x86 has no device tree, so sDDF's device_resources cannot describe the controller: this is the x86 stand-in.
 */
#pragma once

#include <stdint.h>

#define USBH_CONFIG_MAGIC_LEN 8
#define USBH_CONFIG_MAGIC "usbh/1\0"

typedef struct usbh_region {
    uint64_t vaddr;
    uint64_t paddr;
    uint64_t size;
} usbh_region_t;

typedef struct usbh_config {
    char magic[USBH_CONFIG_MAGIC_LEN];
    usbh_region_t mmio;     /* xHCI BAR 0 (capability + operational + runtime + doorbells), uncached */
    uint8_t irq_ch;         /* Microkit channel of the controller's interrupt (INTx on the IOAPIC in QEMU) */
    uint8_t pci_bus, pci_dev, pci_fn; /* where the metaprogram expects the controller (QEMU pc: 00:02.0) */
    uint16_t pci_cfg_port;  /* 0xCF8 if the PD may touch PCI config space (IoPort granted), 0 if not */
    uint16_t flags;
} usbh_config_t;

#define USBH_CFG_F_HAS_PCI_CFG 0x1 /* the PD has the 0xCF8..0xCFF I/O ports */

_Static_assert(sizeof(usbh_config_t) == 40, "usbh_config_t layout changed: update meta.py");
_Static_assert(__builtin_offsetof(usbh_config_t, irq_ch) == 32, "usbh_config_t: irq_ch offset");
