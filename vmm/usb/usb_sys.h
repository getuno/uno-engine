/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm USB: the xHCI host library's configuration section (.usb_driver_config), written by
 * usb/meta.py:add_usb_host() into the PD that links usb/xhci.c (usbh.h).
 * The layout here and the struct.pack in meta.py must agree (magic + version checked at boot).
 */
#pragma once

#include <stdint.h>

#define USB_DRV_MAGIC_LEN 5
static const char USB_DRV_MAGIC[USB_DRV_MAGIC_LEN] = { 'u', 'X', 'H', 'C', 0x1 };
#define USB_DRV_VERSION 4

enum usb_irq_mode { USB_IRQ_NONE = 0, USB_IRQ_MSI = 1, USB_IRQ_IOAPIC = 2 };
/* where BAR0 is mapped from (docs/PCI_WINDOW.md): FIXED = mmio_paddr is the controller's BAR0 as the firmware set it
 * (the driver refuses another); PCI = mmio_paddr is the placeholder of a window the capDL initialiser moved to the
 * BAR0 of the first xHCI controller on the bus (the driver finds the same device and checks the registers) */
enum usb_window_mode { USB_WINDOW_FIXED = 0, USB_WINDOW_PCI = 1 };
/* pci_bus/dev/func of USB_PCI_ANY: the first controller of the xHCI class, found by the driver (usb/xhci.c pci_find_class) */
#define USB_PCI_ANY 0xFF
/* cfg_ioport of USB_CFG_IOPORT_NONE: the PD has no I/O port cap for 0xCF8..0xCFF (another PD has it: Microkit gives a
 * port to one PD, and next to the NVMe driver that PD is the NVMe's). The driver then never touches configuration
 * space: BAR0 only through the PCI window (USB_WINDOW_PCI), no interrupt (USB_IRQ_NONE: the PD polls from its timer,
 * usbh_poll), Memory Space and Bus Master switched on by the capDL initialiser while it holds 0xCF8 (docs/PCI_WINDOW.md) */
#define USB_CFG_IOPORT_NONE 0xFF

typedef struct usb_drv_config {
    char magic[USB_DRV_MAGIC_LEN];
    uint8_t version;
    uint8_t irq_mode;        /* enum usb_irq_mode */
    uint8_t irq_channel;     /* channel of the IRQ (MSI or IOAPIC) */
    uint8_t msi_vector;      /* CPU vector the device must put in its MSI data (IRQ_INT_OFFSET + vector arg) */
    uint8_t pci_bus, pci_dev, pci_func;   /* where the controller is expected (USB_PCI_ANY: the first of its class) */
    uint8_t cfg_ioport;      /* I/O port id of 0xCF8..0xCFF, or USB_CFG_IOPORT_NONE */
    uint8_t timer_channel;   /* unused: the timer channel comes from .timer_client_config */
    uint8_t window;          /* enum usb_window_mode */
    uint8_t rsvd;
    uint64_t mmio_vaddr;     /* BAR0 mapping */
    uint64_t mmio_paddr;
    uint64_t mmio_size;
    uint64_t dma_vaddr;      /* the driver's own DMA pool (rings, contexts, scratchpads, enumeration buffers) */
    uint64_t dma_paddr;
    uint64_t dma_size;
} usb_drv_config_t;
_Static_assert(sizeof(usb_drv_config_t) == 64, "usb_drv_config_t");
