/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm X1 for hardware: the X1_IMAGES protection domain. Its ELF carries the guest kernel,
 * initrd and DSDT (package_guest_images.S); at start it copies them into a memory region that
 * every VMM maps read-only, then does nothing. It runs at a higher priority than the VMMs, so
 * the copy is complete before the first VMM looks at it.
 */
#include <stdint.h>
#include <string.h>
#include <microkit.h>
#include "x1hw.h"

extern char _guest_kernel_image[];
extern char _guest_kernel_image_end[];
extern char _guest_dsdt_aml[];
extern char _guest_dsdt_aml_end[];
extern char _guest_initrd_image[];
extern char _guest_initrd_image_end[];

/* the region: mapped read-write here, read-only in the VMMs (meta_hw.py checks the size) */
static const uintptr_t images_vaddr = X1HW_IMAGES_VADDR;
static const uintptr_t images_size = X1HW_IMAGES_SIZE;

static uint64_t put(uint64_t off, const char *src, uint64_t size)
{
    memcpy((char *)images_vaddr + off, src, size);
    return (off + size + 0xfff) & ~0xffful;
}

void init(void)
{
    struct x1hw_images *h = (struct x1hw_images *)images_vaddr;
    uint64_t kernel = _guest_kernel_image_end - _guest_kernel_image;
    uint64_t initrd = _guest_initrd_image_end - _guest_initrd_image;
    uint64_t dsdt = _guest_dsdt_aml_end - _guest_dsdt_aml;
    if (0x1000 + kernel + initrd + dsdt + 0x3000 > images_size) {
        /* magic stays 0: the VMM reports "no guest images" on the screen */
        microkit_dbg_puts("X1_IMAGES: the image region is too small\n");
        return;
    }
    uint64_t off = 0x1000;
    h->kernel_off = off;
    h->kernel_size = kernel;
    off = put(off, _guest_kernel_image, kernel);
    h->initrd_off = off;
    h->initrd_size = initrd;
    off = put(off, _guest_initrd_image, initrd);
    h->dsdt_off = off;
    h->dsdt_size = dsdt;
    put(off, _guest_dsdt_aml, dsdt);
    h->magic = X1HW_IMAGES_MAGIC;
}

void notified(microkit_channel ch)
{
}
