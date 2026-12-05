/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uno-vmm M1: guest kernel, initrd and DSDT of the cell VMM, in the read-only (shared) part of
 * the image. libvmm's tools/package_guest_images.S puts them into writable sections, which would
 * give every VM its own 31 MB copy.
 */
    .section .guest_images, "a", @progbits
    .balign 4096
    .global _guest_kernel_image, _guest_kernel_image_end
_guest_kernel_image:
    .incbin GUEST_KERNEL_IMAGE_PATH
_guest_kernel_image_end:
    .balign 4096
    .global _guest_initrd_image, _guest_initrd_image_end
_guest_initrd_image:
    .incbin GUEST_INITRD_IMAGE_PATH
_guest_initrd_image_end:
    .balign 16
    .global _guest_dsdt_aml, _guest_dsdt_aml_end
_guest_dsdt_aml:
    .incbin GUEST_DSDT_AML_PATH
_guest_dsdt_aml_end:
