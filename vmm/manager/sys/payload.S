/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uno-vmm installer (docs/INSTALLER.md, M1_INSTALL=1): the payload built into the manager — the ESP image
 * (a FAT32 image written to the start of the EFI system partition) and the signed system image (docs/IMAGE_SIGNING.md)
 * written to slot A. Table of [start, end) pairs: ESP, then the system image (manager/sel4/mgr/src/install.rs).
 */
    .section .rodata.uno_install_payload, "a"
#ifdef INSTALL_ESP_PATH
    .balign 4096
pay_esp_start:
    .incbin INSTALL_ESP_PATH
pay_esp_end:
    .balign 4096
pay_img_start:
    .incbin INSTALL_IMAGE_PATH
pay_img_end:
#else
/* M1_AB=1 without M1_INSTALL=1: no payload built in — empty spans, install.rs::payload() returns None. */
pay_esp_start:
pay_esp_end:
pay_img_start:
pay_img_end:
#endif

    .balign 8
    .globl uno_install_payload
uno_install_payload:
    .quad pay_esp_start, pay_esp_end
    .quad pay_img_start, pay_img_end
    .size uno_install_payload, . - uno_install_payload
/* install.rs declares the table as [[usize; 2]; 2]; scripts/m1/check-seams.py checks this size (32) at build time. */
