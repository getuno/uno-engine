/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Cell entry (aarch64). The manager sets pc/sp and x0..x3; memory is fresh and zeroed.
 * Copy the .data load image (inside the shared read-only text) into private .data,
 * then run the program. .bss needs nothing: new frames are zeroed by the kernel. */
    .section .text.start, "ax"
    .global _start
_start:
    ldr x4, =__data_lma
    ldr x5, =__data_start
    ldr x6, =__data_end
1:  cmp x5, x6
    b.hs 2f
    ldr x7, [x4], #8
    str x7, [x5], #8
    b 1b
2:  bl cell_main
3:  b 3b
