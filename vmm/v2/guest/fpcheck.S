/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uno-vmm V2 guest test program: keeps its state ONLY in FP/SIMD registers, so a snapshot that
 * loses the guest's FPU/SIMD state is caught (Linux keeps a running task's FP registers live in
 * the CPU; nothing of this loop is ever in memory).
 *   d8 += d9 (1.0) and x19 += 1 every iteration; v10 holds a 128-bit pattern;
 *   every 2^20 iterations: d8 must equal (double)x19 and v10 must be intact -> write "." to
 *   stdout, else write "FPCHECK_BAD\n" and exit 1.
 * Freestanding aarch64 Linux binary (no libc): clang -target aarch64-linux-gnu -nostdlib -static.
 */
    .text
    .globl _start
_start:
    fmov    d9, #1.0
    movi    d8, #0
    mov     x19, #0
    ldr     q10, pattern
    ldr     q11, pattern
loop:
    fadd    d8, d8, d9
    add     x19, x19, #1
    tst     x19, #0xfffff
    b.ne    loop
    scvtf   d12, x19
    fcmp    d8, d12
    b.ne    bad
    ldr     q11, pattern                /* fresh copy from memory to compare v10 with */
    cmeq    v13.2d, v10.2d, v11.2d
    uminv   b14, v13.16b
    umov    w0, v14.b[0]
    cmp     w0, #0xff
    b.ne    bad
    mov     x0, #1
    adr     x1, dot
    mov     x2, #1
    mov     x8, #64                     /* write */
    svc     #0
    b       loop
bad:
    mov     x0, #1
    adr     x1, badmsg
    mov     x2, #12
    mov     x8, #64
    svc     #0
    mov     x0, #1
    mov     x8, #93                     /* exit */
    svc     #0

    .balign 16
pattern:
    .quad   0x0123456789abcdef, 0xfedcba9876543210
dot:
    .ascii  "."
badmsg:
    .ascii  "FPCHECK_BAD\n"
