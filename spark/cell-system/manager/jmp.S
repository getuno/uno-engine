/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Minimal setjmp/longjmp for the engine's fallible cell creation (no libc in a PD).
 * eng_setjmp(buf) returns 0; eng_longjmp(buf) makes it return 1. Callee-saved state only. */
#if defined(__aarch64__)
    .text
    .global eng_setjmp
eng_setjmp:                     /* buf: x19..x30 (12), sp, d8..d15 (8) = 21 words */
    stp x19, x20, [x0, #0]
    stp x21, x22, [x0, #16]
    stp x23, x24, [x0, #32]
    stp x25, x26, [x0, #48]
    stp x27, x28, [x0, #64]
    stp x29, x30, [x0, #80]
    mov x9, sp
    str x9, [x0, #96]
    stp d8, d9, [x0, #104]
    stp d10, d11, [x0, #120]
    stp d12, d13, [x0, #136]
    stp d14, d15, [x0, #152]
    mov x0, #0
    ret
    .global eng_longjmp
eng_longjmp:
    ldp x19, x20, [x0, #0]
    ldp x21, x22, [x0, #16]
    ldp x23, x24, [x0, #32]
    ldp x25, x26, [x0, #48]
    ldp x27, x28, [x0, #64]
    ldp x29, x30, [x0, #80]
    ldr x9, [x0, #96]
    mov sp, x9
    ldp d8, d9, [x0, #104]
    ldp d10, d11, [x0, #120]
    ldp d12, d13, [x0, #136]
    ldp d14, d15, [x0, #152]
    mov x0, #1
    ret
#elif defined(__x86_64__)
    .text
    .global eng_setjmp
eng_setjmp:                     /* buf: rbx rbp r12 r13 r14 r15 rsp rip = 8 words */
    mov %rbx, 0(%rdi)
    mov %rbp, 8(%rdi)
    mov %r12, 16(%rdi)
    mov %r13, 24(%rdi)
    mov %r14, 32(%rdi)
    mov %r15, 40(%rdi)
    lea 8(%rsp), %rdx           /* caller's rsp after return */
    mov %rdx, 48(%rdi)
    mov (%rsp), %rdx            /* return address */
    mov %rdx, 56(%rdi)
    xor %eax, %eax
    ret
    .global eng_longjmp
eng_longjmp:
    mov 0(%rdi), %rbx
    mov 8(%rdi), %rbp
    mov 16(%rdi), %r12
    mov 24(%rdi), %r13
    mov 32(%rdi), %r14
    mov 40(%rdi), %r15
    mov 48(%rdi), %rsp
    mov $1, %eax
    jmp *56(%rdi)
#endif
