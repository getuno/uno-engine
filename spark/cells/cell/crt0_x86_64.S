/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Cell entry (x86_64): same as aarch64; rsp = 16-byte aligned stack top, args in rdi..rcx. */
    .section .text.start, "ax"
    .global _start
_start:
    lea __data_lma(%rip), %r8
    lea __data_start(%rip), %r9
    lea __data_end(%rip), %r10
1:  cmp %r10, %r9
    jae 2f
    mov (%r8), %rax
    mov %rax, (%r9)
    add $8, %r8
    add $8, %r9
    jmp 1b
2:  call cell_main
3:  jmp 3b
