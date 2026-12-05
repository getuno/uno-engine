/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Root task entry for the SVM spike: seL4 passes the BootInfo pointer in rdi. */
    .section .text.start, "ax"
    .globl _start
    .code64
_start:
    leaq    _stack_top(%rip), %rsp
    call    main
1:  jmp     1b

    .section .bss
    .balign 16
    .space  65536
_stack_top:
