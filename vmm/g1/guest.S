/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Guest code of the G1 microbenchmarks (g1/bench.c). Copied by the VMM to guest-physical 0x1000
 * and run in 64-bit mode with identity-mapped guest page tables (2 MiB pages, 0..2 GiB).
 * Position independent. The VMM passes the entry point (one of the labels) as RIP on VMEnter.
 *
 *   g1_guest_cpuid   CPUID in a loop: every iteration is one unconditional VM exit
 *   g1_guest_vmcall  VMCALL in a loop: the same with the hypercall instruction
 *   g1_guest_touch   read one byte-aligned quadword of every 4 KiB page from rbx upwards, forever:
 *                    every first touch is an EPT violation; the VMM maps the page and resumes
 *                    at the same RIP (the instruction is retried)
 *   g1_guest_touch_wrap  the same over a window: cursor in rsi, end in rdi, start in rbp (registers
 *                    CPUID leaves alone); at the end of the window VMCALL (the VMM unmaps the
 *                    window) and again from the start
 *   g1_guest_writes, g1_guest_reads   write / read one quadword in each of rsi pages from rbx,
 *                    rcx bytes apart, then CPUID (dirty log)
 *   g1_guest_fpu     move rbx through xmm0 into rsi, then CPUID (self-check: guest FPU state)
 *   g1_guest_cr0_set, g1_guest_cr0_clr   read CR0 into rsi, write it back with CD (bit 30) set /
 *                    cleared, read it again into rdi, then CPUID (self-check: the guest does not
 *                    own CR0.CD)
 *   g1_guest_wbinvd  WBINVD, then CPUID (self-check K1: WBINVD exits to the VMM)
 *   g1_guest_cr2     rbx into CR2, CPUID, CR2 into rsi, CPUID (self-check K1: the guest's CR2
 *                    survives what runs on the core between a VM exit and the next entry)
 *   g1_guest_readloop  forever, no exits: read the quadword at rbx, store it at rcx, count at
 *                    rcx+8 (self-check K1, SMP: a page unmapped while the guest runs on another core)
 *   g1_guest_evwait  esi = 0xbad0, CPUID (self-check K1, vtx/0012: where the guest is when the VMM
 *                    injects an event; reaching this CPUID means the event was not delivered)
 *   g1_guest_evh     the guest's handler of the injected events: esi = 0x600d, rdi = the
 *                    quadword on top of its stack (the error code, if the event has one), CPUID
 *   g1_guest_until   count loop iterations in rsi (from 0) until the TSC reaches rbx, then CPUID
 *                    (self-check DL, vtx/0013: the guest of a VMEnter with a deadline; a deadline
 *                    exit leaves it inside the loop, entering again goes on counting)
 *   g1_guest_spin    the loop of budget_worker() in bench.c: spin reading the TSC and record
 *                    every jump larger than gap_ticks as (burst, gap) in the record area at
 *                    rbx (struct br_area: want, n, gap_ticks, hic_ticks, hic_n, hic_max in the
 *                    first page, bursts in the second, gaps in the third); CPUID when n == want
 */
    .section .rodata.guest, "a"
    .globl g1_guest_start
    .globl g1_guest_end
    .globl g1_guest_cpuid
    .globl g1_guest_vmcall
    .globl g1_guest_touch
    .globl g1_guest_fpu
    .globl g1_guest_spin
    .globl g1_guest_touch_wrap
    .globl g1_guest_writes
    .globl g1_guest_reads
    .globl g1_guest_cr0_set
    .globl g1_guest_cr0_clr
    .globl g1_guest_wbinvd
    .globl g1_guest_cr2
    .globl g1_guest_readloop
    .globl g1_guest_evwait
    .globl g1_guest_evh
    .globl g1_guest_until
    .code64
g1_guest_start:
g1_guest_cpuid:
1:  xor     %eax, %eax
    xor     %ecx, %ecx
    cpuid
    jmp     1b

g1_guest_vmcall:
1:  vmcall
    jmp     1b

g1_guest_touch:
1:  movq    (%rbx), %rax
    add     $0x1000, %rbx
    jmp     1b

g1_guest_fpu:
1:  movq    %rbx, %xmm0             /* first FPU/SSE use: the kernel loads the guest's FPU image */
    movq    %xmm0, %rsi
    xor     %eax, %eax
    xor     %ecx, %ecx
    cpuid
    jmp     1b

g1_guest_touch_wrap:
1:  movq    (%rsi), %rax
    add     $0x1000, %rsi
    cmp     %rdi, %rsi
    jb      1b
    mov     %rbp, %rsi
    vmcall
    jmp     1b

/* rsi pages from rbx, rcx bytes apart: write (or only read) one quadword in each, then CPUID */
g1_guest_writes:
1:  movq    %rsi, (%rbx)
    add     %rcx, %rbx
    dec     %rsi
    jnz     1b
2:  xor     %eax, %eax
    xor     %ecx, %ecx
    cpuid
    jmp     2b

g1_guest_reads:
1:  movq    (%rbx), %rax
    add     %rcx, %rbx
    dec     %rsi
    jnz     1b
2:  xor     %eax, %eax
    xor     %ecx, %ecx
    cpuid
    jmp     2b

/* CR0 is 32 bits wide here (the upper half is zero): the 32-bit OR/AND clear nothing that is set */
g1_guest_cr0_set:
    mov     %cr0, %rax
    mov     %rax, %rsi
    or      $0x40000000, %eax
    mov     %rax, %cr0
    mov     %cr0, %rdi
1:  xor     %eax, %eax
    xor     %ecx, %ecx
    cpuid
    jmp     1b

g1_guest_cr0_clr:
    mov     %cr0, %rax
    mov     %rax, %rsi
    and     $0xbfffffff, %eax
    mov     %rax, %cr0
    mov     %cr0, %rdi
1:  xor     %eax, %eax
    xor     %ecx, %ecx
    cpuid
    jmp     1b

g1_guest_wbinvd:
    wbinvd
1:  xor     %eax, %eax
    xor     %ecx, %ecx
    cpuid
    jmp     1b

g1_guest_cr2:
    mov     %rbx, %cr2
    xor     %eax, %eax
    xor     %ecx, %ecx
    cpuid                           /* exit: the VMM lets another thread fault on this core */
    mov     %cr2, %rsi
1:  xor     %eax, %eax
    xor     %ecx, %ecx
    cpuid
    jmp     1b

g1_guest_readloop:
1:  movq    (%rbx), %rax
    movq    %rax, (%rcx)
    incq    8(%rcx)
    jmp     1b

g1_guest_evwait:
    mov     $0xbad0, %esi
    xor     %eax, %eax
    xor     %ecx, %ecx
    cpuid
    jmp     g1_guest_evwait

g1_guest_evh:
    mov     $0x600d, %esi
    mov     (%rsp), %rdi
    xor     %eax, %eax
    xor     %ecx, %ecx
    cpuid
    jmp     g1_guest_evh

g1_guest_until:
    xor     %esi, %esi
1:  inc     %rsi
    rdtsc
    shl     $32, %rdx
    or      %rdx, %rax
    cmp     %rbx, %rax
    jb      1b
2:  xor     %eax, %eax
    xor     %ecx, %ecx
    cpuid
    jmp     2b

g1_guest_spin:
    rdtsc
    shl     $32, %rdx
    or      %rdx, %rax
    mov     %rax, %r8               /* last */
    mov     %rax, %r9               /* start of the current burst */
1:  mov     8(%rbx), %rcx           /* n */
    cmp     0(%rbx), %rcx
    jae     9f
    rdtsc
    shl     $32, %rdx
    or      %rdx, %rax              /* now */
    mov     %rax, %rdx
    sub     %r8, %rdx               /* d = now - last */
    cmp     24(%rbx), %rdx
    jbe     3f                      /* d <= hic_ticks */
    cmp     16(%rbx), %rdx
    jbe     2f                      /* d <= gap_ticks: a short interruption */
    mov     %r8, %rsi
    sub     %r9, %rsi               /* burst = last - start */
    mov     %rsi, 0x1000(%rbx, %rcx, 8)
    mov     %rdx, 0x2000(%rbx, %rcx, 8)
    inc     %rcx
    mov     %rcx, 8(%rbx)
    mov     %rax, %r9
    jmp     3f
2:  incq    32(%rbx)                /* hic_n */
    cmp     40(%rbx), %rdx
    jbe     3f
    mov     %rdx, 40(%rbx)          /* hic_max */
3:  mov     %rax, %r8
    jmp     1b
9:  xor     %eax, %eax
    xor     %ecx, %ecx
    cpuid
    jmp     9b
g1_guest_end:
