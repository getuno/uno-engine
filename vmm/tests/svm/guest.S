/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Guest code for the SVM spike. Copied by the VMM to guest-physical 0x1000 and run in 64-bit
 * mode with identity-mapped guest page tables (2 MiB pages, 0..1 GiB). Position independent.
 *
 * Inputs (set by the VMM through VCPU WriteRegisters):
 *   rdi  mode: 1 = full test (VM A), 2 = isolation test (VM B), 3 = triple fault,
 *              4 = read back own marker, 5 = spin forever (preemption test),
 *              6 = read every 4 KiB page below r14, 7 = read GPA 0x200000,
 *              8 = write r13 to the address in r14,
 *              9 = forever: read the qword at r14, store it at 0x2a00, count at 0x2a08 (SMP test),
 *              10 = WBINVD, then HLT,
 *              11 = spin until the TSC reaches r14 (counting at 0x2900), then out32 0x9e, again
 *                   (deadline tests: a guest that does not exit by itself for a known time)
 *              12 = out32 0x9c 0xbad0: where an injected event finds the guest (event re-queue
 *                   test); reaching it means the event was not delivered. guest_evh: the guest's
 *                   handler of those events, out32 0x9c 0x600d with rbx = the top of its stack
 *   r13  marker value for this VM
 *   r12  host-physical address of kernel-owned memory (mode 1)
 *   r14  an address that must NOT be reachable (host-physical address of foreign memory);
 *        mode 6: end of the sweep
 * Before an access that should fault, r15 holds the address to resume at; the VMM resumes
 * there instead of retrying (QEMU TCG has no NRIP save, so the VMM cannot learn lengths).
 * Ports: 0x99 byte, 0x9a..0x9d dword. Data page: 0x2000 (marker at 0x2800, counter 0x2900).
 */
    .section .rodata.guest, "a"
    .globl guest_blob_start
    .globl guest_blob_end
    .code64
guest_blob_start:
    cmp     $1, %rdi
    je      mode1
    cmp     $2, %rdi
    je      mode2
    cmp     $3, %rdi
    je      mode3
    cmp     $4, %rdi
    je      mode4
    cmp     $5, %rdi
    je      mode5
    cmp     $6, %rdi
    je      mode6
    cmp     $7, %rdi
    je      mode7
    cmp     $8, %rdi
    je      mode8
    cmp     $9, %rdi
    je      mode9
    cmp     $10, %rdi
    je      mode10
    cmp     $11, %rdi
    je      mode11
    cmp     $12, %rdi
    je      mode12
    hlt

mode1:
    movq    %r13, 0x2800
    mov     $0x99, %dx
    mov     $0x41, %al
    outb    %al, %dx                /* exit: IOIO out8 0x99 'A' */
    mov     $0x40000000, %eax
    xor     %ecx, %ecx
    cpuid                           /* exit: CPUID, VMM answers */
    mov     %ebx, %eax
    mov     $0x9a, %dx
    outl    %eax, %dx               /* exit: IOIO out32 0x9a = EBX from the VMM */
    movabs  $0x1122334455667788, %rax
    mov     $0x200000, %ebx
    movq    %rax, (%rbx)            /* exit: NPF write at 2 MiB, VMM maps a page, retry */
    movq    (%rbx), %rax
    mov     $0x9b, %dx
    outl    %eax, %dx               /* exit: IOIO out32 0x9b = 0x55667788 */
    lea     1f(%rip), %r15
    movq    (%r12), %rax            /* exit: NPF read of a host page the kernel owns (r12) */
1:  lea     2f(%rip), %r15
    movq    (%r14), %rax            /* exit: NPF read of a VMM-only page's host address */
2:  movq    %xmm0, %rax
    mov     $0x9c, %dx
    outl    %eax, %dx               /* exit: IOIO out32 0x9c = low half of xmm0 set via WriteFPU */
    movabs  $0x5555aaaa12345678, %rax
    movq    %rax, %xmm1
    hlt                             /* exit: HLT; VMM reads xmm1 via ReadFPU */
    jmp     mode1

mode2:
    movq    %r13, 0x2800
    movq    0x2800, %rax
    mov     $0x9d, %dx
    outl    %eax, %dx               /* exit: IOIO out32 0x9d = own marker */
    lea     1f(%rip), %r15
    movq    (%r14), %rax            /* exit: NPF: host address of VM A's data page */
1:  lea     2f(%rip), %r15
    mov     $0x200000, %ebx
    movq    (%rbx), %rax            /* exit: NPF: A's demand-mapped GPA is not in B's NPT */
2:  hlt
    jmp     mode2

mode3:
    ud2                             /* IDT limit is 0: #UD -> #GP -> #DF -> triple fault */

mode4:
    movq    0x2800, %rax
    mov     $0x9d, %dx
    outl    %eax, %dx
    hlt
    jmp     mode4

mode5:                              /* rax and rbx are read back by the VMM (VCPU ReadGPRs) */
    movabs  $0x1122334455667788, %rax
    xor     %ebx, %ebx
1:  incq    0x2900
    inc     %rbx
    jmp     1b

mode11:                             /* no exits until the TSC reaches r14 (RDTSC is not intercepted) */
1:  incq    0x2900
    rdtsc
    shl     $32, %rdx
    or      %rdx, %rax
    cmp     %r14, %rax
    jb      1b
    mov     $0x9e, %dx
    outl    %eax, %dx               /* exit: IOIO out32 0x9e */
    jmp     mode11

mode10:
    wbinvd                          /* exit: WBINVD (forced intercept); the VMM skips it */
    hlt
    jmp     mode10

mode9:                              /* no exits: only a fault or an interrupt stops it */
1:  movq    (%r14), %rax
    movq    %rax, 0x2a00
    incq    0x2a08
    jmp     1b

mode8:                              /* one write: r13 to the address in r14 (dirty log test) */
    movq    %r13, (%r14)
    hlt
    jmp     mode8

mode6:                              /* read every 4 KiB page below r14; the VMM resumes at r15 */
    xor     %ebx, %ebx
1:  lea     2f(%rip), %r15
    movq    (%rbx), %rax
2:  add     $0x1000, %rbx
    cmp     %r14, %rbx
    jb      1b
    hlt
    jmp     mode6

mode12:
    mov     $0xbad0, %eax
    mov     $0x9c, %dx
    outl    %eax, %dx
    hlt
    jmp     mode12

    .globl guest_evh
guest_evh:
    mov     $0x600d, %eax
    movq    (%rsp), %rbx
    mov     $0x9c, %dx
    outl    %eax, %dx
    hlt
    jmp     guest_evh

mode7:
    movq    0x200000, %rax
    mov     $0x9b, %dx
    outl    %eax, %dx
    hlt
    jmp     mode7
guest_blob_end:
