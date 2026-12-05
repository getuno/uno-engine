// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! From UEFI's long mode to the kernel's multiboot2 entry in 32-bit protected mode, paging off.
//!
//! The stub is position independent and is copied into one page below 4 GiB (the firmware may have
//! loaded us anywhere): it loads its own GDT (32-bit code 0x08, data 0x10), far-returns into the
//! 32-bit code segment (compatibility mode), clears CR0.PG (which leaves IA-32e mode: the page is
//! identity mapped, as all of memory under UEFI), clears EFER.LME, and jumps to the kernel with
//! EAX = multiboot2 magic, EBX = the information structure.
//! Preconditions (main.rs): boot services exited, interrupts off, the kernel's segments in place,
//! the information structure and the kernel below 4 GiB.

use core::arch::{asm, global_asm};

global_asm!(
    ".balign 16",
    ".global uno_stub_start",
    ".global uno_stub_end",
    "uno_stub_start:",
    "    cli",
    "    lea rax, [rip + 2f]",
    "    lea rbx, [rip + 3f]",
    "    mov [rbx + 2], rax",
    "    lgdt [rbx]",
    "    lea rax, [rip + 4f]",
    "    push 0x08",
    "    push rax",
    "    retfq",
    ".code32",
    "4:",
    "    mov eax, 0x10",
    "    mov ds, eax",
    "    mov es, eax",
    "    mov ss, eax",
    "    mov fs, eax",
    "    mov gs, eax",
    "    mov eax, cr0",
    "    and eax, 0x7fffffff",
    "    mov cr0, eax",
    "    mov ecx, 0xc0000080",
    "    rdmsr",
    "    and eax, 0xfffffeff",
    "    wrmsr",
    "    mov eax, 0x36d76289",
    "    mov ebx, edi",
    "    jmp esi",
    ".code64",
    ".balign 8",
    "2:",
    "    .quad 0",
    "    .quad 0x00cf9a000000ffff",
    "    .quad 0x00cf92000000ffff",
    "3:",
    "    .word 23",
    "    .quad 0",
    "    .quad 0",
    "uno_stub_end:",
);

extern "C" {
    static uno_stub_start: u8;
    static uno_stub_end: u8;
}

pub fn stub_len() -> usize {
    (&raw const uno_stub_end as usize) - (&raw const uno_stub_start as usize)
}

/// Copies the stub to `page` (below 4 GiB, at least `stub_len()` bytes, executable: UEFI maps all
/// memory executable unless the firmware enforces NX on data pages — then `page` must be LoaderCode)
/// and jumps into it. Never returns.
pub unsafe fn jump(page: *mut u8, mbi: u32, entry: u32) -> ! {
    unsafe {
        core::ptr::copy_nonoverlapping(&raw const uno_stub_start, page, stub_len());
        asm!(
            "jmp {p}",
            p = in(reg) page,
            in("rdi") mbi as u64,
            in("rsi") entry as u64,
            options(noreturn)
        );
    }
}
