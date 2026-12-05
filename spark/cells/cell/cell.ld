/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Cell program layout (see include/cell_abi.h): text+rodata at CELL_VA_TEXT, shared and
 * read-only; .data/.bss at CELL_VA_DATA, private; the .data load image sits right after
 * rodata inside text (LMA) and crt0 copies it. */
ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS
{
    . = 0x400000;
    .text : { *(.text.start) *(.text .text.*) } :text
    .rodata : { *(.rodata .rodata.*) *(.srodata .srodata.*) } :text
    .eh_frame_hdr : { *(.eh_frame_hdr) } :text
    .eh_frame : { KEEP(*(.eh_frame)) } :text
    . = ALIGN(16);
    __data_lma = .;
    .data 0x1000000 : AT(__data_lma) ALIGN(16) {
        __data_start = .;
        *(.data.rel.ro .data.rel.ro.*) *(.got .got.*) *(.data .data.*) *(.sdata .sdata.*)
        . = ALIGN(8);
        __data_end = .;
    } :data
    .tbss (NOLOAD) : { *(.tbss .tbss.*) } :data
    .bss (NOLOAD) : ALIGN(16) { __bss_start = .; *(.bss .bss.*) *(.sbss .sbss.*) *(COMMON) __bss_end = .; } :data
    /DISCARD/ : { *(.comment) *(.note*) *(.init_array*) *(.fini_array*) }
}
