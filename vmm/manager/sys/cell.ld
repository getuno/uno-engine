/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uno-vmm M1: linker script of a cell image (a libmicrokit program the VM manager starts at run
 * time). Differences from libmicrokit's microkit.ld:
 *  - two segments, each starting on a 2 MiB boundary, so the manager maps them with 2 MiB pages:
 *    "ro" (code, constants, and for a VMM the guest kernel and initrd) is shared read-only by
 *    all cells of the image; "rw" (data, bss) is private to each cell;
 *  - the rw segment starts with .cell_config, which the manager fills in for each cell;
 *  - libmicrokit's own variables (microkit_name, microkit_pps, ...) are kept in .data rather
 *    than .bss, so scripts/m1/patch-cell.py can set them in the file, as the Microkit tool does
 *    for static protection domains.
 */
PHDRS
{
    ro PT_LOAD FLAGS(5);
    rw PT_LOAD FLAGS(6);
}

ENTRY(_start);

SECTIONS
{
    . = 0x200000;

    .text :
    {
        *(.text.start)
        *(.text*)
    } :ro

    .rodata :
    {
        *(.rodata*)
        *(.eh_frame*)
    } :ro

    .guest_images :
    {
        *(.guest_images*)
    } :ro

    . = ALIGN(0x200000);

    .cell_config :
    {
        _cell_config = .;
        KEEP(*(.cell_config))
        . = ALIGN(64);
    } :rw

    .init_array :
    {
        PROVIDE(__init_array_start = .);
        KEEP (*(SORT(.init_array.*)))
        KEEP (*(.init_array*))
        PROVIDE(__init_array_end = .);
    } :rw

    .data :
    {
        *libmicrokit.a:*(.bss* COMMON)
        *(.data.rel.ro*)
        *(.data*)
        . = ALIGN(8);
    } :rw

    .bss :
    {
        _bss = .;
        *(.sbss)
        *(.bss*)
        *(COMMON)
        . = ALIGN(8);
        _bss_end = .;
    } :rw

    /DISCARD/ : { *(.comment) *(.note*) }
}
