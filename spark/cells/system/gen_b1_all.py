#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Hardware batch 1, the two-manager image b1-all (docs/HW_BATCH_SPARK_1.md): the cells spike and the S1-E
cell system in one seL4 boot, one after the other, so that one run on the server answers both.

  cellmgr   cells/manager/cellmgr.c built with SPARK_B1=1 SPARK_B1_ROLE=1: runs first; when its report pages
            are written it notifies channel 1 and goes idle (all its cells are destroyed by then)
  s1emgr    cell-system manager built with SPARK_B1=1 SPARK_B1_ROLE=2 (bench.rs): starts on that notification,
            adds its pages and shows the whole report
  b1wdog    the watchdog PD: owns the reset ports
Both managers have their own untyped memory, ASID pool and SchedControl; they share the screen, the report
region and the TSC record. An I/O port range can be issued only once, so the spike prints on COM2 (0x2f8) and
the S1-E manager on COM1 (0x3f8); on the server neither is visible, the rehearsal reads both.

Usage: gen_b1_all.py FB_PHYS FB_BYTES     (files expected next to the output: cellmgr.elf, cell_trivial.elf,
       cell_wasm.elf, module.cwasm, manager.elf, cell.elf, s1e_module.cwasm, b1wdog.elf)"""
import sys
fb = (int(sys.argv[1], 0), int(sys.argv[2], 0))
page = 0x200000 if fb[0] % 0x200000 == 0 else 0x1000
size = (fb[1] + page - 1) // page * page
shared = ['<map mr="b1" vaddr="0x62000000" perms="rw" setvar_vaddr="b1_base" />',
          '<map mr="tsc" vaddr="0x60000000" perms="r" setvar_vaddr="tsc_info_base" />',
          '<map mr="fb" vaddr="0x78000000" perms="rw" cached="false" setvar_vaddr="fb_base" />',
          '<map mr="fbinfo" vaddr="0x61000000" perms="r" setvar_vaddr="fbinfo_base" />']
print('''<?xml version="1.0" encoding="UTF-8"?>
<!-- Uno Spark, hardware batch 1: cells spike, then the S1-E cell system, one boot (cells/system/gen_b1_all.py). -->
<system>
    <memory_region name="tsc" prefill_bootinfo="x86_tsc_freq" />
    <memory_region name="fb" size="%#x" page_size="%#x" phys_addr="%#x" />
    <memory_region name="fbinfo" prefill_bootinfo="x86_framebuffer" />
    <memory_region name="b1" size="0x10000" page_size="0x1000" />
    <memory_region name="triv_elf" prefill_path="cell_trivial.elf" page_size="0x1000" />
    <memory_region name="wasm_elf" prefill_path="cell_wasm.elf" page_size="0x1000" />
    <memory_region name="module" prefill_path="module.cwasm" page_size="0x1000" />
    <memory_region name="cell_elf" prefill_path="cell.elf" page_size="0x1000" />
    <memory_region name="mgr_heap" size="0x2000000" />
    <memory_region name="s1e_module" prefill_path="s1e_module.cwasm" page_size="0x1000" />''' % (size, page, fb[0]))
print('    <protection_domain name="b1wdog" priority="254" budget="50000" period="250000">')
print('        <program_image path="b1wdog.elf" />')
for m in shared + ['<ioport id="1" addr="0xcf9" size="1" />', '<ioport id="2" addr="0x64" size="1" />']:
    print('        ' + m)
print('    </protection_domain>')
print('    <protection_domain name="cellmgr" priority="200" stack_size="0x10000">')
print('        <program_image path="cellmgr.elf" />')
for m in shared + [
        '<map mr="triv_elf" vaddr="0x10000000" perms="r" setvar_vaddr="triv_elf" setvar_prefill_size="triv_elf_size" />',
        '<map mr="wasm_elf" vaddr="0x20000000" perms="r" setvar_vaddr="wasm_elf" setvar_prefill_size="wasm_elf_size" />',
        '<map mr="module" vaddr="0x30000000" perms="r" setvar_vaddr="module_cwasm" setvar_prefill_size="module_cwasm_size" />',
        '<ioport id="0" addr="0x2f8" size="8" />']:
    print('        ' + m)
print('''        <cspace>
            <cap_cnode slot="1" size_bits="17" />
            <cap_untyped slot="2" size_bits="29" />
            <cap_untyped slot="3" size_bits="24" />
            <cap_asid_pool slot="4" />
            <cap_sched_control slot="5" />
            <cap_tcb slot="6" pd="cellmgr" />
        </cspace>
    </protection_domain>''')
print('    <protection_domain name="s1emgr" priority="200" stack_size="0x10000">')
print('        <program_image path="manager.elf" />')
for m in shared + [
        '<map mr="cell_elf" vaddr="0x10000000" perms="r" setvar_vaddr="cell_elf" setvar_prefill_size="cell_elf_size" />',
        '<map mr="mgr_heap" vaddr="0x50000000" perms="rw" setvar_vaddr="mgr_heap_base" setvar_size="mgr_heap_size" />',
        '<map mr="s1e_module" vaddr="0x30000000" perms="r" setvar_vaddr="module_cwasm" setvar_prefill_size="module_cwasm_size" />',
        '<ioport id="0" addr="0x3f8" size="8" />']:
    print('        ' + m)
print('''        <cspace>
            <cap_cnode slot="1" size_bits="18" />
            <cap_untyped slot="2" size_bits="29" />
            <cap_untyped slot="3" size_bits="28" />
            <cap_asid_pool slot="4" />
            <cap_sched_control slot="5" />
            <cap_tcb slot="6" pd="s1emgr" />
        </cspace>
    </protection_domain>
    <channel>
        <end pd="cellmgr" id="1" />
        <end pd="s1emgr" id="1" />
    </channel>
</system>''')
