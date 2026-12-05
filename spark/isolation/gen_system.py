#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate isolation.system with N slot PDs as children of the supervisor."""
import sys
n = int(sys.argv[1]); uart = sys.argv[2] == "uart"
out = ['<?xml version="1.0" encoding="UTF-8"?>', '<system>']
for i in range(n):
    out.append(f'  <memory_region name="cmd{i}" size="0x1000" page_size="0x1000" />')
for i in range(n):
    out.append(f'  <memory_region name="heap{i}" size="0x400000" page_size="0x200000" />')
if uart:
    out.append('  <memory_region name="uart" size="0x1000" phys_addr="0x9000000" />')
out.append('  <protection_domain name="super" priority="200">')
out.append('    <program_image path="super.elf" />')
for i in range(n):
    extra = ' setvar_vaddr="cmd_vaddr"' if i == 0 else ''
    out.append(f'    <map mr="cmd{i}" vaddr="{hex(0x30000000 + i * 0x1000)}" perms="rw"{extra} />')
for i in range(n):
    extra = ' setvar_vaddr="slots_heap_vaddr"' if i == 0 else ''
    out.append(f'    <map mr="heap{i}" vaddr="{hex(0x40000000 + i * 0x400000)}" perms="rw"{extra} />')
if uart:
    out.append('    <map mr="uart" vaddr="0x20000000" perms="rw" cached="false" setvar_vaddr="uart_base" />')
for i in range(n):
    out.append(f'    <protection_domain name="slot{i}" id="{i}" priority="100">')
    out.append('      <program_image path="slot.elf" />')
    out.append(f'      <map mr="heap{i}" vaddr="0x40000000" perms="rw" />')
    out.append(f'      <map mr="cmd{i}" vaddr="0x30000000" perms="rw" setvar_vaddr="cmd_vaddr" />')
    out.append('    </protection_domain>')
out.append('  </protection_domain>')
for i in range(n):
    out.append(f'  <channel><end pd="super" id="{i}" /><end pd="slot{i}" id="0" pp="true" /></channel>')
out.append('</system>')
print("\n".join(out))
